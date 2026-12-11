/*
Copyright 2026 Tessarac, LLC.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
)

func TestIPv6ClusterNAT64Gateway(t *testing.T) {
	// An IPv6 cluster: InternalIPs are IPv6.
	node(t, "v6-gw", "2600:1f18::10")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "v6"}, Spec: v1.EgressPoolSpec{NAT64: v1.NAT64{Enabled: true}}})
	gw := v1.Gateway{Pool: "v6", SlotID: "eni-6", MAC: "02:00:00:00:00:06", PrivateIP: "10.0.9.26", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.26", Tunnel: v1.TunnelGeneve, Router6: "fe80:ec2::1"}
	self := agentPod(t, "v6-gw", &gw)

	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("no tunnel in this test")
	}, netip.MustParseAddrPort("169.254.73.2:6086"))
	// Self-test results, for the plain one and the one through NAT64.
	tests := struct{ plain, nat64 chan error }{plain: make(chan error, 16), nat64: make(chan error, 16)}
	var nat64Starved atomic.Int64
	defer func() {
		if left := nat64Starved.Load(); left != 0 {
			t.Errorf("the NAT64 self-test ran with %s of its deadline left; want its own %s", time.Duration(left), selfTestTimeout)
		}
	}()
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "v6-gw", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: 20 * time.Millisecond,
		SelfTest: func(ctx context.Context, dial agent.Dialer, _ string, _ netip.Addr) error {
			// Tell the two self-tests apart by the address they dial.
			_, _ = dial(ctx, "tcp4", "192.0.2.1:443")
			dp.mu.Lock()
			last := dp.dialed[len(dp.dialed)-1]
			dp.mu.Unlock()
			ch := tests.plain
			if strings.HasPrefix(last, "tcp6 [64:ff9b::c000:201]") {
				ch = tests.nat64
				// The NAT64 test has a deadline of its own, not what the
				// plain one left of a shared one.
				if dl, ok := ctx.Deadline(); ok {
					if left := time.Until(dl); left < selfTestTimeout-40*time.Millisecond {
						nat64Starved.Store(int64(left))
					}
				}
			}
			select {
			case err := <-ch:
				if ch == tests.plain {
					time.Sleep(50 * time.Millisecond) // a slow plain self-test
				}
				return err
			case <-ctx.Done():
				return ctx.Err() //nolint:wrapcheck // test double
			}
		},
		Resync: time.Minute, Log: logr.Discard(),
		wake: make(chan event.GenericEvent, 1),
	}
	defer a.Close()
	reconcileOnce := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}

	reconcileOnce()
	// The agent publishes the node's IPv4 address, and uses it.
	c := podCondition(t, self.Name, v1.ConditionNodeIPv4)
	if c == nil || c.Status != corev1.ConditionTrue || c.Message != "10.99.0.195" {
		t.Fatalf("node-ipv4 condition %+v", c)
	}
	d := dp.last()
	if d.NodeIP != netip.MustParseAddr("10.99.0.195") || d.NAT64["v6"] != netip.MustParsePrefix("64:ff9b::/96") {
		t.Fatalf("NodeIP %s NAT64 %v", d.NodeIP, d.NAT64)
	}
	if d.Gateway == nil || d.Gateway.NAT64 != netip.MustParsePrefix("64:ff9b::/96") || d.Gateway.Router6 != netip.MustParseAddr("fe80:ec2::1") {
		t.Fatalf("gateway role %+v", d.Gateway)
	}

	// NAT64 the data path could not set up is reported on the node.
	dp.mu.Lock()
	dp.status.NAT64Error = "this kernel has no IPv6"
	dp.mu.Unlock()
	reconcileOnce()
	if c := podCondition(t, self.Name, v1.ConditionDataplaneReady); c == nil || c.Status != corev1.ConditionFalse || c.Reason != "NAT64Unavailable" || !strings.Contains(c.Message, "this kernel has no IPv6") {
		t.Fatalf("dataplane-ready %+v; want false, NAT64Unavailable, naming why", c)
	}
	dp.mu.Lock()
	dp.status.NAT64Error = ""
	dp.mu.Unlock()
	reconcileOnce()
	if c := podCondition(t, self.Name, v1.ConditionDataplaneReady); c == nil || c.Status != corev1.ConditionTrue {
		t.Fatalf("dataplane-ready %+v once NAT64 works again", c)
	}

	// The plain self-test passing is not enough: NAT64 must pass too.
	for range 3 {
		tests.plain <- nil
		tests.nat64 <- errors.New("translator broken")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		reconcileOnce()
		c := condition(t, self.Name)
		if c != nil && c.Reason == "SelfTestFailed" && strings.HasPrefix(c.Message, "NAT64: translator broken") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readiness %+v; want SelfTestFailed naming NAT64", c)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for range 4 {
		tests.plain <- nil
		tests.nat64 <- nil
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		reconcileOnce()
		c := condition(t, self.Name)
		if c != nil && c.Status == corev1.ConditionTrue {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readiness %+v; want ready once both self-tests pass", c)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A node keeps its published IPv4 address in other agents' view while its
// agent pod is replaced, for gatewayHold, and loses it with its node.
func TestRememberIPv4(t *testing.T) {
	a := &Agent{AgentSelector: labels.SelectorFromSet(agentLabels)}
	nodes := []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "v6"}}, {ObjectMeta: metav1.ObjectMeta{Name: "other"}}}
	published := func(node, addr string) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Labels: agentLabels}, Spec: corev1.PodSpec{NodeName: node}}
		p.Status.Conditions = []corev1.PodCondition{{Type: v1.ConditionNodeIPv4, Status: corev1.ConditionTrue, Message: addr}}
		return p
	}
	impostor := published("other", "10.0.0.9")
	impostor.Labels = map[string]string{"app": "not-an-agent"}
	t0 := time.Now()
	got := a.rememberIPv4(nodes, []corev1.Pod{published("v6", "10.0.0.2"), impostor}, t0)
	if got["v6"] != netip.MustParseAddr("10.0.0.2") || len(got) != 1 {
		t.Fatalf("remembered %v; want only the agent pod's address", got)
	}
	// The agent pod is gone; the address stays for the hold.
	if got := a.rememberIPv4(nodes, nil, t0.Add(gatewayHold-time.Second)); got["v6"] != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("forgot the address during the agent's restart: %v", got)
	}
	if got := a.rememberIPv4(nodes, nil, t0.Add(gatewayHold+time.Second)); len(got) != 0 {
		t.Fatalf("still remembered %v past the hold", got)
	}
	a.rememberIPv4(nodes, []corev1.Pod{published("v6", "10.0.0.2")}, t0)
	if got := a.rememberIPv4(nodes[1:], nil, t0.Add(time.Second)); len(got) != 0 {
		t.Fatalf("remembered %v for a node that is gone", got)
	}
}

// A terminated node's Node object and agent pod can linger after its IPv4
// address has gone to a new node. The new node's agent publishes it, and the
// old node's memory must not take it away.
func TestRememberedIPv4YieldsToALiveClaim(t *testing.T) {
	a := &Agent{AgentSelector: labels.SelectorFromSet(agentLabels)}
	nodes := []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "dead"}}, {ObjectMeta: metav1.ObjectMeta{Name: "fresh"}}}
	published := func(node, addr string) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Labels: agentLabels}, Spec: corev1.PodSpec{NodeName: node}}
		p.Status.Conditions = []corev1.PodCondition{{Type: v1.ConditionNodeIPv4, Status: corev1.ConditionTrue, Message: addr}}
		return p
	}
	want := netip.MustParseAddr("10.0.0.5")
	t0 := time.Now()
	a.rememberIPv4(nodes, []corev1.Pod{published("dead", "10.0.0.5")}, t0)
	dying := published("dead", "10.0.0.5")
	dying.DeletionTimestamp = &metav1.Time{Time: t0}
	for _, agents := range [][]corev1.Pod{
		{dying, published("fresh", "10.0.0.5")}, // the old agent pod is terminating
		{published("fresh", "10.0.0.5")},        // and once it is gone
	} {
		rem := a.rememberIPv4(nodes, agents, t0.Add(time.Minute))
		got := agent.NodeAddrs(nodes, agents, rem)
		if got["fresh"] != want || len(got) != 1 {
			t.Fatalf("node addresses %v; want only fresh at %v", got, want)
		}
	}
}
