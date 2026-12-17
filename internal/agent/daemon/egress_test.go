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
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
)

// A gateway whose slot's egress address is on another slot, holding none,
// stands by once its standby test reaches the VPC through the slot, and
// runs no self-test: it has no public address. Given a dead gateway's
// addresses (here its own among them) it translates to its own and
// self-tests it.
func TestGatewayStandsByThenTakesOver(t *testing.T) {
	node(t, "eg-gw-1", "10.0.1.11")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "egress-away"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	gw := v1.Gateway{Pool: "egress-away", SlotID: "eni-7", MAC: "02:00:00:00:00:07", PrivateIP: "10.0.9.27", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.7", Tunnel: v1.TunnelGeneve, EgressIP: "10.0.9.77"}
	self := agentPod(t, "eg-gw-1", &gw)
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) { return nil, context.Canceled }, netip.MustParseAddrPort("169.254.73.2:6086"))
	var tested, standbyTested atomic.Int32
	var testedFrom, standbyAddr atomic.Value
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "eg-gw-1", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: time.Hour,
		SelfTest: func(_ context.Context, _ agent.Dialer, _ string, want netip.Addr) error {
			tested.Add(1)
			testedFrom.Store(want)
			return nil
		},
		StandbyTestAddr: "169.254.169.253:53",
		StandbyTest: func(_ context.Context, _ agent.Dialer, addr string) error {
			standbyTested.Add(1)
			standbyAddr.Store(addr)
			return nil
		},
		Resync: time.Minute, Log: logr.Discard(), wake: make(chan event.GenericEvent, 1),
	}
	defer a.Close()
	once := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	once()
	if c := condition(t, self.Name); c == nil || c.Status != corev1.ConditionFalse || c.Reason != "StandbyTestPending" {
		t.Fatalf("readiness %+v; want the standby test pending", c)
	}
	d := dp.last()
	if d.Gateway.Egress != netip.MustParseAddr("10.0.9.77") || len(d.Gateway.Held) != 0 || !d.Gateway.Standby() || d.Gateway.SNATTo() != netip.MustParseAddr("10.0.9.27") {
		t.Fatalf("role egress %v held %v translating to %v", d.Gateway.Egress, d.Gateway.Held, d.Gateway.SNATTo())
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		once()
		if c := condition(t, self.Name); c != nil && c.Reason == v1.ReasonStandby {
			if c.Status != corev1.ConditionFalse || c.Message != v1.StandbyMessage("eni-7") {
				t.Fatalf("readiness %+v; want Standby naming the slot, not ready", c)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not standing by after %d standby tests: %+v", standbyTested.Load(), condition(t, self.Name))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := standbyAddr.Load(); got != "169.254.169.253:53" {
		t.Fatalf("standby test to %v", got)
	}
	if n := tested.Load(); n != 0 {
		t.Fatalf("%d self-tests without a public address", n)
	}
	if healthy, set := dp.health(); !set || healthy {
		t.Fatalf("a load balancer would see this gateway healthy (%v, set %v)", healthy, set)
	}
	if c := podCondition(t, self.Name, v1.ConditionEgressHeld); c == nil || c.Message != "" {
		t.Fatalf("held condition %+v; want it published, empty", c)
	}

	// Its own address back with a dead slot's, taken over.
	gw.EgressIPs = []string{"10.0.9.88", "10.0.9.77"}
	raw, err := json.Marshal(gw)
	if err != nil {
		t.Fatal(err)
	}
	p := &corev1.Pod{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: self.Name}, p); err != nil {
		t.Fatal(err)
	}
	p.Annotations[v1.AnnotationGateway] = string(raw)
	if err := k8s.Update(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	once()
	d = dp.last()
	if !slices.Equal(d.Gateway.Held, []netip.Addr{netip.MustParseAddr("10.0.9.77"), netip.MustParseAddr("10.0.9.88")}) || d.Gateway.SNATTo() != netip.MustParseAddr("10.0.9.77") {
		t.Fatalf("role held %v translating to %v", d.Gateway.Held, d.Gateway.SNATTo())
	}
	deadline = time.Now().Add(5 * time.Second)
	for tested.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no self-test once it holds addresses")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := testedFrom.Load(); got != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("self-tested for %v", got)
	}
	if c := condition(t, self.Name); c == nil || c.Reason != v1.ReasonSelfTestPending {
		t.Fatalf("readiness %+v; want the self-tests under way", c)
	}
	// It says which egress addresses its data path holds.
	if c := podCondition(t, self.Name, v1.ConditionEgressHeld); c == nil || c.Message != "10.0.9.77,10.0.9.88" {
		t.Fatalf("held condition %+v; want both addresses", c)
	}
}
