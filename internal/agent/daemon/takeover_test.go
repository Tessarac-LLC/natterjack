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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netns"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

// orderedCommitter records, at each commit, whether the data path had
// already been given the address.
type orderedCommitter struct {
	dp    *fakeDataplane
	mu    sync.Mutex
	early []string
}

func (c *orderedCommitter) Commit(egress netip.Addr, _ statesync.Policy) (statesync.CommitResult, error) {
	c.dp.mu.Lock()
	applied := false
	for _, d := range c.dp.applied {
		if d.Gateway != nil && slices.Contains(d.Gateway.Held, egress) {
			applied = true
		}
	}
	c.dp.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if applied {
		c.early = append(c.early, egress.String())
	}
	return statesync.CommitResult{Created: 3, Existing: 1, Replaced: 1, Conflict: 1}, nil
}

// When the controller moves a dead peer's egress address to this gateway,
// the agent commits that address's cached flows before the data path takes
// the address, and records what it did as an event on its pod; an address
// it already holds is not committed again. It publishes its certificate
// request and runs the sync only for a pool with state sync.
func TestTakeoverCommitsBeforeTheAddressIsApplied(t *testing.T) {
	node(t, "to-gw-1", "10.0.1.21")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "takeover"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	gw := v1.Gateway{
		Pool: "takeover", SlotID: "eni-8", MAC: "02:00:00:00:00:08", PrivateIP: "10.0.9.28", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.8",
		Tunnel: v1.TunnelGeneve, EgressIP: "10.0.9.81", EgressIPs: []string{"10.0.9.81"},
		StateSync: &v1.GatewayStateSync{Peers: []v1.StateSyncPeer{{Node: "to-gw-2", Address: "10.0.1.22", EgressIPs: []string{"10.0.9.82"}}}},
	}
	self := agentPod(t, "to-gw-1", &gw)
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) { return nil, context.Canceled }, netip.MustParseAddrPort("169.254.73.2:6086"))
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	commits := &orderedCommitter{dp: dp}
	syncer, err := NewSyncer("to-gw-1", 6087, dataplane.DefaultConfig(), testr.New(t))
	if err != nil {
		t.Fatal(err)
	}
	var listened []string
	syncer.Listen = func(ctx context.Context, addr string) (net.Listener, error) {
		listened = append(listened, addr)
		return (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	}
	syncer.NewSource = func(netns.NsHandle, statesync.SourceConfig) FlowSource { return &fakeSource{} }
	syncer.NewCommitter = func(netns.NsHandle, *statesync.Cache, logr.Logger) FlowCommitter { return commits }
	rec := events.NewFakeRecorder(10)
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "to-gw-1", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: time.Hour,
		SelfTest: func(context.Context, agent.Dialer, string, netip.Addr) error { return nil },
		Resync:   time.Minute, Log: testr.New(t), wake: make(chan event.GenericEvent, 1),
		StateSync: syncer, Recorder: rec,
	}
	defer a.Close()
	once := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	once()
	if !slices.Equal(listened, []string{"10.0.1.21:6087"}) {
		t.Fatalf("listened on %v; want the node's address and the sync port", listened)
	}
	if c := podCondition(t, self.Name, v1.ConditionStateSyncCSR); c == nil || c.Message != syncer.CSR() {
		t.Fatalf("certificate request condition %+v", c)
	}
	commits.mu.Lock()
	early := len(commits.early)
	commits.mu.Unlock()
	// Its own address, at the start, was committed from an empty cache
	// after the first apply: that is not a takeover's order.
	if early != 1 {
		t.Fatalf("%d commits after the address was applied; want only the start's", early)
	}

	// The controller moves to-gw-2's address here.
	gw.EgressIPs = []string{"10.0.9.81", "10.0.9.82"}
	gw.StateSync.Peers[0].EgressIPs = nil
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
	once()
	commits.mu.Lock()
	got := slices.Clone(commits.early)
	commits.mu.Unlock()
	if !slices.Equal(got, []string{"10.0.9.81"}) {
		t.Fatalf("addresses committed after the data path took them: %v; want 10.0.9.82 committed first, and once", got)
	}
	if last := dp.last(); !slices.Contains(last.Gateway.Held, netip.MustParseAddr("10.0.9.82")) {
		t.Fatalf("the data path holds %v", last.Gateway.Held)
	}
	var evs []string
	for len(rec.Events) > 0 {
		evs = append(evs, <-rec.Events)
	}
	if !slices.ContainsFunc(evs, func(e string) bool {
		return strings.Contains(e, "StateSyncTakeover") && strings.Contains(e, "10.0.9.82") && strings.Contains(e, "3 flows created, 1 existing, 1 replaced, 1 conflict")
	}) {
		t.Fatalf("events %v; want the takeover of 10.0.9.82 with its counts", evs)
	}
	if !slices.ContainsFunc(evs, func(e string) bool { return strings.HasPrefix(e, corev1.EventTypeWarning) }) {
		t.Fatalf("events %v; a takeover with conflicts is a warning", evs)
	}
}
