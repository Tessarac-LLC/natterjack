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

// A gateway taking several addresses over records one StateSyncTakeover
// event naming each address that had flows: client-go folds a pod's events
// of one reason into a series, keeping the first note, so an event per
// address lost all but one. It is a warning if any had conflicts or
// failures; with no flows at all there is no event.
func TestTakeoverRecordsOneEventForEveryAddress(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	a := &Agent{Log: testr.New(t), Recorder: rec}
	self := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-x", Namespace: "natterjack"}}
	drain := func() []string {
		var evs []string
		for len(rec.Events) > 0 {
			evs = append(evs, <-rec.Events)
		}
		return evs
	}
	a.recordTakeovers(t.Context(), self, []TakeoverResult{
		{Egress: netip.MustParseAddr("10.0.1.30"), Result: statesync.CommitResult{Created: 4}},
		{Egress: netip.MustParseAddr("10.0.1.31")},
		{Egress: netip.MustParseAddr("10.0.1.32"), Result: statesync.CommitResult{Created: 16}},
	})
	evs := drain()
	if len(evs) != 1 || !strings.HasPrefix(evs[0], corev1.EventTypeNormal+" StateSyncTakeover") ||
		!strings.Contains(evs[0], "egress address 10.0.1.30: 4 flows created") || !strings.Contains(evs[0], "egress address 10.0.1.32: 16 flows created") ||
		strings.Contains(evs[0], "10.0.1.31") {
		t.Fatalf("events %q; want one naming 10.0.1.30 and 10.0.1.32, not 10.0.1.31, which had no flows", evs)
	}
	a.recordTakeovers(t.Context(), self, []TakeoverResult{
		{Egress: netip.MustParseAddr("10.0.1.30"), Result: statesync.CommitResult{Created: 4}},
		{Egress: netip.MustParseAddr("10.0.1.32"), Result: statesync.CommitResult{Created: 1, Conflict: 1}},
	})
	if evs := drain(); len(evs) != 1 || !strings.HasPrefix(evs[0], corev1.EventTypeWarning+" StateSyncTakeover") {
		t.Fatalf("events %q; want one warning, an address having had a conflict", evs)
	}
	a.recordTakeovers(t.Context(), self, []TakeoverResult{{Egress: netip.MustParseAddr("10.0.1.30")}})
	if evs := drain(); len(evs) != 0 {
		t.Fatalf("events %q; want none without flows", evs)
	}
}

// A takeover of many addresses still fits the API server's 1024-character
// limit on an event's note (a longer one is refused, the event lost): the
// addresses that do not fit are counted, with the flows created in all.
func TestTakeoverEventFitsTheNoteLimit(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	a := &Agent{Log: testr.New(t), Recorder: rec}
	self := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-x", Namespace: "natterjack"}}
	var res []TakeoverResult
	for i := range 40 {
		res = append(res, TakeoverResult{Egress: netip.AddrFrom4([4]byte{10, 0, 1, byte(100 + i)}), Result: statesync.CommitResult{Created: 12345, Existing: 1}, Duration: 1234 * time.Millisecond})
	}
	a.recordTakeovers(t.Context(), self, res)
	if len(rec.Events) != 1 {
		t.Fatalf("%d events; want one", len(rec.Events))
	}
	ev := <-rec.Events
	note := strings.TrimPrefix(ev, corev1.EventTypeNormal+" StateSyncTakeover ")
	if len(note) > eventNoteLimit {
		t.Fatalf("note of %d characters; the API server refuses over %d: %q", len(note), eventNoteLimit, note)
	}
	if !strings.Contains(note, "egress address 10.0.1.100: 12345 flows created") || !strings.Contains(note, "more addresses; 493800 flows created in all") {
		t.Fatalf("note %q; want the first addresses named and the rest counted", note)
	}
	// One that fits is left whole.
	if got := takeoverNote([]string{"a", "b"}, 2); got != "a; b" {
		t.Fatalf("note %q", got)
	}
}
