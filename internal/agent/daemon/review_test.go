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

// Regression tests for the second review of the agent's state sync.

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netns"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

// lonelySyncer runs a sync for slot eni-b whose one peer, gw-a, holds
// egress (granted by the controller) but never connects.
func lonelySyncer(t *testing.T, egress netip.Addr) (*Syncer, *agent.Desired) {
	t.Helper()
	ca, err := statesync.NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSyncer("gw-b", 6087, dataplane.DefaultConfig(), testr.New(t))
	if err != nil {
		t.Fatal(err)
	}
	s.Listen = func(context.Context, string) (net.Listener, error) { return ln, nil }
	s.NewSource = func(netns.NsHandle, statesync.SourceConfig) FlowSource { return &fakeSource{} }
	s.NewCommitter = func(_ netns.NsHandle, c *statesync.Cache, _ logr.Logger) FlowCommitter {
		return &fakeCommitter{cache: c}
	}
	s.PeerAddr = func(string, agent.SyncPeer) string { return "127.0.0.1:1" } // nothing listens
	if err := s.SetCredentials(sign(t, ca, s.CSR(), "gw-b"), caPEM(ca)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	d := &agent.Desired{
		NodeIP: netip.MustParseAddr("127.0.0.1"), Nodes: []netip.Addr{netip.MustParseAddr("10.0.1.50")}, Excluded: agent.DefaultExcluded,
		Gateway: &agent.GatewayRole{
			SlotID: "eni-b", Address: netip.MustParsePrefix("10.0.9.20/24"),
			StateSync: &agent.StateSync{Peers: map[string]agent.SyncPeer{"gw-a": {Addr: netip.MustParseAddr("127.0.0.1"), Egress: []netip.Addr{egress}}}},
		},
	}
	if err := s.Ensure(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	s.Update(d)
	return s, d
}

// C3: a gateway waiting for the peer holding its own address to resync
// does not wait for ever: after Wait it is ready anyway, counted once.
func TestReviewComingHomeWaitIsBounded(t *testing.T) {
	egress := netip.MustParseAddr("10.0.9.71")
	s, _ := lonelySyncer(t, egress)
	s.Wait = 200 * time.Millisecond
	if s.ReadyFor(egress) {
		t.Fatal("ready before the holder resynced and before the wait passed")
	}
	before := testutil.ToFloat64(stateSyncWaitsExpired)
	deadline := time.Now().Add(5 * time.Second)
	for !s.ReadyFor(egress) {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting for a holder that never resyncs %s after a %s wait", 5*time.Second, s.Wait)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = s.ReadyFor(egress)
	if got := testutil.ToFloat64(stateSyncWaitsExpired) - before; got != 1 {
		t.Fatalf("waits expired counted %v times; want once", got)
	}
}

// The running gauge drops to 0 when the gateway stops syncing because its
// pool turned state sync off or it stopped serving: it is 1 only while a
// gateway syncs.
func TestReviewRunningGaugeDropsWhenSyncStops(t *testing.T) {
	s, d := lonelySyncer(t, netip.MustParseAddr("10.0.9.71"))
	a := &Agent{StateSync: s, Log: testr.New(t)}
	stateSyncRunning.Set(1)
	a.syncState(t.Context(), nil, d, dataplane.Status{Serving: false})
	if got := testutil.ToFloat64(stateSyncRunning); got != 0 {
		t.Fatalf("running gauge %v after the gateway stopped serving", got)
	}
	stateSyncRunning.Set(1)
	a.syncState(t.Context(), nil, &agent.Desired{Gateway: &agent.GatewayRole{SlotID: "eni-b"}}, dataplane.Status{Serving: true})
	if got := testutil.ToFloat64(stateSyncRunning); got != 0 {
		t.Fatalf("running gauge %v after the pool turned state sync off", got)
	}
}

// Fifth review, F4: a Wait of 0 is the default, not waiting for ever: a
// holder that never resyncs does not keep the slot from coming home.
func TestReviewZeroWaitIsTheDefault(t *testing.T) {
	egress := netip.MustParseAddr("10.0.9.71")
	s, _ := lonelySyncer(t, egress)
	s.Wait = 0
	s.mu.Lock()
	r := s.run
	s.mu.Unlock()
	r.mu.Lock()
	r.started = r.started.Add(-DefaultStateSyncWait - time.Second)
	r.holderSince[egress] = r.started
	r.mu.Unlock()
	if !s.ReadyFor(egress) {
		t.Fatalf("with Wait 0 the gateway still waits after %s for a holder that never resyncs", DefaultStateSyncWait)
	}
}
