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
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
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

// sign issues a certificate for the syncer's request, as the controller
// does, naming node.
func sign(t *testing.T, ca *statesync.TestCA, csrB64, node string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(csrB64)
	if err != nil {
		t.Fatal(err)
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{node}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, req.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(cert)
}

func caPEM(ca *statesync.TestCA) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
}

// A syncer takes only a certificate for its own key and node that chains
// to the bundle it is given, and keeps the last good one.
func TestSyncerCredentials(t *testing.T) {
	ca, err := statesync.NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	other, err := statesync.NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSyncer("gw-a", 0, dataplane.DefaultConfig(), logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := NewSyncer("gw-b", 0, dataplane.DefaultConfig(), logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.credentials().Certificate(); err == nil {
		t.Fatal("a certificate before any was given")
	}
	for name, tc := range map[string]struct{ cert, ca, want string }{
		"nothing yet":        {"", caPEM(ca), "not signed"},
		"another key":        {sign(t, ca, peer.CSR(), "gw-a"), caPEM(ca), "not for this agent's key"},
		"another node":       {sign(t, ca, s.CSR(), "gw-b"), caPEM(ca), "names"},
		"another CA":         {sign(t, ca, s.CSR(), "gw-a"), caPEM(other), "does not chain"},
		"not base64":         {"%%%", caPEM(ca), "certificate"},
		"no CA certificates": {sign(t, ca, s.CSR(), "gw-a"), "nonsense", "no certificate"},
	} {
		if err := s.SetCredentials(tc.cert, tc.ca); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want an error saying %q", name, err, tc.want)
		}
	}
	good := sign(t, ca, s.CSR(), "gw-a")
	if err := s.SetCredentials(good, caPEM(ca)); err != nil {
		t.Fatal(err)
	}
	c, err := s.credentials().Certificate()
	if err != nil || c.Leaf.DNSNames[0] != "gw-a" {
		t.Fatalf("certificate %+v, %v", c, err)
	}
	// A bad update keeps the good one.
	if err := s.SetCredentials(sign(t, ca, s.CSR(), "gw-b"), caPEM(ca)); err == nil {
		t.Fatal("a certificate for another node was taken")
	}
	if c2, _ := s.credentials().Certificate(); c2 != c {
		t.Fatal("a refused certificate replaced the good one")
	}
}

// fakeSource hands the replicator a fixed set of flows.
type fakeSource struct {
	mu     sync.Mutex
	recs   []statesync.Record
	egress []netip.Addr
}

func (f *fakeSource) Snapshot(context.Context) ([]statesync.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.recs), nil
}

func (f *fakeSource) Run(ctx context.Context, _ statesync.Sink) error {
	<-ctx.Done()
	return nil
}

func (f *fakeSource) SetEgress(a []netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.egress = slices.Clone(a)
}

// fakeCommitter commits what the cache holds for an address, counting it.
type fakeCommitter struct {
	cache *statesync.Cache
	mu    sync.Mutex
	calls []netip.Addr
}

func (f *fakeCommitter) Commit(egress netip.Addr, _ statesync.Policy) (statesync.CommitResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, egress)
	return statesync.CommitResult{Created: len(f.cache.Flows(egress, time.Now()))}, nil
}

func (f *fakeCommitter) committed() []netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Two gateways of a pool sync over mutual TLS: each takes the other's
// flows for the addresses the controller says it holds, and nothing for
// another address; and a takeover commits the cached flows of the address
// that moved, before the grants change, once.
func TestSyncersExchangeFlowsAndTakeOver(t *testing.T) {
	ca, err := statesync.NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	egressA, egressB, stray := netip.MustParseAddr("10.0.9.71"), netip.MustParseAddr("10.0.9.72"), netip.MustParseAddr("10.0.9.79")
	node := netip.MustParseAddr("10.0.1.50")
	flow := func(nat netip.Addr, port uint16) statesync.Record {
		return statesync.Record{
			Op:  statesync.OpUpdate,
			Key: statesync.FlowKey{Proto: statesync.ProtoTCP, Src: node, Dst: netip.MustParseAddr("93.184.216.34"), SrcPort: port, DstPort: 443},
			NAT: netip.AddrPortFrom(nat, port+1000), Status: statesync.StatusSeenReply | statesync.StatusAssured,
			Timeout: 3000, TCP: statesync.TCPInfo{State: 3},
		}
	}
	ports := map[string]int{}
	lns := map[string]net.Listener{}
	sources := map[string]*fakeSource{}
	commits := map[string]*fakeCommitter{}
	syncers := map[string]*Syncer{}
	for _, n := range []string{"gw-a", "gw-b"} {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns[n], ports[n] = ln, ln.Addr().(*net.TCPAddr).Port
		s, err := NewSyncer(n, 6087, dataplane.DefaultConfig(), testr.New(t).WithName(n))
		if err != nil {
			t.Fatal(err)
		}
		src := &fakeSource{}
		sources[n] = src
		s.Listen = func(context.Context, string) (net.Listener, error) { return lns[n], nil }
		s.NewSource = func(netns.NsHandle, statesync.SourceConfig) FlowSource { return src }
		s.NewCommitter = func(_ netns.NsHandle, c *statesync.Cache, _ logr.Logger) FlowCommitter {
			fc := &fakeCommitter{cache: c}
			commits[n] = fc
			return fc
		}
		s.PeerAddr = func(node string, _ agent.SyncPeer) string { return "127.0.0.1:" + itoa(ports[node]) }
		if err := s.SetCredentials(sign(t, ca, s.CSR(), n), caPEM(ca)); err != nil {
			t.Fatal(err)
		}
		syncers[n] = s
		t.Cleanup(s.Stop)
	}
	sources["gw-a"].recs = []statesync.Record{flow(egressA, 40001), flow(egressA, 40002), flow(stray, 40003)}
	desired := func(slot string, held []netip.Addr, peer string, peerHeld []netip.Addr) *agent.Desired {
		return &agent.Desired{
			NodeIP: netip.MustParseAddr("127.0.0.1"), Nodes: []netip.Addr{node}, Excluded: agent.DefaultExcluded,
			Gateway: &agent.GatewayRole{
				SlotID: slot, Address: netip.MustParsePrefix("10.0.9.20/24"), Held: held,
				StateSync: &agent.StateSync{Peers: map[string]agent.SyncPeer{peer: {Addr: netip.MustParseAddr("127.0.0.1"), Egress: peerHeld}}},
			},
		}
	}
	dA := desired("eni-a", []netip.Addr{egressA}, "gw-b", []netip.Addr{egressB})
	dB := desired("eni-b", []netip.Addr{egressB}, "gw-a", []netip.Addr{egressA})
	for _, n := range []string{"gw-b", "gw-a"} {
		d := map[string]*agent.Desired{"gw-a": dA, "gw-b": dB}[n]
		if err := syncers[n].Ensure(t.Context(), d); err != nil {
			t.Fatal(err)
		}
		if n == "gw-b" {
			// gw-a has not synced yet: gw-b is not ready for its address.
			syncers[n].Update(d)
			if syncers[n].ReadyFor(egressA) {
				t.Fatal("gw-b is ready for gw-a's address before gw-a resynced to it")
			}
		}
		// A sync that starts commits its own address, from an empty cache.
		syncers[n].Takeover(d)
		syncers[n].Update(d)
	}
	cache := commits["gw-b"].cache
	deadline := time.Now().Add(10 * time.Second)
	for cache.Len(egressA) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("gw-b caches %d of gw-a's flows for %s; stats %+v", cache.Len(egressA), egressA, cache.Stats())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := cache.Len(stray); n != 0 {
		t.Fatalf("gw-b cached %d flows for %s, which gw-a does not hold", n, stray)
	}
	// gw-b may take gw-a's address once gw-a has resynced to it; an address
	// no peer holds has nothing to wait for.
	for !syncers["gw-b"].ReadyFor(egressA) {
		if time.Now().After(deadline) {
			t.Fatal("gw-b never became ready to take gw-a's address over")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !syncers["gw-b"].ReadyFor(stray) {
		t.Fatal("an address no peer holds is waited for")
	}
	lonely, err := NewSyncer("gw-c", 6087, dataplane.DefaultConfig(), logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	if !lonely.ReadyFor(egressA) {
		t.Fatal("a gateway that does not sync waits")
	}
	if got := sources["gw-b"].egress; !slices.Equal(got, []netip.Addr{egressB}) {
		t.Fatalf("gw-b syncs flows of %v", got)
	}

	// gw-a dies; the controller moves its address to gw-b, and tells it in
	// one write that gw-a holds nothing now.
	before := len(commits["gw-b"].committed())
	dB = desired("eni-b", []netip.Addr{egressA, egressB}, "gw-a", nil)
	res := syncers["gw-b"].Takeover(dB)
	if len(res) != 1 || res[0].Egress != egressA || res[0].Err != nil || res[0].Result.Created != 2 {
		t.Fatalf("takeover %+v; want gw-a's two flows created", res)
	}
	syncers["gw-b"].Update(dB)
	if again := syncers["gw-b"].Takeover(dB); len(again) != 0 {
		t.Fatalf("a second pass committed again: %+v", again)
	}
	if got := commits["gw-b"].committed()[before:]; !slices.Equal(got, []netip.Addr{egressA}) {
		t.Fatalf("committed %v", got)
	}
	if got := sources["gw-b"].egress; !slices.Equal(got, []netip.Addr{egressA, egressB}) {
		t.Fatalf("after the takeover gw-b syncs flows of %v; want both addresses", got)
	}
	// The address leaves and comes back: committed again.
	syncers["gw-b"].Update(desired("eni-b", []netip.Addr{egressB}, "gw-a", []netip.Addr{egressA}))
	if again := syncers["gw-b"].Takeover(dB); len(again) != 1 || again[0].Egress != egressA {
		t.Fatalf("an address that came back was not committed again: %+v", again)
	}
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

// The policy is the forward chain's: nodes and routed sources (and the
// nodes' NAT64 addresses, with NAT64), the excluded ranges as private, and
// a mark mask that keeps routedMark.
func TestSyncPolicy(t *testing.T) {
	cfg := dataplane.DefaultConfig()
	n := netip.MustParseAddr("10.0.1.50")
	d := &agent.Desired{Nodes: []netip.Addr{n}, Excluded: agent.DefaultExcluded, Gateway: &agent.GatewayRole{
		Routed: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")},
	}}
	p := syncPolicy(d, cfg)
	if p.MarkMask&dataplane.RoutedMark == 0 || p.MarkMask&cfg.MarkMask != cfg.MarkMask {
		t.Fatalf("mark mask %#x", p.MarkMask)
	}
	if !slices.Contains(p.Sources, netip.MustParsePrefix("10.0.1.50/32")) || !slices.Contains(p.Sources, netip.MustParsePrefix("10.0.0.0/16")) || p.NAT64.IsValid() || p.Xlat6.IsValid() {
		t.Fatalf("policy without NAT64 %+v", p)
	}
	d.Gateway.NAT64 = netip.MustParsePrefix("64:ff9b::/96")
	p = syncPolicy(d, cfg)
	if p.Xlat6 != cfg.Xlat6 || p.Xlat4 != cfg.Xlat4 || p.NAT64 != d.Gateway.NAT64 || !slices.Contains(p.Sources, netip.PrefixFrom(cfg.NodeAddr6(n), 128)) {
		t.Fatalf("policy with NAT64 %+v", p)
	}
	if !slices.Equal(p.Private, agent.DefaultExcluded) {
		t.Fatalf("private %v", p.Private)
	}
}

// A gateway unassigned while its agent runs (its node not ready, an
// instance shutting down) stops syncing before the apply that tears its
// gateway namespace down: the destroys of its flows must not reach the
// peer taking its address over, which commits from what it cached.
func TestSyncStopsBeforeTheGatewayIsTornDown(t *testing.T) {
	ca, err := statesync.NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSyncer("gw-a", 6087, dataplane.DefaultConfig(), testr.New(t))
	if err != nil {
		t.Fatal(err)
	}
	s.Listen = func(context.Context, string) (net.Listener, error) { return ln, nil }
	s.NewSource = func(netns.NsHandle, statesync.SourceConfig) FlowSource { return &fakeSource{} }
	s.NewCommitter = func(_ netns.NsHandle, c *statesync.Cache, _ logr.Logger) FlowCommitter {
		return &fakeCommitter{cache: c}
	}
	s.PeerAddr = func(string, agent.SyncPeer) string { return "127.0.0.1:1" }
	if err := s.SetCredentials(sign(t, ca, s.CSR(), "gw-a"), caPEM(ca)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	d := &agent.Desired{
		NodeIP: netip.MustParseAddr("127.0.0.1"), Excluded: agent.DefaultExcluded,
		Gateway: &agent.GatewayRole{SlotID: "eni-a", Address: netip.MustParsePrefix("10.0.9.20/24"), StateSync: &agent.StateSync{Peers: map[string]agent.SyncPeer{}}},
	}
	if err := s.Ensure(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	a := &Agent{StateSync: s, Log: logr.Discard()}
	a.stopSyncBeforeTeardown(d)
	if !s.Running() {
		t.Fatal("a gateway that still syncs was stopped")
	}
	stateSyncRunning.Set(1)
	a.stopSyncBeforeTeardown(&agent.Desired{NodeIP: d.NodeIP})
	if s.Running() {
		t.Fatal("still syncing into the apply that tears the gateway down")
	}
	// The apply after it may fail and return before syncState runs: the
	// gauge says so already.
	if got := testutil.ToFloat64(stateSyncRunning); got != 0 {
		t.Fatalf("running gauge %v after the sync stopped", got)
	}
}
