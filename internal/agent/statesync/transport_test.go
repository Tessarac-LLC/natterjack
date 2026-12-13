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

package statesync

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func listen(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", addr)
}

func dial(addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(context.Background(), "tcp", addr)
}

func tlsDial(addr string, cfg *tls.Config) (*tls.Conn, error) {
	d := tls.Dialer{Config: cfg}
	c, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// fakeSource is a Snapshotter whose flows a test sets.
type fakeSource struct {
	mu    sync.Mutex
	recs  []Record
	calls atomic.Int64
}

func (f *fakeSource) set(recs ...Record) {
	f.mu.Lock()
	f.recs = recs
	f.mu.Unlock()
}

func (f *fakeSource) Snapshot(context.Context) ([]Record, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.recs), nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// allowList is a live allow-list.
type allowList struct {
	mu    sync.Mutex
	nodes map[string]bool
}

func newAllow(nodes ...string) *allowList {
	a := &allowList{nodes: map[string]bool{}}
	for _, n := range nodes {
		a.nodes[n] = true
	}
	return a
}

func (a *allowList) allow(n string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nodes[n]
}

func (a *allowList) set(n string, ok bool) {
	a.mu.Lock()
	a.nodes[n] = ok
	a.mu.Unlock()
}

type receiver struct {
	cache *Cache
	addr  string
	stop  func()
}

func startServer(t *testing.T, ca *TestCA, node string, allow func(string) bool, ln net.Listener) *receiver {
	t.Helper()
	cred, err := ca.Credentials(node)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewCache(100000, time.Minute)
	s, err := NewServer(ServerConfig{Credentials: cred, Allow: allow, Cache: cache, Log: testr.New(t), AllowRecheck: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if ln == nil {
		if ln, err = listen("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Serve(ctx, ln); err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	r := &receiver{cache: cache, addr: ln.Addr().String()}
	r.stop = sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(r.stop)
	return r
}

func startReplicator(t *testing.T, cred Credentials, src Snapshotter, peers []Peer, tweak func(*ReplicatorConfig)) *Replicator {
	t.Helper()
	cfg := ReplicatorConfig{Credentials: cred, Source: src, Log: testr.New(t), MinBackoff: 10 * time.Millisecond, MaxBackoff: 100 * time.Millisecond}
	if tweak != nil {
		tweak(&cfg)
	}
	r, err := NewReplicator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.SetPeers(peers)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

func mustCA(t *testing.T) *TestCA {
	t.Helper()
	ca, err := NewTestCA()
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func mustCred(t *testing.T, ca *TestCA, node string) Credentials {
	t.Helper()
	c, err := ca.Credentials(node)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStreamResyncAndBatches(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	src := &fakeSource{}
	first := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")
	src.set(first)
	peer := Peer{Node: "node-b", Addr: rx.addr}
	r := startReplicator(t, mustCred(t, ca, "node-a"), src, []Peer{peer}, func(c *ReplicatorConfig) { c.ResyncInterval = time.Hour })

	eventually(t, "the resync on connect", func() bool { return rx.cache.Len(egressA) == 1 })
	got := rx.cache.Flows(egressA, time.Now())
	if got[0].Record != first {
		t.Fatalf("cached %+v", got[0].Record)
	}

	// Batches: one new flow, then its destroy.
	second := tcpRecord("10.0.0.6:40000", "198.51.100.1:443", "192.0.2.1:40001")
	r.Publish([]Record{second})
	eventually(t, "the batch", func() bool { return rx.cache.Len(egressA) == 2 })
	d := second
	d.Op = OpDestroy
	r.Publish([]Record{d})
	eventually(t, "the destroy", func() bool { return rx.cache.Len(egressA) == 1 })

	// A resync that no longer names first sweeps it.
	third := udpRecord("10.0.0.7:1000", "198.51.100.1:53", "192.0.2.2:1000")
	src.set(third)
	r.Resync()
	eventually(t, "the sweep", func() bool { return rx.cache.Len(egressA) == 0 && rx.cache.Len(egressB) == 1 })
}

func TestPeriodicResyncHealsALostBatch(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	src := &fakeSource{}
	startReplicator(t, mustCred(t, ca, "node-a"), src, []Peer{{Node: "node-b", Addr: rx.addr}},
		func(c *ReplicatorConfig) { c.ResyncInterval = 50 * time.Millisecond })
	eventually(t, "a first resync", func() bool { return src.calls.Load() >= 1 })
	// The flow is never published, as if its batch were lost.
	src.set(udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000"))
	eventually(t, "the periodic resync", func() bool { return rx.cache.Len(egressA) == 1 })
}

func TestReconnectResyncs(t *testing.T) {
	ca := mustCA(t)
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, ln)
	src := &fakeSource{}
	src.set(udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000"))
	peer := Peer{Node: "node-b", Addr: addr}
	r := startReplicator(t, mustCred(t, ca, "node-a"), src, []Peer{peer}, func(c *ReplicatorConfig) { c.ResyncInterval = time.Hour })
	eventually(t, "the first connection", func() bool { return rx.cache.Len(egressA) == 1 })
	rx.stop()
	eventually(t, "the disconnect", func() bool { return !r.Connected(peer) })

	// The receiver comes back empty, as after a restart.
	ln2, err := listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	rx2 := startServer(t, ca, "node-b", newAllow("node-a").allow, ln2)
	eventually(t, "the resync after reconnecting", func() bool { return rx2.cache.Len(egressA) == 1 })
}

// handshake dials srv with cfg and reports whether a frame it then sends is
// applied, which is the only proof the server accepted the peer: with TLS
// 1.3 a client's handshake returns before the server checks its
// certificate.
func sendOne(t *testing.T, addr string, cfg *tls.Config) error {
	t.Helper()
	c, err := tlsDial(addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	payload, _ := AppendFrame(nil, FrameRecords, []Record{udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")})
	if err := WriteFrame(c, payload); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, err = c.Read(b[:]) // the server never writes: an error means it closed
	return err
}

func TestTLSIdentityChecks(t *testing.T) {
	ca := mustCA(t)
	allow := newAllow("node-a")
	rx := startServer(t, ca, "node-b", allow.allow, nil)
	other := mustCA(t)

	client := func(cert *tls.Certificate, roots *x509.CertPool, server string) *tls.Config {
		return clientTLS(Credentials{
			Certificate: func() (*tls.Certificate, error) { return cert, nil },
			Roots:       func() *x509.CertPool { return roots },
		}, server)
	}
	issue := func(ca *TestCA, names ...string) *tls.Certificate {
		c, err := ca.Issue(time.Hour, names...)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	expired, err := ca.Issue(-time.Minute, "node-a")
	if err != nil {
		t.Fatal(err)
	}

	refused := func(name string, cfg *tls.Config) {
		t.Helper()
		before := testutil.ToFloat64(refusedPeers.WithLabelValues("handshake"))
		applied := rx.cache.Stats().Applied
		_ = sendOne(t, rx.addr, cfg)
		if n := rx.cache.Stats().Applied - applied; n != 0 {
			t.Fatalf("%s: the server applied %d records", name, n)
		}
		eventually(t, name+" counted", func() bool {
			return testutil.ToFloat64(refusedPeers.WithLabelValues("handshake")) > before
		})
	}
	refused("unlisted node", client(issue(ca, "node-x"), ca.Pool, "node-b"))
	refused("another CA", client(issue(other, "node-a"), ca.Pool, "node-b"))
	refused("two names", client(issue(ca, "node-a", "node-x"), ca.Pool, "node-b"))
	refused("expired", client(expired, ca.Pool, "node-b"))
	refused("no certificate", &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "node-b", RootCAs: ca.Pool})
	tls12 := client(issue(ca, "node-a"), ca.Pool, "node-b")
	tls12.MinVersion, tls12.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if err := sendOne(t, rx.addr, tls12); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}

	// The client refuses a server whose certificate names another node,
	// or one from another CA.
	if _, err := tlsDial(rx.addr, client(issue(ca, "node-a"), ca.Pool, "node-c")); err == nil {
		t.Fatal("client accepted a server certificate for another node")
	}
	if _, err := tlsDial(rx.addr, client(issue(ca, "node-a"), other.Pool, "node-b")); err == nil {
		t.Fatal("client accepted a server from another CA")
	}

	// The listed node gets through, and the check is live: dropped from
	// the list, its connection is closed and its frames no longer apply.
	good := client(issue(ca, "node-a"), ca.Pool, "node-b")
	c, err := tlsDial(rx.addr, good)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	send := func(r Record) error {
		payload, _ := AppendFrame(nil, FrameRecords, []Record{r})
		return WriteFrame(c, payload)
	}
	if err := send(udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the allowed node's record", func() bool { return rx.cache.Len(egressA) == 1 })
	allow.set("node-a", false)
	time.Sleep(20 * time.Millisecond) // past AllowRecheck
	_ = send(udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1001"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("connection of a revoked node stayed open")
	}
	if n := rx.cache.Len(egressA); n != 1 {
		t.Fatalf("a revoked node's record applied: %d flows", n)
	}
	// And a new connection is refused.
	refused("revoked node", client(issue(ca, "node-a"), ca.Pool, "node-b"))
}

func TestPeerNode(t *testing.T) {
	ca := mustCA(t)
	for _, names := range [][]string{nil, {"a", "b"}, {""}} {
		c, err := ca.Issue(time.Hour, names...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := PeerNode(c.Leaf); err == nil {
			t.Fatalf("%q: accepted as %q", names, n)
		}
	}
	c, _ := ca.Issue(time.Hour, "node-a")
	if n, err := PeerNode(c.Leaf); err != nil || n != "node-a" {
		t.Fatalf("%q %v", n, err)
	}
}

// A malformed frame or an oversized length closes the connection without
// touching the cache.
func TestServerClosesOnProtocolErrors(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	cred := mustCred(t, ca, "node-a")
	for name, raw := range map[string][]byte{
		"bad version": {0, 0, 0, 2, 9, 1},
		"bad record":  append([]byte{0, 0, 0, 7}, Version, byte(FrameRecords), 0, 0, 0, 1, 0xee),
		"too long":    binary.BigEndian.AppendUint32(nil, MaxFrameSize+1),
		"zero length": {0, 0, 0, 0},
	} {
		before := testutil.ToFloat64(refusedPeers.WithLabelValues("protocol"))
		c, err := tlsDial(rx.addr, clientTLS(cred, "node-b"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(raw); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if _, err := c.Read(b[:]); err == nil {
			t.Fatalf("%s: connection stayed open", name)
		}
		var ne net.Error
		timedOut := errors.As(err, &ne) && ne.Timeout()
		_ = c.Close()
		if timedOut {
			t.Fatalf("%s: the server did not close", name)
		}
		if name == "bad version" || name == "bad record" {
			if testutil.ToFloat64(refusedPeers.WithLabelValues("protocol")) <= before {
				t.Fatalf("%s: not counted", name)
			}
		}
	}
	if n := rx.cache.Stats().Applied; n != 0 {
		t.Fatalf("applied %d", n)
	}
}

// stalledPeer completes TLS handshakes and then never reads, like a peer
// whose agent hangs.
func stalledPeer(t *testing.T, ca *TestCA, node string) string {
	t.Helper()
	cred := mustCred(t, ca, node)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS(cred, func(string) bool { return true }))
	if err != nil {
		t.Fatal(err)
	}
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).HandshakeContext(context.Background())
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String()
}

// A slow peer and a dead one never block the source: Publish returns at
// once, drops what their queues cannot hold, and counts it, while a healthy
// peer gets every flow.
func TestBackpressure(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-ok", newAllow("node-a").allow, nil)
	stalled := stalledPeer(t, ca, "node-slow")
	dead, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	src := &fakeSource{}
	peers := []Peer{{Node: "node-ok", Addr: rx.addr}, {Node: "node-slow", Addr: stalled}, {Node: "node-dead", Addr: deadAddr}}
	r := startReplicator(t, mustCred(t, ca, "node-a"), src, peers, func(c *ReplicatorConfig) {
		c.QueueLen = 4
		c.WriteTimeout = 200 * time.Millisecond
		c.ResyncInterval = time.Hour
	})
	eventually(t, "the healthy peer", func() bool { return r.Connected(peers[0]) })

	// Big batches fill the stalled peer's socket buffers and its queue.
	big := make([]Record, 2000)
	for i := range big {
		big[i] = tcpRecord(fmt.Sprintf("10.%d.%d.%d:40000", i/62500, i/250%250, i%250+1), "198.51.100.1:443", fmt.Sprintf("192.0.2.1:%d", 1024+i))
	}
	before := testutil.ToFloat64(peerDropped)
	start := time.Now()
	for range 200 {
		r.Publish(big)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Publish blocked for %v", d)
	}
	if testutil.ToFloat64(peerDropped) <= before {
		t.Fatal("no drops counted for the slow and dead peers")
	}
	// The healthy peer still has everything: whatever its queue dropped,
	// the resync it was owed brings back.
	src.set(big...)
	eventually(t, "the healthy peer to hold every flow", func() bool { return rx.cache.Len(egressA) == len(big) })
	// The stalled peer is cut off by the write timeout and retried.
	// Sustained load fills its socket buffers, however large the system
	// makes them.
	eventually(t, "the stalled peer to be cut off and retried", func() bool {
		start := time.Now()
		r.Publish(big)
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Fatalf("Publish blocked for %v", d)
		}
		return r.connects(peers[1]) >= 2
	})
	if r.connects(peers[0]) != 1 {
		t.Fatalf("the healthy peer was reconnected %d times", r.connects(peers[0])-1)
	}
}

func TestSetPeersStopsAndStarts(t *testing.T) {
	ca := mustCA(t)
	rx1 := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	rx2 := startServer(t, ca, "node-c", newAllow("node-a").allow, nil)
	src := &fakeSource{}
	src.set(udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000"))
	p1, p2 := Peer{Node: "node-b", Addr: rx1.addr}, Peer{Node: "node-c", Addr: rx2.addr}
	r := startReplicator(t, mustCred(t, ca, "node-a"), src, []Peer{p1}, nil)
	eventually(t, "peer 1", func() bool { return rx1.cache.Len(egressA) == 1 })
	r.SetPeers([]Peer{p2})
	eventually(t, "peer 2", func() bool { return rx2.cache.Len(egressA) == 1 })
	eventually(t, "peer 1 to stop", func() bool { return !r.Connected(p1) })
}

func TestConfigChecks(t *testing.T) {
	if _, err := NewServer(ServerConfig{}); err == nil {
		t.Fatal("server without credentials")
	}
	ca := mustCA(t)
	cred := mustCred(t, ca, "n")
	if _, err := NewServer(ServerConfig{Credentials: cred}); err == nil {
		t.Fatal("server without allow and cache")
	}
	if _, err := NewReplicator(ReplicatorConfig{Credentials: cred}); err == nil {
		t.Fatal("replicator without source")
	}
}

// Connections past MaxConns are closed at once.
func TestServerConnectionLimit(t *testing.T) {
	ca := mustCA(t)
	cred := mustCred(t, ca, "node-b")
	s, err := NewServer(ServerConfig{Credentials: cred, Allow: func(string) bool { return true }, Cache: NewCache(10, time.Minute), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()
	hold, err := dial(ln.Addr().String()) // holds the one slot in its handshake
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	before := testutil.ToFloat64(refusedPeers.WithLabelValues("limit"))
	eventually(t, "a refused connection", func() bool {
		c, err := dial(ln.Addr().String())
		if err == nil {
			_ = c.Close()
		}
		return testutil.ToFloat64(refusedPeers.WithLabelValues("limit")) > before
	})
}
