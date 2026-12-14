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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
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

// allowList is a live allow-list: each listed node is granted egressA and
// egressB unless set says otherwise.
type allowList struct {
	mu    sync.Mutex
	nodes map[string][]netip.Addr
}

func newAllow(nodes ...string) *allowList {
	a := &allowList{nodes: map[string][]netip.Addr{}}
	for _, n := range nodes {
		a.nodes[n] = []netip.Addr{egressA, egressB}
	}
	return a
}

func (a *allowList) allow(n string) []netip.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nodes[n]
}

func (a *allowList) set(n string, ok bool) {
	if ok {
		a.grant(n, egressA, egressB)
	} else {
		a.grant(n)
	}
}

func (a *allowList) grant(n string, egress ...netip.Addr) {
	a.mu.Lock()
	a.nodes[n] = egress
	a.mu.Unlock()
}

type receiver struct {
	cache *Cache
	addr  string
	stop  func()
	srv   *Server
}

func startServer(t *testing.T, ca *TestCA, node string, allow func(string) []netip.Addr, ln net.Listener) *receiver {
	t.Helper()
	return startServerWith(t, ca, node, allow, ln, nil)
}

func startServerWith(t *testing.T, ca *TestCA, node string, allow func(string) []netip.Addr, ln net.Listener, tweak func(*ServerConfig)) *receiver {
	t.Helper()
	cred, err := ca.Credentials(node)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewCache(CacheConfig{MaxFlows: 100000, Grace: time.Minute, Xlat6: xlat6})
	cfg := ServerConfig{
		Credentials: cred, Allow: allow, Policy: testPolicy, Cache: cache, Log: testr.New(t),
		AllowRecheck: 10 * time.Millisecond, MinSweepGap: time.Millisecond,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	s, err := NewServer(cfg)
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
	r := &receiver{cache: cache, addr: ln.Addr().String(), srv: s}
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
	refused("an IP address beside the name", client(issueIP(t, ca, "node-a", "10.0.0.5"), ca.Pool, "node-b"))
	refused("an email beside the name", client(issueWith(t, ca, func(c *x509.Certificate) {
		c.DNSNames, c.EmailAddresses = []string{"node-a"}, []string{"a@example.com"}
	}), ca.Pool, "node-b"))

	// TLS 1.2: the server ends the handshake with a protocol version
	// alert, and nothing it is sent applies.
	tls12 := client(issue(ca, "node-a"), ca.Pool, "node-b")
	tls12.MinVersion, tls12.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	applied := rx.cache.Stats().Applied
	c12, err := tlsDial(rx.addr, tls12)
	if err == nil {
		_ = c12.Close()
		t.Fatalf("TLS 1.2 accepted: version %#x", c12.ConnectionState().Version)
	}
	// The server's protocol_version alert (70), as crypto/tls reports it.
	if !strings.Contains(err.Error(), "remote error: tls: protocol version not supported") {
		t.Fatalf("TLS 1.2 refused with %v, want the protocol_version alert", err)
	}
	if n := rx.cache.Stats().Applied - applied; n != 0 {
		t.Fatalf("applied %d records over TLS 1.2", n)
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
	_, err = c.Read(b[:])
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection of a revoked node stayed open: %v", err)
	}
	// Its flows are gone with it: a revoked node's flows are never
	// committed.
	eventually(t, "the revoked node's flows to go", func() bool { return rx.cache.Len(egressA) == 0 })
	if s := rx.cache.Stats(); s.Applied != applied+1 || s.Revoked != 1 {
		t.Fatalf("stats after revocation %+v", s)
	}
	// And a new connection is refused.
	refused("revoked node", client(issue(ca, "node-a"), ca.Pool, "node-b"))
}

// issueWith signs a node certificate shaped by f.
func issueWith(t *testing.T, ca *TestCA, f func(*x509.Certificate)) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	f(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func issueIP(t *testing.T, ca *TestCA, name, ip string) *tls.Certificate {
	t.Helper()
	return issueWith(t, ca, func(c *x509.Certificate) {
		c.DNSNames, c.IPAddresses = []string{name}, []net.IP{net.ParseIP(ip)}
	})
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
	if n, err := PeerNode(issueIP(t, ca, "node-a", "10.0.0.5").Leaf); err == nil {
		t.Fatalf("a name and an IP address: accepted as %q", n)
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

// bigBatch is n distinct TCP flows, about 34 bytes each on the wire.
func bigBatch(n int) []Record {
	recs := make([]Record, n)
	for i := range recs {
		recs[i] = tcpRecord(fmt.Sprintf("10.%d.%d.%d:40000", i/62500, i/250%250, i%250+1), "198.51.100.1:443", fmt.Sprintf("192.0.2.1:%d", 1024+i))
	}
	return recs
}

// A peer that keeps reading, only slower than flows come, keeps its
// connection: what it cannot take waits in its queue, which drops it and
// resyncs, and the write timeout is for a peer that takes nothing. So the
// kernel must not hold a backlog of its own: a write that finds the socket
// full waits for the peer to work through it. On Linux the send buffer
// grew to megabytes under this load, and a busy but healthy peer missed
// the write timeout, was cut off, and got a full resync.
func TestBusyPeerBacklogStaysInTheQueue(t *testing.T) {
	const batch = 2000
	big := bigBatch(batch)
	frame, _ := AppendFrame(nil, FrameRecords, big)
	frameLen := int64(4 + len(frame))
	// The sender's buffers, measured with a peer whose receive buffer is
	// bounded and which reads 16 KiB every 25 ms.
	t.Run("send", func(t *testing.T) {
		ca := mustCA(t)
		var read atomic.Int64
		addr := readingPeer(t, ca, "node-busy", 25*time.Millisecond, &read)
		backlog := floodBusyPeer(t, ca, Peer{Node: "node-busy", Addr: addr}, big, read.Load)
		// The writer's buffer and a send and a receive buffer, with room
		// to spare: 90 to 260 KB on Linux and 610 KB on macOS, against 2.0
		// to 2.7 MB before the send buffer was bounded.
		if backlog > 1<<20 {
			t.Fatalf("%d bytes were sent and not yet read", backlog)
		}
	})
	// A server that takes 100 ms over every records frame keeps its
	// connection too. Its receive buffer is the kernel's to size, so what
	// waits there is only logged: up to 950 KB, measured under load.
	t.Run("receive", func(t *testing.T) {
		ca := mustCA(t)
		rx := startServerWith(t, ca, "node-busy", newAllow("node-a").allow, nil, func(c *ServerConfig) {
			// The policy is read for every records frame.
			c.Policy = func() Policy {
				time.Sleep(100 * time.Millisecond)
				return testPolicy()
			}
		})
		before := testutil.ToFloat64(receivedRecords)
		_ = floodBusyPeer(t, ca, Peer{Node: "node-busy", Addr: rx.addr}, big, func() int64 {
			return int64(testutil.ToFloat64(receivedRecords)-before) / batch * frameLen
		})
	})
}

// floodBusyPeer publishes batch, one frame each, every 5 ms for 4 seconds
// to a peer slower than that, checks that the peer kept its connection,
// and returns what was sent and not yet read, as read reports it.
func floodBusyPeer(t *testing.T, ca *TestCA, peer Peer, batch []Record, read func() int64) int64 {
	t.Helper()
	var mu sync.Mutex
	var interrupted []string
	r := startReplicator(t, mustCred(t, ca, "node-a"), &fakeSource{}, []Peer{peer}, func(c *ReplicatorConfig) {
		c.Log = funcr.New(func(_, args string) {
			if strings.Contains(args, "interrupted") {
				mu.Lock()
				interrupted = append(interrupted, args)
				mu.Unlock()
			}
		}, funcr.Options{Verbosity: 1})
		c.QueueLen = 4
		c.ResyncInterval = time.Hour
	})
	eventually(t, "the peer", func() bool { return r.Connected(peer) })
	frame, _ := AppendFrame(nil, FrameRecords, batch)
	sentBefore, droppedBefore := testutil.ToFloat64(sentRecords), testutil.ToFloat64(peerDropped)
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		r.Publish(batch)
	}
	// Every records frame sent was one batch; the resync before them sent
	// a few bytes, which the peer has read.
	sent := int64(testutil.ToFloat64(sentRecords)-sentBefore) / int64(len(batch)) * int64(4+len(frame))
	backlog := sent - read()
	t.Logf("%d bytes sent and not yet read", backlog)
	if testutil.ToFloat64(peerDropped) <= droppedBefore {
		t.Fatal("the peer took every batch: it was not slower than the flows")
	}
	mu.Lock()
	defer mu.Unlock()
	if n := r.connects(peer); n != 1 || len(interrupted) > 0 {
		t.Fatalf("the busy peer was connected %d times: %q", n, interrupted)
	}
	return backlog
}

// readingPeer completes TLS handshakes and then reads one TLS record (16
// KiB at most) every interval, counting what it reads in read: a peer
// that keeps taking data at a steady rate. Its receive buffer is bounded,
// so the backlog a sender builds is in its own buffers.
func readingPeer(t *testing.T, ca *TestCA, node string, every time.Duration, read *atomic.Int64) string {
	t.Helper()
	cred := mustCred(t, ca, node)
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := serverTLS(cred, func(string) bool { return true })
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Go(func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			_ = raw.(*net.TCPConn).SetReadBuffer(sendBuffer)
			c := tls.Server(raw, cfg)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				buf := make([]byte, 16<<10)
				for {
					n, err := c.Read(buf)
					read.Add(int64(n))
					if err != nil {
						return
					}
					time.Sleep(every)
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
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
		// A reconnection says why in the test's log.
		c.Log = testr.NewWithOptions(t, testr.Options{Verbosity: 1})
		c.QueueLen = 4
		// Longer than the healthy peer takes, under the race detector on a
		// starved runner, to apply the few frames the connection's bounded
		// buffers hold (64 << 10): up to a second, measured; less than
		// the default, so the stalled peer is still cut off quickly.
		c.WriteTimeout = 2 * time.Second
		c.ResyncInterval = time.Hour
	})
	eventually(t, "the healthy peer", func() bool { return r.Connected(peers[0]) })

	// Big batches fill the stalled peer's socket buffers and its queue.
	big := bigBatch(2000)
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
	if _, err := NewServer(ServerConfig{Credentials: cred, Allow: newAllow().allow, Cache: NewCache(CacheConfig{})}); err == nil {
		t.Fatal("server without a policy")
	}
	if _, err := NewReplicator(ReplicatorConfig{Credentials: cred}); err == nil {
		t.Fatal("replicator without source")
	}
}

// Connections past the handshake budget are closed at once, whoever opens
// them, and so are connections past one address's share of it.
func TestServerHandshakeBudget(t *testing.T) {
	ca := mustCA(t)
	for _, c := range []struct {
		name          string
		total, per    int
		holdsTheLimit int
	}{
		{"total", 1, 4, 1},
		{"per address", 16, 2, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, nil, func(cfg *ServerConfig) {
				cfg.MaxHandshakes, cfg.MaxHandshakesPerIP = c.total, c.per
				cfg.HandshakeTimeout = time.Minute
			})
			for range c.holdsTheLimit {
				hold, err := dial(rx.addr) // holds a slot in its handshake
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = hold.Close() }()
			}
			before := testutil.ToFloat64(refusedPeers.WithLabelValues("limit"))
			eventually(t, "a refused connection", func() bool {
				c, err := dial(rx.addr)
				if err == nil {
					_ = c.Close()
				}
				return testutil.ToFloat64(refusedPeers.WithLabelValues("limit")) > before
			})
		})
	}
}

// A client that never finishes its handshake gives its slot back at the
// handshake deadline.
func TestServerHandshakeDeadline(t *testing.T) {
	ca := mustCA(t)
	rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, nil, func(cfg *ServerConfig) {
		cfg.MaxHandshakes, cfg.HandshakeTimeout = 1, 200*time.Millisecond
	})
	hold, err := dial(rx.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	_ = hold.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	start := time.Now()
	_, err = hold.Read(b[:])
	var ne net.Error
	switch {
	case err == nil:
		t.Fatal("the server sent to a silent client")
	case errors.As(err, &ne) && ne.Timeout():
		t.Fatal("the server never closed a silent client")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("closed after %v", d)
	}
	if err := sendOne(t, rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b")); err == nil {
		t.Fatal("sendOne: the server never closed")
	}
	eventually(t, "node-a's flow", func() bool { return rx.cache.Len(egressA) == 1 })
}

// One allowed node cannot hold every connection: past its share its older
// connections close, and another node still gets through.
func TestServerConnectionsPerNode(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a", "node-c").allow, nil)
	a := clientTLS(mustCred(t, ca, "node-a"), "node-b")
	before := testutil.ToFloat64(refusedPeers.WithLabelValues("node-limit"))
	var conns []*tls.Conn
	for i := range 64 {
		c, err := tlsDial(rx.addr, a)
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		conns = append(conns, c)
		defer func() { _ = c.Close() }()
		// The server takes the client's certificate after the client's
		// handshake returns; a frame read is the proof.
		payload, _ := AppendFrame(nil, FrameResyncStart, nil)
		if err := WriteFrame(c, payload); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "node-a's older connections to close", func() bool {
		return testutil.ToFloat64(refusedPeers.WithLabelValues("node-limit"))-before == 62
	})
	// The two newest are open: a frame they send applies.
	for _, c := range conns[62:] {
		payload, _ := AppendFrame(nil, FrameRecords, []Record{udpRecord(fmt.Sprintf("10.0.0.%d:1000", len(conns)), "198.51.100.1:53", "192.0.2.1:1000")})
		if err := WriteFrame(c, payload); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "node-a's newest connection's flow", func() bool { return rx.cache.Len(egressA) == 1 })
	// node-c gets through.
	cc, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, "node-c"), "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	payload, _ := AppendFrame(nil, FrameRecords, []Record{udpRecord("10.0.0.9:1000", "198.51.100.1:53", "192.0.2.2:1000")})
	if err := WriteFrame(cc, payload); err != nil {
		t.Fatal(err)
	}
	eventually(t, "node-c's flow", func() bool { return rx.cache.Len(egressB) == 1 })
}

// A peer that sends resync ends in a loop sweeps at most once per
// MinSweepGap.
func TestServerThrottlesSweeps(t *testing.T) {
	ca := mustCA(t)
	rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, nil, func(cfg *ServerConfig) {
		cfg.MinSweepGap = time.Hour
	})
	c, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	before := testutil.ToFloat64(sweepsThrottled)
	end, _ := AppendFrame(nil, FrameResyncEnd, nil)
	for range 100 {
		if err := WriteFrame(c, end); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the throttled sweeps", func() bool { return testutil.ToFloat64(sweepsThrottled)-before == 99 })
}

// flakyListener fails its first accepts as a process out of file
// descriptors does.
type flakyListener struct {
	net.Listener
	fails atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// Serve goes on after accept errors that pass, and stops only when its
// listener is closed.
func TestServeSurvivesAcceptErrors(t *testing.T) {
	ca := mustCA(t)
	inner, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner}
	ln.fails.Store(5)
	before := testutil.ToFloat64(acceptErrors)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, ln)
	_ = sendOne(t, rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	eventually(t, "a flow after the accept errors", func() bool { return rx.cache.Len(egressA) == 1 })
	if n := testutil.ToFloat64(acceptErrors) - before; n != 5 {
		t.Fatalf("counted %v accept errors, want 5", n)
	}

	// A listener closed under Serve ends it with an error.
	cred := mustCred(t, ca, "node-b")
	s, err := NewServer(ServerConfig{Credentials: cred, Allow: newAllow().allow, Policy: testPolicy, Cache: NewCache(CacheConfig{})})
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), ln2) }()
	time.Sleep(50 * time.Millisecond)
	_ = ln2.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve went on with a closed listener")
	}
}

// The receiver drops, and counts, records of flows its own gateway would
// not have let out, before they reach the cache, and masks the mark and
// bounds the timeout of those it keeps.
func TestServerDropsRecordsOutsidePolicy(t *testing.T) {
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	c, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	outside := udpRecord("203.0.113.9:1000", "198.51.100.1:53", "192.0.2.1:1000")
	private := udpRecord("10.0.0.5:1000", "192.168.1.1:53", "192.0.2.1:1001")
	good := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1002")
	good.Mark, good.Timeout = 0xffffffff, ^uint32(0)
	before := testutil.ToFloat64(cacheRejected.WithLabelValues("policy"))
	payload, _ := AppendFrame(nil, FrameRecords, []Record{outside, private, good})
	if err := WriteFrame(c, payload); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the admitted flow", func() bool { return rx.cache.Len(egressA) == 1 })
	if n := testutil.ToFloat64(cacheRejected.WithLabelValues("policy")) - before; n != 2 {
		t.Fatalf("%v records refused by policy, want 2", n)
	}
	got := rx.cache.Flows(egressA, time.Now())[0]
	if got.Key != good.Key || got.Mark != testPolicy().MarkMask || got.Timeout != 120 {
		t.Fatalf("cached %+v", got.Record)
	}
}

// A node's flows go when it loses its egress address even after its
// connection is gone, as after it died; until then they stay for a
// takeover.
func TestDisconnectedPeerLosesItsFlows(t *testing.T) {
	ca := mustCA(t)
	allow := newAllow("node-a")
	rx := startServer(t, ca, "node-b", allow.allow, nil)
	_ = sendOne(t, rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	eventually(t, "node-a's flow", func() bool { return rx.cache.Len(egressA) == 1 })
	time.Sleep(50 * time.Millisecond) // several rechecks with node-a still granted
	if rx.cache.Len(egressA) != 1 {
		t.Fatal("a disconnected node's flows went while it was still granted")
	}
	allow.grant("node-a", egressB)
	eventually(t, "node-a's flows for egressA to go", func() bool { return rx.cache.Len(egressA) == 0 })
	if p := rx.cache.Peers(); len(p) != 1 {
		t.Fatalf("peers %v", p)
	}
	allow.set("node-a", false)
	eventually(t, "node-a to be forgotten", func() bool { return len(rx.cache.Peers()) == 0 })
}

// A resync end that comes within MinSweepGap of the last sweep is swept
// for once the gap has passed, not skipped: a flow the second resync did
// not name goes.
func TestServerPostponesThrottledSweep(t *testing.T) {
	ca := mustCA(t)
	rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, nil, func(cfg *ServerConfig) {
		cfg.MinSweepGap = 300 * time.Millisecond
	})
	c, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	kept := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")
	gone := udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1001")
	resync := func(recs ...Record) {
		for _, f := range [][]byte{
			func() []byte { b, _ := AppendFrame(nil, FrameResyncStart, nil); return b }(),
			func() []byte { b, _ := AppendFrame(nil, FrameRecords, recs); return b }(),
			func() []byte { b, _ := AppendFrame(nil, FrameResyncEnd, nil); return b }(),
		} {
			if err := WriteFrame(c, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := testutil.ToFloat64(sweepsThrottled)
	resync(kept, gone)
	resync(kept) // at once: throttled
	eventually(t, "the throttled resync end", func() bool { return testutil.ToFloat64(sweepsThrottled) > before })
	start := time.Now()
	eventually(t, "the postponed sweep", func() bool { return rx.cache.Len(egressA) == 1 })
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("swept after %v", d)
	}
	if fl := rx.cache.Flows(egressA, time.Now()); fl[0].Key != kept.Key {
		t.Fatalf("kept %+v", fl[0].Record)
	}
}

// Peers' addresses have handshake slots no other client can take: four
// addresses holding every general slot, and every per-address one, do not
// keep a peer out.
func TestHandshakeBudgetReservesPeers(t *testing.T) {
	ca := mustCA(t)
	raw, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &fakeIPListener{Listener: raw}
	rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, ln, func(cfg *ServerConfig) {
		cfg.PeerAddr = func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") }
		cfg.HandshakeTimeout = 5 * time.Second
	})
	cfg := clientTLS(mustCred(t, ca, "node-a"), "node-b")
	port := 21000
	attempt := func(n int) int {
		ok := 0
		for range n {
			port++
			if peerAccepted(rx.addr, port, cfg) {
				ok++
			}
		}
		return ok
	}
	if got := attempt(5); got != 5 {
		t.Fatalf("baseline: %d/5", got)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := dial(rx.addr)
				if err != nil {
					continue
				}
				var b [1]byte
				_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
				_, _ = c.Read(b[:])
				_ = c.Close()
			}
		})
	}
	time.Sleep(time.Second)
	before := testutil.ToFloat64(refusedPeers.WithLabelValues("limit"))
	got := attempt(20)
	close(stop)
	wg.Wait()
	if testutil.ToFloat64(refusedPeers.WithLabelValues("limit")) == before {
		t.Fatal("the attack held no slots: the test proves nothing")
	}
	if got != 20 {
		t.Fatalf("under attack from 4 unauthenticated addresses: %d/20 peer connections accepted", got)
	}
}

// fakeIPListener makes every connection but those from local ports 21000
// to 21999 (the peer's, below every system's ephemeral range, which the
// attackers' connections come from) look as if it came from one of four other
// addresses.
type fakeIPListener struct {
	net.Listener
	n atomic.Int64
}

type fakeIPConn struct {
	net.Conn
	ra net.Addr
}

func (c fakeIPConn) RemoteAddr() net.Addr { return c.ra }

func (l *fakeIPListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return c, err
	}
	p := c.RemoteAddr().(*net.TCPAddr).Port
	if p >= 21000 && p < 22000 {
		return c, nil
	}
	i := l.n.Add(1) % 4
	return fakeIPConn{c, &net.TCPAddr{IP: net.IPv4(10, 9, 0, byte(i+1)), Port: p}}, nil
}

// peerAccepted connects from port as node-a and reports whether the
// server kept the connection after a frame: with TLS 1.3 its verdict on
// the client comes after the client's handshake returns.
func peerAccepted(addr string, port int, cfg *tls.Config) bool {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, Timeout: time.Second}
	c, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	tc := tls.Client(c, cfg)
	_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
	if err := tc.HandshakeContext(context.Background()); err != nil {
		return false
	}
	payload, _ := AppendFrame(nil, FrameRecords, []Record{udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")})
	if err := WriteFrame(tc, payload); err != nil {
		return false
	}
	_ = tc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var b [1]byte
	_, err = tc.Read(b[:])
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() // still open: accepted
}

// An IPv6 client is counted by its /64, which one host can fill; a peer's
// address by itself.
func TestHandshakeKeys(t *testing.T) {
	s := &Server{cfg: ServerConfig{PeerAddr: func(a netip.Addr) bool { return a == netip.MustParseAddr("2001:db8:1::5") }}}
	for _, c := range []struct {
		ip, key string
		peer    bool
	}{
		{"10.0.0.5", "10.0.0.5", false},
		{"2001:db8:2::1:2:3:4", "2001:db8:2::", false},
		{"2001:db8:2::ffff", "2001:db8:2::", false},
		{"2001:db8:1::5", "2001:db8:1::5", true},
		{"2001:db8:1::6", "2001:db8:1::", false},
	} {
		key, peer := s.handshakeKey(netip.MustParseAddr(c.ip))
		if key.String() != c.key || peer != c.peer {
			t.Errorf("%s: %s %v, want %s %v", c.ip, key, peer, c.key, c.peer)
		}
	}
}
