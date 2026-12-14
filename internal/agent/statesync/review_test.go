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

// Regression tests for the second review of the state sync transport.

import (
	"crypto/tls"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// A2: a handshake gives back exactly the budget it took, even when the
// peer list changes while it is in flight.
func TestReviewHandshakeBudgetSurvivesPeerListChanges(t *testing.T) {
	var isPeer atomic.Bool
	ca := mustCA(t)
	s, err := NewServer(ServerConfig{
		Credentials: mustCred(t, ca, "node-b"), Allow: newAllow("node-a").allow, Policy: testPolicy,
		Cache: NewCache(CacheConfig{}), PeerAddr: func(netip.Addr) bool { return isPeer.Load() },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 * s.cfg.MaxHandshakes {
		ip := netip.AddrFrom4([4]byte{10, 9, 0, byte(i + 1)})
		isPeer.Store(i%2 == 1) // listed as a peer, or no longer, mid-handshake
		h, ok := s.startHandshake(ip)
		if !ok {
			t.Fatalf("handshake %d refused with none in flight (general budget %d in use)", i, s.handshakes)
		}
		isPeer.Store(i%2 == 0)
		s.endHandshake(h)
	}
	if s.handshakes != 0 || len(s.perIP) != 0 {
		t.Fatalf("with no handshake in flight: general budget %d in use, per-address %v", s.handshakes, s.perIP)
	}
}

// A1: a resync that starts after the controller grants a node a new
// address keeps that address's records, and counts for it; one whose
// grants were read before the grant does not count for it.
func TestReviewResyncAfterAGrantKeepsItsRecords(t *testing.T) {
	ca := mustCA(t)
	allow := newAllow()
	allow.grant("node-a", egressB)
	rx := startServerWith(t, ca, "node-b", allow.allow, nil, func(c *ServerConfig) { c.AllowRecheck = time.Second })
	c, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, "node-a"), "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	send := func(ft FrameType, recs []Record) {
		t.Helper()
		b, _ := AppendFrame(nil, ft, recs)
		if err := WriteFrame(c, b); err != nil {
			t.Fatal(err)
		}
	}
	send(FrameResyncStart, nil)
	send(FrameResyncEnd, nil)
	waitFor(t, func() bool { return !rx.srv.LastResync("node-a").IsZero() })
	before := rx.srv.LastResync("node-a")
	// The controller gives node-a egressA (a takeover): granted now, well
	// within the connection's AllowRecheck.
	allow.grant("node-a", egressA, egressB)
	granted := time.Now()
	send(FrameResyncStart, nil)
	send(FrameRecords, []Record{tcpRecord("10.0.0.5:40000", "198.51.100.1:443", egressA.String()+":40000")})
	send(FrameResyncEnd, nil)
	waitFor(t, func() bool { return rx.srv.LastResync("node-a").After(before) })
	if n := rx.cache.Len(egressA); n != 1 {
		t.Fatalf("a resync after the grant cached %d flows of the granted address (not owned: %d); want 1", n, rx.cache.Stats().NotOwned)
	}
	if !rx.srv.LastResync("node-a").After(granted) {
		t.Fatalf("the resync that read the new grant is dated %v, before the grant at %v", rx.srv.LastResync("node-a"), granted)
	}
}

// A6: an open connection whose peer certificate expires is closed.
func TestReviewExpiredPeerCertificateEndsTheConnection(t *testing.T) {
	ca := mustCA(t)
	rx := startServerWith(t, ca, "node-b", newAllow("node-a").allow, nil, nil)
	cert, err := ca.Issue(1500*time.Millisecond, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	cred := mustCred(t, ca, "node-a")
	cred.Certificate = func() (*tls.Certificate, error) { return cert, nil }
	c, err := tlsDial(rx.addr, clientTLS(cred, "node-b"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	b, _ := AppendFrame(nil, FrameResyncStart, nil)
	if err := WriteFrame(c, b); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read on a connection whose certificate expired: %v; want it closed by the server (EOF) within seconds", err)
	}
	if !time.Now().After(cert.Leaf.NotAfter) {
		t.Fatalf("closed before the certificate expired at %v", cert.Leaf.NotAfter)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
