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
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netns"
)

// synLab is the lab with A running a SynRetry for egressIP.
func synLab(t *testing.T, retry bool) (*lab, *SynRetry) {
	t.Helper()
	l := newLab(t)
	// A translates as a gateway does (snat in the data path): to a random
	// port, not the client's own when free, which the re-port relies on.
	nft(t, l.a, `flush chain ip nat post
add rule ip nat post oifname "wan" snat to `+egressIP+` random
`)
	l.serve(t)
	if !retry {
		return l, nil
	}
	s := NewSynRetry(SynRetryConfig{NS: l.a, Log: testr.New(t)})
	s.SetEgress([]netip.Addr{netip.MustParseAddr(egressIP)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	// The event socket subscribes before Run reads; give it a moment.
	time.Sleep(100 * time.Millisecond)
	return l, s
}

// blackhole makes the server drop, from now on, every packet from the
// egress address on the first source port a SYN comes from: one
// connection's tuple lost, the others passing, as EKS run 49853626081
// showed the VPC do after a slot moved. A rule whose set is full stops
// (NFT_BREAK), so later ports' SYNs pass.
func blackhole(t *testing.T, ns netns.NsHandle) {
	t.Helper()
	nft(t, ns, `table inet bh {
	set first { type inet_service; size 1; flags dynamic; }
	chain in {
		type filter hook input priority filter; policy accept;
		ip saddr `+egressIP+` tcp dport 9000 tcp sport @first drop
		ip saddr `+egressIP+` tcp dport 9000 tcp flags & (syn | ack) == syn add @first { tcp sport } drop
	}
}
`)
}

// dialFrom connects from the client within timeout and returns the
// address the server saw, or the error.
func dialFrom(t *testing.T, l *lab, laddr string, timeout time.Duration) (string, time.Duration, error) {
	t.Helper()
	var seen string
	var took time.Duration
	var dialErr error
	inNS(t, l.client, func() error {
		la := netip.MustParseAddrPort(laddr)
		d := net.Dialer{Timeout: timeout, LocalAddr: net.TCPAddrFromAddrPort(la)}
		start := time.Now()
		// A failed dial is the result, not a failure of the test's
		// namespace switch, so it goes back in dialErr.
		var c net.Conn
		c, dialErr = d.DialContext(context.Background(), "tcp4", serverIP+":9000")
		took = time.Since(start)
		if c == nil {
			return nil
		}
		f := &flow{name: laddr, conn: c}
		f.r = bufio.NewReader(c)
		seen, dialErr = f.ask()
		_ = c.Close()
		return nil
	})
	return seen, took, dialErr
}

// Without the re-port, a connection whose translated tuple the network
// loses never connects: every retry keeps the tuple. The control for
// TestSynRetryNewPort, proving the blackhole holds the tuple.
func TestSynRetryControl(t *testing.T) {
	privileged(t)
	l, _ := synLab(t, false)
	blackhole(t, l.server)
	if seen, took, err := dialFrom(t, l, "10.1.0.2:40000", 2500*time.Millisecond); err == nil {
		t.Fatalf("connected through a blackholed tuple in %v, seen as %s", took, seen)
	}
}

// With it, the client's first retry leaves on a new port and connects, in
// about the client's 1 s retransmission time.
func TestSynRetryNewPort(t *testing.T) {
	privileged(t)
	l, s := synLab(t, true)
	blackhole(t, l.server)
	seen, took, err := dialFrom(t, l, "10.1.0.2:40000", 2500*time.Millisecond)
	if err != nil {
		t.Fatalf("not connected: %v (re-ported %d)", err, s.retried.Load())
	}
	if !strings.HasPrefix(seen, egressIP+":") {
		t.Fatalf("seen as %s, not from %s", seen, egressIP)
	}
	if took < 900*time.Millisecond || took > 1600*time.Millisecond {
		t.Errorf("connected after %v; want the client's first retry, about 1 s", took)
	}
	if got := s.retried.Load(); got != 1 {
		t.Errorf("re-ported %d entries, want 1", got)
	}
	t.Logf("connected after %v, seen as %s", took, seen)
}

// A connection is re-ported once: a server slower than After to answer
// every SYN still gets its later retries on one tuple.
func TestSynRetryOnce(t *testing.T) {
	privileged(t)
	l, s := synLab(t, true)
	nft(t, l.server, `table inet slow {
	chain in {
		type filter hook input priority filter; policy accept;
		ip saddr `+egressIP+` tcp dport 9000 tcp flags & (syn | ack) == syn drop
	}
}
`)
	// SYNs at 0, 1 and 3 s, all dropped: the first entry is deleted, the
	// retry's is not.
	if _, _, err := dialFrom(t, l, "10.1.0.2:40001", 3500*time.Millisecond); err == nil {
		t.Fatal("connected through a server dropping every SYN")
	}
	if got := s.retried.Load(); got != 1 {
		t.Fatalf("re-ported %d entries of one connection, want 1", got)
	}
}

// An answered connection is left alone, however long it lives.
func TestSynRetryLeavesAnsweredAlone(t *testing.T) {
	privileged(t)
	l, s := synLab(t, true)
	f := l.dial(t, "kept", "tcp4", "10.1.0.2:40002", serverIP+":9000")
	time.Sleep(2 * time.Second)
	if got := f.who(t); got != f.seen {
		t.Fatalf("the server sees the connection as %s, first %s", got, f.seen)
	}
	if got := s.retried.Load(); got != 0 {
		t.Fatalf("re-ported %d entries of answered connections", got)
	}
}
