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

package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func responder(t *testing.T) (*echoer, netip.AddrPort) {
	t.Helper()
	c, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := newEchoer(c)
	t.Cleanup(func() { _ = r.Close() })
	return r, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// waitFor polls cond for up to two seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestProberDetectsAndRecovers(t *testing.T) {
	live, liveAddr := responder(t)
	live.SetServing(true)
	dead, deadAddr := responder(t)
	// The mark stands in for the route: each gateway is a different socket.
	byMark := map[uint32]netip.AddrPort{1: liveAddr, 2: deadAddr}
	dial := func(ctx context.Context, mark uint32, _ netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", byMark[mark].String())
	}
	// A silent gateway is down at its threshold here.
	p := NewProber(dial, netip.MustParseAddrPort("169.254.73.2:6086")).WithNeverAnswered(0)
	defer p.Stop()
	a, b := netip.MustParseAddr("10.0.1.10"), netip.MustParseAddr("10.0.1.11")
	p.Update(map[netip.Addr]ProbeTarget{
		a: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 3},
		b: {Mark: 2, Interval: 10 * time.Millisecond, Threshold: 3},
	})

	waitFor(t, "the silent gateway to be down", func() bool { return p.Down()[b] })
	<-p.Changed()
	time.Sleep(100 * time.Millisecond)
	if p.Down()[a] {
		t.Fatal("an answering gateway was declared down")
	}

	dead.SetServing(true)
	waitFor(t, "the gateway to come back", func() bool { return !p.Down()[b] })
	<-p.Changed()

	// A gateway no longer wanted is forgotten.
	dead.SetServing(false)
	p.Update(map[netip.Addr]ProbeTarget{a: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 3}})
	time.Sleep(100 * time.Millisecond)
	if len(p.Down()) != 0 {
		t.Fatalf("down %v after the gateway was removed", p.Down())
	}
}

// Probing a down gateway at another rate keeps it down; probing it by
// another path starts it again as up.
// A gateway coming up does not answer yet: it is not down until it has
// gone unanswered for neverAnswered, or has answered once and then stopped.
func TestProberWaitsForAGatewayComingUp(t *testing.T) {
	gw, addr := responder(t)
	dial := func(ctx context.Context, _ uint32, _ netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", addr.String())
	}
	p := NewProber(dial, netip.MustParseAddrPort("169.254.73.2:6086")).WithNeverAnswered(400 * time.Millisecond)
	defer p.Stop()
	a := netip.MustParseAddr("10.0.1.10")
	p.Update(map[netip.Addr]ProbeTarget{a: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 3}})
	time.Sleep(200 * time.Millisecond)
	if p.Down()[a] {
		t.Fatal("a gateway that never answered was down before neverAnswered")
	}
	// It comes up, then stops: down at its threshold.
	gw.SetServing(true)
	time.Sleep(50 * time.Millisecond)
	gw.SetServing(false)
	start := time.Now()
	waitFor(t, "the gateway that answered and stopped to be down", func() bool { return p.Down()[a] })
	if d := time.Since(start); d >= 300*time.Millisecond {
		t.Fatalf("down after %v; want its threshold, about 40 ms", d)
	}

	// Another that never answers is down once neverAnswered has passed.
	b := netip.MustParseAddr("10.0.1.11")
	p.Update(map[netip.Addr]ProbeTarget{a: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 3}, b: {Mark: 2, Interval: 10 * time.Millisecond, Threshold: 3}})
	waitFor(t, "the gateway that never answered to be down", func() bool { return p.Down()[b] })
}

func TestProberKeepsAVerdictAcrossARateChange(t *testing.T) {
	_, deadAddr := responder(t) // never serving
	dial := func(ctx context.Context, _ uint32, _ netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", deadAddr.String())
	}
	p := NewProber(dial, netip.MustParseAddrPort("169.254.73.2:6086")).WithNeverAnswered(0)
	defer p.Stop()
	g := netip.MustParseAddr("10.0.1.11")
	p.Update(map[netip.Addr]ProbeTarget{g: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 2}})
	waitFor(t, "the gateway to be down", func() bool { return p.Down()[g] })

	// Slower, same path: still down at once, not after the slower threshold.
	p.Update(map[netip.Addr]ProbeTarget{g: {Mark: 1, Interval: time.Second, Threshold: 2}})
	if !p.Down()[g] {
		t.Fatal("a rate change brought a down gateway back up")
	}
	// Another path: up until its own probes say otherwise.
	p.Update(map[netip.Addr]ProbeTarget{g: {Mark: 2, Interval: time.Second, Threshold: 2}})
	if p.Down()[g] {
		t.Fatal("a gateway reached by another path kept the old path's verdict")
	}
}

// echoer answers probes like a gateway, in user space.
type echoer struct {
	conn    net.PacketConn
	serving atomic.Bool
	done    chan struct{}
}

func newEchoer(conn net.PacketConn) *echoer {
	r := &echoer{conn: conn, done: make(chan struct{})}
	go r.run()
	return r
}

func (r *echoer) SetServing(v bool) { r.serving.Store(v) }

func (r *echoer) Close() error {
	err := r.conn.Close()
	<-r.done
	return err //nolint:wrapcheck // closing a socket
}

func (r *echoer) run() {
	defer close(r.done)
	var b [probeLen + 1]byte
	for {
		n, from, err := r.conn.ReadFrom(b[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		if n != probeLen || string(b[:len(probeMagic)]) != probeMagic || !r.serving.Load() {
			continue
		}
		_, _ = r.conn.WriteTo(b[:n], from)
	}
}

// When a gateway went down decides when its flows are flushed: the time
// holds while it stays down, across a change of probe rate, and starts
// again only once it was back up.
func TestProberDownSince(t *testing.T) {
	r, addr := responder(t)
	dial := func(ctx context.Context, _ uint32, _ netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", addr.String())
	}
	p := NewProber(dial, netip.MustParseAddrPort("169.254.73.2:6086")).WithNeverAnswered(0)
	defer p.Stop()
	g := netip.MustParseAddr("10.0.1.11")
	before := time.Now()
	p.Update(map[netip.Addr]ProbeTarget{g: {Mark: 1, Interval: 10 * time.Millisecond, Threshold: 2}})
	waitFor(t, "the gateway to be down", func() bool { return p.Down()[g] })
	since := p.DownSince()[g]
	if since.Before(before) || since.After(time.Now()) {
		t.Fatalf("down since %v, not within the test", since)
	}
	// With the monotonic clock's reading: a step of the wall clock does not
	// move when the flush comes.
	if !strings.Contains(since.String(), "m=") {
		t.Fatalf("down since %v has no monotonic reading", since)
	}
	time.Sleep(50 * time.Millisecond)
	if got := p.DownSince()[g]; !got.Equal(since) {
		t.Fatalf("down since moved from %v to %v while the gateway stayed down", since, got)
	}
	p.Update(map[netip.Addr]ProbeTarget{g: {Mark: 1, Interval: 20 * time.Millisecond, Threshold: 2}})
	if got := p.DownSince()[g]; !got.Equal(since) {
		t.Fatalf("down since %v after a rate change, want %v", got, since)
	}
	r.SetServing(true)
	waitFor(t, "the gateway to come back", func() bool { return !p.Down()[g] })
	if _, ok := p.DownSince()[g]; ok {
		t.Fatal("a gateway back up still has a time down")
	}
	r.SetServing(false)
	waitFor(t, "the gateway to be down again", func() bool { return p.Down()[g] })
	if again := p.DownSince()[g]; !again.After(since) {
		t.Fatalf("down again since %v, not after the first time %v", again, since)
	}
}
