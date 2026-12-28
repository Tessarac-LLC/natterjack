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
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// A probe is a 12-byte UDP datagram: a magic word and a sequence number.
// The gateway echoes it unchanged.
const (
	probeMagic = "NJP1"
	probeLen   = len(probeMagic) + 8
)

// ProbeTarget is how one gateway is probed.
type ProbeTarget struct {
	// Mark routes the probe through the tunnel to the gateway.
	Mark uint32
	// Interval between probes.
	Interval time.Duration
	// Threshold is the number of consecutive unanswered probes after which
	// the gateway is down.
	Threshold int
}

// ProbeDialer opens a socket whose packets carry mark to dst.
type ProbeDialer func(ctx context.Context, mark uint32, dst netip.AddrPort) (net.Conn, error)

// Prober probes every gateway a node may use, through the tunnel, and
// reports which are down. It decides only liveness from this node: which
// gateways exist and are ready comes from the cluster.
type Prober struct {
	dial    ProbeDialer
	dst     netip.AddrPort
	changed chan struct{}
	// neverAnswered is how long a gateway that has not answered once since
	// its probing began goes unanswered before it is down: one coming up
	// (its slot attaching, its data path not yet applied) does not answer
	// yet, and calling it down then had the controller take its egress
	// address the moment it served. One that answered is down after its
	// threshold, as before.
	neverAnswered time.Duration

	mu      sync.Mutex
	targets map[netip.Addr]*prober
}

type prober struct {
	target ProbeTarget
	cancel context.CancelFunc
	done   chan struct{}
	down   atomic.Bool
	// since is when down was last set, with the clock's monotonic reading,
	// so a step of the wall clock does not move it: how long the gateway
	// has been down decides when its flows are flushed.
	since    atomic.Pointer[time.Time]
	answered bool // it has answered since probing began (read by run only)
}

// setDown marks an up gateway down from now, and reports whether it did.
// The time is stored first, so whoever sees it down sees when.
func (t *prober) setDown(now time.Time) bool {
	t.since.Store(&now)
	return t.down.CompareAndSwap(false, true)
}

// DefaultNeverAnswered is how long a gateway that has never answered a
// node's probes goes unanswered before that node calls it down: longer than
// a slot takes to come up on EKS (10 to 30 s).
const DefaultNeverAnswered = 60 * time.Second

// NewProber probes dst, the gateway namespace's probe address, through each
// gateway's mark.
func NewProber(dial ProbeDialer, dst netip.AddrPort) *Prober {
	return &Prober{dial: dial, dst: dst, changed: make(chan struct{}, 1), targets: map[netip.Addr]*prober{}, neverAnswered: DefaultNeverAnswered}
}

// WithNeverAnswered sets how long a gateway that has never answered goes
// unanswered before it is down (DefaultNeverAnswered by default), and
// returns p. Call it before the first Update.
func (p *Prober) WithNeverAnswered(d time.Duration) *Prober {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.neverAnswered = d
	return p
}

// Changed receives a value whenever a gateway goes down or comes back.
func (p *Prober) Changed() <-chan struct{} { return p.changed }

// Down returns the gateways that stopped answering.
func (p *Prober) Down() map[netip.Addr]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[netip.Addr]bool{}
	for ip, t := range p.targets {
		if t.down.Load() {
			out[ip] = true
		}
	}
	return out
}

// DownSince returns when each gateway that stopped answering was first seen
// down: for as long as it stays down, the same time.
func (p *Prober) DownSince() map[netip.Addr]time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[netip.Addr]time.Time{}
	for ip, t := range p.targets {
		if t.down.Load() {
			out[ip] = *t.since.Load()
		}
	}
	return out
}

// Probed is how many gateways are being probed.
func (p *Prober) Probed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.targets)
}

// Update probes exactly want. A gateway whose mark changes starts again as
// up, since its path changed; one whose only change is how often it is
// probed keeps its verdict; a new gateway starts as up, since the cluster
// already says it is ready, and is down only once it answered and then
// stopped, or never answered for neverAnswered.
func (p *Prober) Update(want map[netip.Addr]ProbeTarget) {
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := map[netip.Addr]*time.Time{}
	for ip, t := range p.targets {
		if w, ok := want[ip]; !ok || w != t.target {
			t.stop()
			// Read once the prober has stopped, so a late answer counts.
			// A gateway kept down keeps when it went down.
			if ok && w.Mark == t.target.Mark && t.down.Load() {
				kept[ip] = t.since.Load()
			}
			delete(p.targets, ip)
		}
	}
	for ip, w := range want {
		if _, ok := p.targets[ip]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		since, down := kept[ip]
		t := &prober{target: w, cancel: cancel, done: make(chan struct{}), answered: down}
		t.down.Store(down)
		t.since.Store(since)
		p.targets[ip] = t
		go p.run(ctx, t, p.neverAnswered)
	}
}

// Stop ends all probing.
func (p *Prober) Stop() { p.Update(nil) }

func (t *prober) stop() {
	t.cancel()
	<-t.done
}

func (p *Prober) notify() {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *Prober) run(ctx context.Context, t *prober, neverAnswered time.Duration) {
	defer close(t.done)
	var (
		conn   net.Conn
		sent   uint64
		acked  atomic.Uint64
		misses int
	)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	tick := time.NewTicker(t.target.Interval)
	defer tick.Stop()
	start := time.Now()
	for {
		// The previous probe had one interval to come back.
		if sent > 0 {
			if acked.Load() >= sent {
				misses, t.answered = 0, true
				if t.down.CompareAndSwap(true, false) {
					p.notify()
				}
			} else if misses++; misses >= t.target.Threshold && (t.answered || time.Since(start) >= neverAnswered) && !t.down.Load() && t.setDown(time.Now()) {
				p.notify()
			}
		}
		if conn == nil {
			c, err := p.dial(ctx, t.target.Mark, p.dst)
			if err == nil {
				conn = c
				go readReplies(c, &acked)
			}
		}
		sent++
		if conn != nil {
			b := probePacket(sent)
			if _, err := conn.Write(b[:]); err != nil {
				// A route change or an ICMP error; open a fresh socket.
				_ = conn.Close()
				conn = nil
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// readReplies records the highest sequence number echoed back, until the
// socket closes.
func readReplies(c net.Conn, acked *atomic.Uint64) {
	var b [probeLen + 1]byte
	for {
		n, err := c.Read(b[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // an ICMP error reported once on a connected socket
		}
		seq, ok := parseProbe(b[:n])
		if !ok {
			continue
		}
		for {
			cur := acked.Load()
			if seq <= cur || acked.CompareAndSwap(cur, seq) {
				break
			}
		}
	}
}

// probePacket is the probe for sequence number seq: the magic, then seq.
func probePacket(seq uint64) [probeLen]byte {
	var b [probeLen]byte
	copy(b[:], probeMagic)
	binary.BigEndian.PutUint64(b[len(probeMagic):], seq)
	return b
}

// parseProbe reads the sequence number from an echoed probe, and reports
// false for anything else that reached the socket.
func parseProbe(b []byte) (uint64, bool) {
	if len(b) != probeLen || string(b[:len(probeMagic)]) != probeMagic {
		return 0, false
	}
	return binary.BigEndian.Uint64(b[len(probeMagic):]), true
}
