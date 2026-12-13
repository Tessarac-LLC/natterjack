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
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// SourceConfig configures the source side.
type SourceConfig struct {
	// NS is the gateway namespace; netns.None() means the caller's own.
	NS  netns.NsHandle
	Log logr.Logger
	// MarkMask keeps the mark bits the agent owns; other bits are not
	// synced. It must hold routedMark (0x1), which a routed flow's replies
	// need to leave by the slot (see Policy.MarkMask).
	MarkMask uint32
	// Xlat6 is the NAT64 translator's IPv6 address, zero for a pool without
	// NAT64. Flows translated to it are NAT64 flows' IPv6 legs, synced so a
	// taker gives each flow's next packet the port its IPv4 leg was synced
	// with.
	Xlat6 netip.Addr
	// BatchInterval is how often pending changes go out. Default 100 ms.
	BatchInterval time.Duration
	// MaxPending bounds the distinct flows waiting for the next batch.
	// Changes past it are dropped and counted, and the peers get a resync.
	// Default 65536.
	MaxPending int
	// MinResyncGap is the least time between two resyncs the source asks
	// for after losing changes, so a flood does not turn into a dump storm.
	// Default 5 seconds.
	MinResyncGap time.Duration
	// GainResyncDelay is how long after an egress address is added the
	// second resync goes out (see SetEgress). It must exceed the peers'
	// AllowRecheck. Default 2 seconds.
	GainResyncDelay time.Duration
}

// Sink takes the source's batches. Replicator implements it.
type Sink interface {
	// Publish takes a batch without blocking; the source does not touch it
	// again.
	Publish([]Record)
	// Resync asks for every flow to be sent again.
	Resync()
}

// Source reads the gateway namespace's conntrack: events, batched, for the
// sink, and full dumps for resyncs. It keeps only flows source-NATed to one
// of the egress addresses.
type Source struct {
	cfg    SourceConfig
	egress atomic.Pointer[map[netip.Addr]bool]

	snapMu sync.Mutex
	seq    atomic.Uint32

	// gained counts the SetEgress calls that added an address.
	gained atomic.Uint64

	// Counters for tests; the metrics carry the same.
	events, dropped, lost atomic.Uint64
}

// NewSource fills in defaults.
func NewSource(cfg SourceConfig) *Source {
	if cfg.BatchInterval <= 0 {
		cfg.BatchInterval = 100 * time.Millisecond
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 65536
	}
	if cfg.MinResyncGap <= 0 {
		cfg.MinResyncGap = 5 * time.Second
	}
	if cfg.GainResyncDelay <= 0 {
		cfg.GainResyncDelay = 2 * time.Second
	}
	s := &Source{cfg: cfg}
	s.SetEgress(nil)
	return s
}

// SetEgress replaces the egress addresses whose flows are synced: this
// gateway's own, and a slot's it took over.
//
// When the set gains an address (a takeover), every peer gets a resync at
// once and another GainResyncDelay later: until a peer's receiver has
// learned that this gateway now serves the address, it drops the
// address's flows, and the second resync sends them again once it has.
func (s *Source) SetEgress(addrs []netip.Addr) {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a.Unmap()] = true
	}
	old := s.egress.Swap(&m)
	if old == nil {
		return
	}
	for a := range m {
		if !(*old)[a] {
			s.gained.Add(1)
			return
		}
	}
}

func (s *Source) isEgress(a netip.Addr) bool {
	return (*s.egress.Load())[a] || (s.cfg.Xlat6.IsValid() && a == s.cfg.Xlat6)
}

// Snapshot dumps the namespace's conntrack and returns the synced flows.
// Every call dumps afresh: the replicator drops the batches queued before a
// resync, so the resync must hold every flow those batches named, which
// only a dump begun after the drop does. (A dump shared between resyncs
// lost the flows made between its start and a later resync's drop.)
func (s *Source) Snapshot(ctx context.Context) ([]Record, error) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	sock, err := openNetlink(s.cfg.NS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sock.Close() }()
	if err := sock.setRecvTimeout(5 * time.Second); err != nil {
		return nil, err
	}
	sock.setRcvBuf(4 << 20)
	var out []Record
	for _, family := range []uint8{afInet, afInet6} {
		for attempt := 0; ; attempt++ {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("snapshot: %w", err)
			}
			n := len(out)
			err := sock.dump(s.seq.Add(1), family, func(m nlMsg) {
				e, err := parseEntry(m.data)
				if err != nil {
					return
				}
				if r, err := e.record(OpUpdate, s.isEgress, s.cfg.MarkMask); err == nil {
					out = append(out, r)
				}
			})
			if errors.Is(err, errDumpInterrupted) && attempt < 3 {
				out = out[:n]
				continue
			}
			if err != nil {
				return nil, err
			}
			break
		}
	}
	return out, nil
}

// Run reads conntrack events until ctx ends, sending a batch to sink every
// BatchInterval.
func (s *Source) Run(ctx context.Context, sink Sink) error {
	sock, err := openNetlink(s.cfg.NS, ctEventGroups)
	if err != nil {
		return err
	}
	defer func() { _ = sock.Close() }()
	sock.setRcvBuf(8 << 20)
	if err := sock.setRecvTimeout(250 * time.Millisecond); err != nil {
		return err
	}

	var mu sync.Mutex
	pending := map[FlowKey]Record{}
	lost := false

	done := make(chan error, 1)
	go func() {
		done <- s.read(ctx, sock, func(r Record, ok bool) {
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				lost = true
				return
			}
			if _, have := pending[r.Key]; !have && len(pending) >= s.cfg.MaxPending {
				s.dropped.Add(1)
				sourceDropped.WithLabelValues("overflow").Inc()
				lost = true
				return
			}
			pending[r.Key] = r
		})
	}()

	t := time.NewTicker(s.cfg.BatchInterval)
	defer t.Stop()
	var lastResync, followUp time.Time
	seenGain := s.gained.Load()
	for {
		select {
		case err := <-done:
			return err
		case <-t.C:
		}
		gainResync := false
		if g := s.gained.Load(); g != seenGain {
			seenGain, gainResync = g, true
			followUp = time.Now().Add(s.cfg.GainResyncDelay)
		} else if !followUp.IsZero() && !time.Now().Before(followUp) {
			followUp, gainResync = time.Time{}, true
		}
		mu.Lock()
		batch := make([]Record, 0, len(pending))
		for _, r := range pending {
			batch = append(batch, r)
		}
		clear(pending)
		resync := lost && time.Since(lastResync) >= s.cfg.MinResyncGap
		if resync {
			lost = false
		}
		mu.Unlock()
		sink.Publish(batch)
		if resync || gainResync {
			lastResync = time.Now()
			sink.Resync()
		}
	}
}

// read decodes events until ctx ends. It calls fn with ok false when the
// kernel dropped events.
func (s *Source) read(ctx context.Context, sock *nlSocket, fn func(Record, bool)) error {
	for ctx.Err() == nil {
		msgs, err := sock.recv()
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EWOULDBLOCK):
			continue
		case errors.Is(err, unix.ENOBUFS):
			// The socket's buffer overflowed: events are gone, so the
			// peers need everything again.
			s.lost.Add(1)
			sourceDropped.WithLabelValues("kernel").Inc()
			fn(Record{}, false)
			continue
		case err != nil:
			return fmt.Errorf("read conntrack events: %w", err)
		}
		for _, m := range msgs {
			if m.typ>>8 != nfnlSubsysCTNetlink {
				continue
			}
			op := OpUpdate
			if m.typ&0xff == ctMsgDelete {
				op = OpDestroy
			}
			e, err := parseEntry(m.data)
			if err != nil {
				continue
			}
			r, err := e.record(op, s.isEgress, s.cfg.MarkMask)
			if err != nil {
				continue
			}
			s.events.Add(1)
			sourceEvents.Inc()
			fn(r, true)
		}
	}
	return nil
}
