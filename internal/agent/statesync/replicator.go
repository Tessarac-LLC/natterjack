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
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// Snapshotter returns every flow a gateway should sync now, for a resync.
// Source implements it. The returned slice is only read.
type Snapshotter interface {
	Snapshot(ctx context.Context) ([]Record, error)
}

// Peer is a gateway to stream flows to.
type Peer struct {
	// Node is the peer's node name, which its certificate must name.
	Node string
	// Addr is the peer's host:port.
	Addr string
}

// ReplicatorConfig configures the sending side.
type ReplicatorConfig struct {
	Credentials Credentials
	Source      Snapshotter
	Log         logr.Logger
	// ResyncInterval is how often each peer gets every flow again, so a
	// lost batch heals. Default 1 minute.
	ResyncInterval time.Duration
	// QueueLen bounds the batches waiting for one peer. When it is full,
	// batches for that peer are dropped and it gets a resync instead, so a
	// slow or dead peer never blocks the source. Default 64.
	QueueLen int
	// WriteTimeout bounds a write to a peer; a peer that does not take the
	// data in time is disconnected. Default 5 seconds.
	WriteTimeout time.Duration
	// DialTimeout bounds a connection and its handshake. Default 5 seconds.
	DialTimeout time.Duration
	// MinBackoff and MaxBackoff bound the wait between connection attempts
	// to a peer. Defaults 200 milliseconds and 30 seconds.
	MinBackoff, MaxBackoff time.Duration
}

// Replicator streams this gateway's flows to its peers: every batch the
// source publishes, and a full resync on every connection and every
// ResyncInterval.
type Replicator struct {
	cfg ReplicatorConfig

	mu    sync.Mutex
	ctx   context.Context //nolint:containedctx // the peers' parent, set by Run
	peers map[Peer]*peerSender
	wg    sync.WaitGroup
}

type peerSender struct {
	peer   Peer
	queue  chan []Record
	resync chan struct{}
	cancel context.CancelFunc
	// connected is set while a connection is up; connects counts them.
	connected atomic.Bool
	connects  atomic.Int64
}

// NewReplicator checks the configuration and fills in defaults.
func NewReplicator(cfg ReplicatorConfig) (*Replicator, error) {
	if err := cfg.Credentials.valid(); err != nil {
		return nil, err
	}
	if cfg.Source == nil {
		return nil, errors.New("a replicator needs a source to resync from")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.ResyncInterval, time.Minute)
	def(&cfg.WriteTimeout, 5*time.Second)
	def(&cfg.DialTimeout, 5*time.Second)
	def(&cfg.MinBackoff, 200*time.Millisecond)
	def(&cfg.MaxBackoff, 30*time.Second)
	if cfg.QueueLen <= 0 {
		cfg.QueueLen = 64
	}
	return &Replicator{cfg: cfg, peers: map[Peer]*peerSender{}}, nil
}

// Run starts the peers' senders and waits until ctx ends.
func (r *Replicator) Run(ctx context.Context) error {
	r.mu.Lock()
	r.ctx = ctx
	for _, p := range r.peers {
		r.start(p)
	}
	r.mu.Unlock()
	<-ctx.Done()
	r.mu.Lock()
	r.ctx = nil
	r.mu.Unlock()
	r.wg.Wait()
	return nil
}

// SetPeers replaces the set of peers: new ones start, gone ones stop.
func (r *Replicator) SetPeers(peers []Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := map[Peer]bool{}
	for _, p := range peers {
		want[p] = true
	}
	for p, s := range r.peers {
		if !want[p] {
			if s.cancel != nil {
				s.cancel()
			}
			delete(r.peers, p)
		}
	}
	for p := range want {
		if r.peers[p] != nil {
			continue
		}
		s := &peerSender{peer: p, queue: make(chan []Record, r.cfg.QueueLen), resync: make(chan struct{}, 1)}
		r.peers[p] = s
		if r.ctx != nil {
			r.start(s)
		}
	}
}

func (r *Replicator) start(s *peerSender) {
	ctx, cancel := context.WithCancel(r.ctx)
	s.cancel = cancel
	r.wg.Go(func() { r.send(ctx, s) })
}

// Publish queues a batch for every peer without blocking. A peer whose
// queue is full loses the batch and is marked for a resync.
func (r *Replicator) Publish(recs []Record) {
	if len(recs) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.peers {
		select {
		case s.queue <- recs:
		default:
			peerDropped.Inc()
			s.askResync()
		}
	}
}

// Resync marks every peer for a full resync, as after the source lost
// events.
func (r *Replicator) Resync() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.peers {
		s.askResync()
	}
}

// Connected reports whether a connection to peer is up.
func (r *Replicator) Connected(p Peer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.peers[p]
	return s != nil && s.connected.Load()
}

// connects returns how many connections to peer were made.
func (r *Replicator) connects(p Peer) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.peers[p]; s != nil {
		return s.connects.Load()
	}
	return 0
}

func (s *peerSender) askResync() {
	select {
	case s.resync <- struct{}{}:
	default:
	}
}

func (r *Replicator) send(ctx context.Context, s *peerSender) {
	log := r.cfg.Log.WithValues("peer", s.peer.Node, "addr", s.peer.Addr)
	backoff := r.cfg.MinBackoff
	for ctx.Err() == nil {
		c, err := r.dial(ctx, s.peer)
		if err == nil {
			s.connects.Add(1)
			s.connected.Store(true)
			var resynced bool
			resynced, err = r.stream(ctx, c, s)
			s.connected.Store(false)
			_ = c.Close()
			if resynced {
				backoff = r.cfg.MinBackoff
			}
		} else {
			dialFailures.Inc()
		}
		if ctx.Err() != nil {
			return
		}
		log.V(1).Info("state sync to peer interrupted; reconnecting", "error", err.Error(), "after", backoff)
		// Jitter spreads the reconnections of many gateways to one peer.
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter, not a secret
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, r.cfg.MaxBackoff)
	}
}

func (r *Replicator) dial(ctx context.Context, p Peer) (net.Conn, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: r.cfg.DialTimeout, KeepAlive: 15 * time.Second},
		Config:    clientTLS(r.cfg.Credentials, p.Node),
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.DialTimeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s at %s: %w", p.Node, p.Addr, err)
	}
	if tc, ok := c.(*tls.Conn).NetConn().(*net.TCPConn); ok {
		if err := tc.SetWriteBuffer(sendBuffer); err != nil {
			r.cfg.Log.Info("could not bound the send buffer to a peer", "peer", p.Node, "error", err.Error())
		}
	}
	return c, nil
}

// sendBuffer bounds the kernel's send buffer of a connection to a
// peer. Left to itself, Linux grows it to megabytes under sustained load,
// and a write that finds it full returns only when the peer has worked
// through much of that backlog: a peer that reads steadily, only slower
// than flows come, missed WriteTimeout and was cut off and fully resynced,
// which loaded it more. A small buffer keeps the backlog in the queue,
// where it is dropped and resynced (QueueLen), and leaves WriteTimeout to
// catch a peer that takes nothing. Peers are in one zone: 64 KiB per round
// trip is far more than a gateway's flows need.
const sendBuffer = 64 << 10

// stream sends a resync, then batches as they come, with a resync every
// interval and whenever one is asked for. It reports whether at least one
// resync went through, which resets the backoff.
func (r *Replicator) stream(ctx context.Context, c net.Conn, s *peerSender) (bool, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	// The receiver never writes, so a read returns only when it closed or
	// reset the connection: a restarted peer then gets its resync at once,
	// not at the next batch.
	go func() {
		_, err := io.Copy(io.Discard, c)
		if err == nil {
			err = io.EOF
		}
		cancel(fmt.Errorf("peer closed the connection: %w", err))
	}()
	w := bufio.NewWriterSize(c, 64<<10)
	var buf []byte
	flush := func() error {
		if err := c.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout)); err != nil {
			return fmt.Errorf("set deadline: %w", err)
		}
		if err := w.Flush(); err != nil {
			return fmt.Errorf("send to %s: %w", s.peer.Node, err)
		}
		return nil
	}
	write := func(t FrameType, recs []Record) error {
		for {
			n := min(len(recs), recordsPerFrame)
			var skipped int
			buf, skipped = AppendFrame(buf[:0], t, recs[:n])
			_ = skipped // a record that cannot be encoded was filtered out by the source
			// The deadline covers writes that fill the buffer and go out.
			if err := c.SetWriteDeadline(time.Now().Add(r.cfg.WriteTimeout)); err != nil {
				return fmt.Errorf("set deadline: %w", err)
			}
			if err := WriteFrame(w, buf); err != nil {
				return fmt.Errorf("send to %s: %w", s.peer.Node, err)
			}
			sentRecords.Add(float64(n - skipped))
			recs = recs[n:]
			if len(recs) == 0 {
				return nil
			}
		}
	}
	resync := func() error {
		// Batches queued before the snapshot are in it.
	drain:
		for {
			select {
			case <-s.queue:
			case <-s.resync:
			default:
				break drain
			}
		}
		snap, err := r.cfg.Source.Snapshot(ctx)
		if err != nil {
			return fmt.Errorf("snapshot for a resync: %w", err)
		}
		if err := write(FrameResyncStart, nil); err != nil {
			return err
		}
		if len(snap) > 0 {
			if err := write(FrameRecords, snap); err != nil {
				return err
			}
		}
		if err := write(FrameResyncEnd, nil); err != nil {
			return err
		}
		resyncs.Inc()
		return flush()
	}
	if err := resync(); err != nil {
		return false, err
	}
	t := time.NewTicker(r.cfg.ResyncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, fmt.Errorf("stream to %s: %w", s.peer.Node, context.Cause(ctx))
		case <-t.C:
			if err := resync(); err != nil {
				return true, err
			}
		case <-s.resync:
			if err := resync(); err != nil {
				return true, err
			}
		case recs := <-s.queue:
			if err := write(FrameRecords, recs); err != nil {
				return true, err
			}
			// Send what else is queued in the same flush.
		more:
			for {
				select {
				case recs := <-s.queue:
					if err := write(FrameRecords, recs); err != nil {
						return true, err
					}
				default:
					break more
				}
			}
			if err := flush(); err != nil {
				return true, err
			}
		}
	}
}
