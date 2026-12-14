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
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// ServerConfig configures the receiving side.
type ServerConfig struct {
	Credentials Credentials
	// Allow returns the egress addresses a node may sync flows for now: the
	// addresses of the slots of this gateway's pool it serves. A node with
	// none is refused, and its connection closed. It is asked at the
	// handshake, and at least every AllowRecheck for every node the cache
	// holds flows of, connected or not: a node's flows for an address it no
	// longer has are dropped (Cache.Grant).
	//
	// So a takeover finds its flows, Allow must keep returning a dead
	// node's address until this gateway's Commit of it has returned, or
	// until another node serves the slot: the flows of a gateway that died
	// are exactly what its taker commits.
	Allow func(node string) []netip.Addr
	// Policy returns the flows this gateway accepts from peers (see Policy);
	// records outside it are dropped and counted before they reach the
	// cache. It is read for every records frame.
	Policy func() Policy
	Cache  *Cache
	Log    logr.Logger
	// IdleTimeout closes a connection that sent nothing for this long. A
	// sender resyncs every minute, so a live one is never idle that long.
	// Default 3 minutes.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds the TLS handshake. Default 3 seconds.
	HandshakeTimeout time.Duration
	// AllowRecheck is how often nodes are checked again. Default 1 second.
	AllowRecheck time.Duration
	// PeerAddr reports whether an address is one of this gateway's peers':
	// a gateway of its pool and zone, the addresses its replicator sends
	// to. Connections from a peer address have handshake slots of their
	// own (MaxHandshakesPerIP each), which no other client can take, so
	// unauthenticated clients cannot lock the peers out. Nil means none is
	// known, and every client shares the general budget.
	PeerAddr func(netip.Addr) bool
	// MaxHandshakes bounds the connections from other addresses not yet
	// past their handshake, and MaxHandshakesPerIP those from one address
	// (one /64 for IPv6, which one host can fill): unauthenticated clients
	// can hold no more. Defaults 16 and 4.
	MaxHandshakes, MaxHandshakesPerIP int
	// MaxConnsPerNode bounds one node's connections after the handshake.
	// A node's newer connection closes its oldest past the bound: a peer
	// that restarted reconnects while its old connection still looks open.
	// Default 2.
	MaxConnsPerNode int
	// MinSweepGap is the least time between two sweeps one connection
	// causes (FrameResyncEnd); the sweep of a resync end that comes sooner
	// waits until the gap has passed. Default 1 second.
	MinSweepGap time.Duration
	// ExpireEvery is how often the cache drops expired flows. Default 10
	// seconds.
	ExpireEvery time.Duration
}

// Server receives peers' flows into a cache.
type Server struct {
	cfg  ServerConfig
	tls  *tls.Config
	gens atomic.Uint64

	mu         sync.Mutex
	handshakes int
	perIP      map[netip.Addr]int
	nodes      map[string][]*serverConn
	// resynced is when each node's last full resync ended.
	resynced map[string]time.Time
}

type serverConn struct {
	c      net.Conn
	closed atomic.Bool
	// expires is when the first certificate of the peer's verified chain
	// expires: the connection is closed then (Server.closeExpired), as a
	// handshake would no longer pass.
	expires time.Time
}

func (c *serverConn) close(reason string) {
	if c.closed.CompareAndSwap(false, true) {
		refusedPeers.WithLabelValues(reason).Inc()
		_ = c.c.Close()
	}
}

// NewServer checks the configuration and fills in defaults.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.Credentials.valid(); err != nil {
		return nil, err
	}
	if cfg.Allow == nil || cfg.Policy == nil || cfg.Cache == nil {
		return nil, errors.New("a server needs an allow function, a policy and a cache")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	defN := func(n *int, v int) {
		if *n <= 0 {
			*n = v
		}
	}
	def(&cfg.IdleTimeout, 3*time.Minute)
	def(&cfg.HandshakeTimeout, 3*time.Second)
	def(&cfg.AllowRecheck, time.Second)
	def(&cfg.ExpireEvery, 10*time.Second)
	def(&cfg.MinSweepGap, time.Second)
	defN(&cfg.MaxHandshakes, 16)
	defN(&cfg.MaxHandshakesPerIP, 4)
	defN(&cfg.MaxConnsPerNode, 2)
	allowed := func(node string) bool { return len(cfg.Allow(node)) > 0 }
	return &Server{
		cfg: cfg, tls: serverTLS(cfg.Credentials, allowed),
		perIP: map[netip.Addr]int{}, nodes: map[string][]*serverConn{}, resynced: map[string]time.Time{},
	}, nil
}

// Serve accepts connections on ln until ctx ends, then closes ln and every
// connection and waits for them. An accept error (out of file descriptors,
// say) is counted and retried after a backoff; Serve returns early only if
// ln is closed under it.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel() // before the wait: it ends the goroutines
	wg.Go(func() {
		<-ctx.Done()
		_ = ln.Close()
	})
	wg.Go(func() { s.housekeeping(ctx) })
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("accept: %w", err)
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			acceptErrors.Inc()
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.cfg.Log.Info("could not accept a state sync connection; retrying", "error", err.Error(), "after", backoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		hk, ok := s.startHandshake(remoteIP(c))
		if !ok {
			refusedPeers.WithLabelValues("limit").Inc()
			_ = c.Close()
			continue
		}
		wg.Go(func() { s.handle(ctx, c, hk) })
	}
}

func remoteIP(c net.Conn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// handshakeKey is what a connection's handshake is counted under: its
// address, or for IPv6 its /64; and whether it is a peer's address.
func (s *Server) handshakeKey(ip netip.Addr) (netip.Addr, bool) {
	if s.cfg.PeerAddr != nil && ip.IsValid() && s.cfg.PeerAddr(ip) {
		return ip, true
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Addr(), false
	}
	return ip, false
}

// handshake is the slot a connection's handshake holds: what it is
// counted under, decided once when it starts, so the same counters are
// given back at its end however the peer list changed meanwhile.
type handshake struct {
	key  netip.Addr
	peer bool
}

// startHandshake takes a handshake slot for a connection from ip.
func (s *Server) startHandshake(ip netip.Addr) (handshake, bool) {
	key, peer := s.handshakeKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[key] >= s.cfg.MaxHandshakesPerIP || (!peer && s.handshakes >= s.cfg.MaxHandshakes) {
		return handshake{}, false
	}
	if !peer {
		s.handshakes++
	}
	s.perIP[key]++
	return handshake{key: key, peer: peer}, true
}

func (s *Server) endHandshake(h handshake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !h.peer {
		s.handshakes--
	}
	if s.perIP[h.key]--; s.perIP[h.key] <= 0 {
		delete(s.perIP, h.key)
	}
}

// housekeeping expires flows and checks every node the cache holds flows
// of against Allow, so a node's flows go when it loses its address, even
// when it is no longer connected.
func (s *Server) housekeeping(ctx context.Context) {
	expire := time.NewTicker(s.cfg.ExpireEvery)
	defer expire.Stop()
	recheck := time.NewTicker(s.cfg.AllowRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-expire.C:
			s.cfg.Cache.Expire(now)
		case now := <-recheck.C:
			for _, node := range s.cfg.Cache.Peers() {
				s.cfg.Cache.Grant(node, s.cfg.Allow(node))
			}
			s.closeExpired(now)
		}
	}
}

func (s *Server) handle(ctx context.Context, raw net.Conn, hk handshake) {
	log := s.cfg.Log.WithValues("peer", raw.RemoteAddr().String())
	c := tls.Server(raw, s.tls)
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	err := c.HandshakeContext(hctx)
	cancel()
	s.endHandshake(hk)
	if err != nil {
		refusedPeers.WithLabelValues("handshake").Inc()
		log.V(1).Info("refused a state sync connection", "error", err.Error())
		return
	}
	cs := c.ConnectionState()
	node, _ := PeerNode(cs.PeerCertificates[0]) // checked by the handshake
	log = log.WithValues("node", node)
	sc := &serverConn{c: c, expires: chainExpiry(cs.VerifiedChains)}
	s.register(node, sc)
	defer s.unregister(node, sc)
	log.V(1).Info("state sync connection accepted")
	if err := s.receive(c, node); err != nil && ctx.Err() == nil && !sc.closed.Load() {
		log.Info("state sync connection closed", "error", err.Error())
	}
}

// register adds a node's connection, closing its oldest past the bound.
func (s *Server) register(node string, sc *serverConn) {
	s.mu.Lock()
	s.nodes[node] = append(s.nodes[node], sc)
	conns := s.nodes[node]
	var drop []*serverConn
	if extra := len(conns) - s.cfg.MaxConnsPerNode; extra > 0 {
		drop, conns = conns[:extra], conns[extra:]
	}
	s.nodes[node] = conns
	s.mu.Unlock()
	for _, d := range drop {
		d.close("node-limit")
	}
}

// chainExpiry is when the first certificate of the verified chains
// expires: the leaf, or the CA that signed it.
func chainExpiry(chains [][]*x509.Certificate) time.Time {
	var at time.Time
	for _, chain := range chains {
		for _, c := range chain {
			if at.IsZero() || c.NotAfter.Before(at) {
				at = c.NotAfter
			}
		}
	}
	return at
}

// closeExpired closes the connections whose peer certificate, or its CA,
// has expired since the handshake: an open connection must not outlive
// the trust it was accepted on.
func (s *Server) closeExpired(now time.Time) {
	var drop []*serverConn
	s.mu.Lock()
	for _, conns := range s.nodes {
		for _, c := range conns {
			if !c.expires.IsZero() && now.After(c.expires) {
				drop = append(drop, c)
			}
		}
	}
	s.mu.Unlock()
	for _, c := range drop {
		c.close("expired")
	}
}

func (s *Server) unregister(node string, sc *serverConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	conns := s.nodes[node]
	for i, c := range conns {
		if c == sc {
			conns = append(conns[:i], conns[i+1:]...)
			break
		}
	}
	if len(conns) == 0 {
		delete(s.nodes, node)
	} else {
		s.nodes[node] = conns
	}
}

var errRevoked = errors.New("node no longer allowed")

// grant asks Allow about node and hands the answer to the cache, which
// drops the node's flows for addresses it lost. It reports whether the
// node is still allowed.
func (s *Server) grant(node string) bool {
	egress := s.cfg.Allow(node)
	s.cfg.Cache.Grant(node, egress)
	return len(egress) > 0
}

func (s *Server) receive(c net.Conn, node string) error {
	r := bufio.NewReaderSize(c, 64<<10)
	var buf []byte
	gen := s.gens.Add(1)
	if !s.grant(node) {
		refusedPeers.WithLabelValues("revoked").Inc()
		return errRevoked
	}
	checked := time.Now()
	var resyncFrom time.Time // grants were read at the current resync's start
	sw := &sweeper{cache: s.cfg.Cache, node: node, gap: s.cfg.MinSweepGap, gen: gen}
	defer sw.stop()
	for {
		if err := c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout)); err != nil {
			return fmt.Errorf("set deadline: %w", err)
		}
		var payload []byte
		var err error
		if payload, buf, err = ReadFrame(r, buf); err != nil {
			return err
		}
		now := time.Now()
		if now.Sub(checked) >= s.cfg.AllowRecheck {
			if !s.grant(node) {
				refusedPeers.WithLabelValues("revoked").Inc()
				return errRevoked
			}
			checked = now
		}
		f, err := DecodeFrame(payload)
		if err != nil {
			refusedPeers.WithLabelValues("protocol").Inc()
			return fmt.Errorf("bad frame: %w", err)
		}
		switch f.Type {
		case FrameResyncStart:
			// The grants are read again at every resync's start, and the
			// time taken before they are read: a resync counts for an
			// address (LastResync) only if it was evaluated against grants
			// that already had it. Otherwise its records of an address
			// granted a moment ago would be dropped as not owned while
			// the resync still counted.
			from := time.Now()
			if !s.grant(node) {
				refusedPeers.WithLabelValues("revoked").Inc()
				return errRevoked
			}
			checked, resyncFrom = from, from
			gen = s.gens.Add(1)
			sw.start(gen)
		case FrameRecords:
			receivedRecords.Add(float64(len(f.Records)))
			s.cfg.Cache.Apply(node, gen, s.admit(f.Records), now)
		case FrameResyncEnd:
			sw.end(now)
			if !resyncFrom.IsZero() {
				s.mu.Lock()
				s.resynced[node] = resyncFrom
				s.mu.Unlock()
			}
		}
	}
}

// LastResync is, for node's last full resync that ended here, when the
// grants it was evaluated against were read, at its start: the cache holds
// every flow node had then, for every address granted to it by that time.
// A grant made later is not covered: compare with the time of the grant,
// taken after it is in place. Zero when none has ended.
func (s *Server) LastResync(node string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resynced[node]
}

// sweeper sweeps for one connection's resync ends, at most once per gap.
// A resync end that comes sooner is postponed, not skipped: its sweep runs
// when the gap has passed, unless another resync has begun by then, whose
// own end sweeps for it.
type sweeper struct {
	cache *Cache
	node  string
	gap   time.Duration

	mu    sync.Mutex
	gen   uint64
	last  time.Time
	timer *time.Timer
}

// start notes a resync's start: a postponed sweep for the one before is
// no longer due.
func (w *sweeper) start(gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.gen = gen
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

func (w *sweeper) end(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last.IsZero() || now.Sub(w.last) >= w.gap {
		w.last = now
		w.cache.Sweep(w.node, w.gen)
		return
	}
	sweepsThrottled.Inc()
	if w.timer != nil {
		return
	}
	gen := w.gen
	w.timer = time.AfterFunc(w.gap-now.Sub(w.last), func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.timer == nil || w.gen != gen {
			return
		}
		w.timer = nil
		w.last = time.Now()
		w.cache.Sweep(w.node, gen)
	})
}

// stop drops a postponed sweep: the connection is gone.
func (w *sweeper) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

// admit keeps the records the policy admits, in place: destroys, and
// updates of flows this gateway would have let out, with their mark masked
// and their timeout bounded. Which node may send for which egress address
// is the cache's check.
func (s *Server) admit(recs []Record) []Record {
	p := s.cfg.Policy()
	out := recs[:0]
	for i := range recs {
		r := recs[i]
		if r.Op == OpUpdate && p.admit(&r, r.NAT.Addr()) != nil {
			cacheRejected.WithLabelValues("policy").Inc()
			continue
		}
		out = append(out, r)
	}
	return out
}
