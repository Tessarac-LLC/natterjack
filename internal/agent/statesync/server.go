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
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// ServerConfig configures the receiving side.
type ServerConfig struct {
	Credentials Credentials
	// Allow reports whether a node may sync to this gateway now: one that
	// serves a slot of this gateway's pool. It is asked at the handshake
	// and again at least every AllowRecheck while the connection lives.
	Allow func(node string) bool
	Cache *Cache
	Log   logr.Logger
	// IdleTimeout closes a connection that sent nothing for this long. A
	// sender resyncs every minute, so a live one is never idle that long.
	// Default 3 minutes.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds the TLS handshake. Default 10 seconds.
	HandshakeTimeout time.Duration
	// AllowRecheck is how often a live connection's node is checked again.
	// Default 1 second.
	AllowRecheck time.Duration
	// MaxConns bounds concurrent connections. Default 64.
	MaxConns int
	// ExpireEvery is how often the cache drops expired flows. Default 10
	// seconds.
	ExpireEvery time.Duration
}

// Server receives peers' flows into a cache.
type Server struct {
	cfg  ServerConfig
	tls  *tls.Config
	gens atomic.Uint64
	sem  chan struct{}
}

// NewServer checks the configuration and fills in defaults.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.Credentials.valid(); err != nil {
		return nil, err
	}
	if cfg.Allow == nil || cfg.Cache == nil {
		return nil, errors.New("a server needs an allow function and a cache")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.IdleTimeout, 3*time.Minute)
	def(&cfg.HandshakeTimeout, 10*time.Second)
	def(&cfg.AllowRecheck, time.Second)
	def(&cfg.ExpireEvery, 10*time.Second)
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 64
	}
	return &Server{cfg: cfg, tls: serverTLS(cfg.Credentials, cfg.Allow), sem: make(chan struct{}, cfg.MaxConns)}, nil
}

// Serve accepts connections on ln until ctx ends, then closes ln and every
// connection and waits for them.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		<-ctx.Done()
		_ = ln.Close()
	})
	wg.Go(func() {
		t := time.NewTicker(s.cfg.ExpireEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.cfg.Cache.Expire(now)
			}
		}
	})
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("accept: %w", err)
		}
		select {
		case s.sem <- struct{}{}:
		default:
			refusedPeers.WithLabelValues("limit").Inc()
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-s.sem }()
			s.handle(ctx, c)
		})
	}
}

func (s *Server) handle(ctx context.Context, raw net.Conn) {
	log := s.cfg.Log.WithValues("peer", raw.RemoteAddr().String())
	c := tls.Server(raw, s.tls)
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	err := c.HandshakeContext(hctx)
	cancel()
	if err != nil {
		refusedPeers.WithLabelValues("handshake").Inc()
		log.V(1).Info("refused a state sync connection", "error", err.Error())
		return
	}
	node, _ := PeerNode(c.ConnectionState().PeerCertificates[0]) // checked by the handshake
	log = log.WithValues("node", node)
	log.V(1).Info("state sync connection accepted")
	if err := s.receive(c, node); err != nil && ctx.Err() == nil {
		log.Info("state sync connection closed", "error", err.Error())
	}
}

var errRevoked = errors.New("node no longer allowed")

func (s *Server) receive(c net.Conn, node string) error {
	r := bufio.NewReaderSize(c, 64<<10)
	var buf []byte
	gen := s.gens.Add(1)
	checked := time.Now()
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
			if !s.cfg.Allow(node) {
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
			gen = s.gens.Add(1)
		case FrameRecords:
			receivedRecords.Add(float64(len(f.Records)))
			s.cfg.Cache.Apply(node, gen, f.Records, now)
		case FrameResyncEnd:
			s.cfg.Cache.Sweep(node, gen)
		}
	}
}
