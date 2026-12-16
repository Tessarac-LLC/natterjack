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

// SynRetryConfig configures a SynRetry.
type SynRetryConfig struct {
	// NS is the gateway namespace; netns.None() means the caller's own.
	NS  netns.NsHandle
	Log logr.Logger
	// After is how long a translated SYN waits for its answer before its
	// entry is deleted. Default DefaultSynRetryAfter.
	After time.Duration
	// MaxWaiting bounds the SYNs waited on at once; past it new ones are
	// not re-ported. Default 1 << 18.
	MaxWaiting int
}

// SynRetry re-ports the connections whose SYN goes unanswered (see
// synretry.go): it reads the gateway namespace's conntrack events and
// deletes the entry of a translated SYN still unanswered After later, once
// per connection.
type SynRetry struct {
	cfg    SynRetryConfig
	egress atomic.Pointer[map[netip.Addr]bool]

	// Counters for tests; the metrics carry the same.
	retried, lost atomic.Uint64
}

// NewSynRetry fills in defaults.
func NewSynRetry(cfg SynRetryConfig) *SynRetry {
	if cfg.After <= 0 {
		cfg.After = DefaultSynRetryAfter
	}
	if cfg.MaxWaiting <= 0 {
		cfg.MaxWaiting = 1 << 18
	}
	s := &SynRetry{cfg: cfg}
	s.SetEgress(nil)
	return s
}

// SetEgress replaces the addresses whose connections are re-ported: those
// the gateway translates new connections to and those it carries.
func (s *SynRetry) SetEgress(addrs []netip.Addr) {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a.Unmap()] = true
	}
	s.egress.Store(&m)
}

func (s *SynRetry) isEgress(a netip.Addr) bool { return (*s.egress.Load())[a] }

// Run reads events and re-ports until ctx ends.
func (s *SynRetry) Run(ctx context.Context) error {
	// NFNLGRP_CONNTRACK_NEW and _UPDATE: an entry made, and its answer.
	events, err := openNetlink(s.cfg.NS, 1<<0|1<<1)
	if err != nil {
		return err
	}
	defer func() { _ = events.Close() }()
	events.setRcvBuf(8 << 20)
	if err := events.setRecvTimeout(50 * time.Millisecond); err != nil {
		return err
	}
	req, err := openNetlink(s.cfg.NS, 0)
	if err != nil {
		return err
	}
	defer func() { _ = req.Close() }()
	if err := req.setRecvTimeout(time.Second); err != nil {
		return err
	}

	q := newSynQueue(s.cfg.After, s.cfg.MaxWaiting)
	var mu sync.Mutex
	done := make(chan error, 1)
	go func() { done <- s.read(ctx, events, q, &mu) }()

	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	var seq uint32
	var overflow uint64
	for {
		select {
		case err := <-done:
			return err
		case <-t.C:
		}
		now := time.Now()
		mu.Lock()
		due := q.due(now)
		if q.overflow != overflow {
			synRetryMissed.WithLabelValues("full").Add(float64(q.overflow - overflow))
			overflow = q.overflow
		}
		mu.Unlock()
		for _, w := range due {
			seq++
			res := s.retry(req, w, &seq)
			synRetries.WithLabelValues(res).Inc()
			if res == "retried" {
				s.retried.Add(1)
				mu.Lock()
				q.reported(w, now)
				mu.Unlock()
				s.cfg.Log.V(1).Info("re-ported an unanswered SYN", "src", netip.AddrPortFrom(w.key.Src, w.key.SrcPort), "dst", netip.AddrPortFrom(w.key.Dst, w.key.DstPort))
			}
		}
	}
}

// retry reads w's entry and deletes it if it is still the same entry and
// still unanswered. It returns the outcome counted.
func (s *SynRetry) retry(sock *nlSocket, w *synWaiting, seq *uint32) string {
	r := &Record{Key: w.key}
	m := msgBuilder{}
	appendGet(&m, r, *seq)
	e, code, err := request(sock, m.b, *seq, true)
	switch {
	case err != nil:
		s.cfg.Log.Error(err, "read a waiting SYN's entry")
		return "failed"
	case code == unix.ENOENT:
		return "gone"
	case code != 0:
		s.cfg.Log.Error(code, "read a waiting SYN's entry")
		return "failed"
	}
	if !e.hasID || e.id != w.id {
		return "gone"
	}
	if _, ok := waitingSyn(&e, s.isEgress); !ok {
		return "answered"
	}
	*seq++
	m.b = m.b[:0]
	appendDeleteID(&m, r, w.id, *seq)
	switch _, code, err := request(sock, m.b, *seq, false); {
	case err != nil:
		s.cfg.Log.Error(err, "delete a waiting SYN's entry")
		return "failed"
	case code == unix.ENOENT:
		return "gone"
	case code != 0:
		s.cfg.Log.Error(code, "delete a waiting SYN's entry")
		return "failed"
	}
	return "retried"
}

// read takes events until ctx ends.
func (s *SynRetry) read(ctx context.Context, sock *nlSocket, q *synQueue, mu *sync.Mutex) error {
	for ctx.Err() == nil {
		msgs, err := sock.recv()
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EWOULDBLOCK):
			continue
		case errors.Is(err, unix.ENOBUFS):
			// Events lost: some SYNs are not re-ported. A lost answer
			// costs nothing, as an entry is read again before it is
			// deleted.
			s.lost.Add(1)
			synRetryMissed.WithLabelValues("kernel").Inc()
			continue
		case err != nil:
			return fmt.Errorf("read conntrack events: %w", err)
		}
		now := time.Now()
		mu.Lock()
		for _, m := range msgs {
			if m.typ>>8 != nfnlSubsysCTNetlink || m.typ&0xff != ctMsgNew {
				continue
			}
			e, err := parseEntry(m.data)
			if err != nil {
				continue
			}
			if m.flags&nlmFCreate != 0 {
				q.made(&e, s.isEgress, now)
			} else {
				q.changed(&e)
			}
		}
		mu.Unlock()
	}
	return nil
}
