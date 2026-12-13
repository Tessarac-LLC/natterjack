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
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Committer writes cached flows to the gateway namespace's conntrack when
// this gateway takes over an egress address.
type Committer struct {
	ns    netns.NsHandle
	cache *Cache
	log   logr.Logger
	mu    sync.Mutex
	// MinTimeout is the least timeout a committed entry gets. A flow's
	// cached timeout is refreshed only by its events and resyncs, so a
	// live UDP flow may look expired here; its next packet sets the real
	// timeout. Default 30 seconds.
	MinTimeout time.Duration
}

// NewCommitter commits from cache into ns (the caller's namespace for
// netns.None()).
func NewCommitter(ns netns.NsHandle, cache *Cache, log logr.Logger) *Committer {
	return &Committer{ns: ns, cache: cache, log: log, MinTimeout: 30 * time.Second}
}

// commitChunk is how many creates go out before their acks are read: 64
// acks fit the default socket buffer however the kernel accounts them.
const commitChunk = 64

// Commit creates every cached flow of egress in conntrack with its NAT
// binding. Flows already there, or whose translated tuple is taken, count
// as existing; flows the kernel refuses count as failed; neither stops the
// rest. Calling it again creates nothing new. The error is only for a
// namespace or socket that cannot be used.
func (c *Committer) Commit(egress netip.Addr) (CommitResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var res CommitResult
	flows := c.cache.Flows(egress.Unmap(), time.Now())
	if len(flows) == 0 {
		return res, nil
	}
	sock, err := openNetlink(c.ns, 0)
	if err != nil {
		return res, err
	}
	defer func() { _ = sock.Close() }()
	sock.setRcvBuf(1 << 20)
	if err := sock.setRecvTimeout(5 * time.Second); err != nil {
		return res, err
	}
	minTimeout := int64(c.MinTimeout / time.Second)
	m := msgBuilder{b: make([]byte, 0, commitChunk*256)}
	var seq uint32
	for len(flows) > 0 {
		chunk := flows[:min(commitChunk, len(flows))]
		flows = flows[len(chunk):]
		m.b = m.b[:0]
		first := seq + 1
		for i := range chunk {
			seq++
			timeout := uint32(min(max(chunk[i].Left, minTimeout), 1<<31)) //nolint:gosec // clamped above
			appendCreate(&m, &chunk[i].Record, seq, timeout)
		}
		if err := sock.send(m.b); err != nil {
			// The kernel took none of the chunk.
			res.Failed += len(chunk)
			c.log.Info("could not send flows to conntrack", "error", err.Error())
			continue
		}
		c.acks(sock, first, seq, &res)
	}
	committed.WithLabelValues("created").Add(float64(res.Created))
	committed.WithLabelValues("existing").Add(float64(res.Existing))
	committed.WithLabelValues("failed").Add(float64(res.Failed))
	if res.Failed > 0 {
		c.log.Info("some cached flows could not be committed", "egress", egress, "failed", res.Failed, "errors", res.Errors)
	}
	return res, nil
}

func (r *CommitResult) addErr(err error) {
	if err == nil {
		return
	}
	if r.Errors == nil {
		r.Errors = map[string]int{}
	}
	r.Errors[err.Error()]++
}

// errnoOf turns a netlink ack's negative error code into an errno.
func errnoOf(code int32) unix.Errno {
	return unix.Errno(-int64(code)) //nolint:gosec // a kernel errno, small and positive once negated
}

// acks reads the acks of requests first through last.
func (c *Committer) acks(sock *nlSocket, first, last uint32, res *CommitResult) {
	want := int(last - first + 1)
	got := 0
	for got < want {
		msgs, err := sock.recv()
		if err != nil {
			// A lost or late ack: the rest of the chunk is unknown, so it
			// counts as failed. A retry creates what is missing.
			res.Failed += want - got
			res.addErr(errors.Unwrap(err))
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOBUFS) {
				c.drain(sock)
			}
			return
		}
		for _, m := range msgs {
			if m.typ != nlmError || m.seq < first || m.seq > last {
				continue
			}
			got++
			code, err := errno(m)
			switch {
			case err != nil:
				res.Failed++
			case code == 0:
				res.Created++
			case errnoOf(code) == unix.EEXIST:
				res.Existing++
			default:
				res.Failed++
				res.addErr(errnoOf(code))
			}
		}
	}
}

// drain empties the socket after a lost ack so late acks do not count
// against the next chunk; their sequence numbers are out of its range too.
func (c *Committer) drain(sock *nlSocket) {
	_ = sock.setRecvTimeout(10 * time.Millisecond)
	for {
		if _, err := sock.recv(); err != nil && !errors.Is(err, unix.ENOBUFS) {
			break
		}
	}
	_ = sock.setRecvTimeout(5 * time.Second)
}
