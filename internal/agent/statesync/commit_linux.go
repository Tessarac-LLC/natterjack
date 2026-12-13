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
	"fmt"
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
	// MinTimeout is the least timeout a committed entry gets, within the
	// policy's bound. A flow's cached timeout is refreshed only by its
	// events and resyncs, so a live UDP flow may look expired here; its
	// next packet sets the real timeout. Default 30 seconds.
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
// binding, and for each of its NAT64 flows the IPv6 leg too (the NAT66
// translation to the translator's address, paired by the port it chose).
//
// Each flow is checked against policy first (Policy): outside it, it is
// refused and counted, so whatever a peer sent, the takeover opens no path
// the gateway's forward chain would not have opened itself. Its mark is
// masked with policy.MarkMask and its timeout bounded by policy.Timeouts.
//
// A flow conntrack already holds with the same binding counts as existing.
// One it holds with another binding was translated here before the
// takeover, most likely by a packet of the synced flow that arrived first:
// if that entry is not assured (no exchange both ways the kernel trusts),
// it is deleted and the synced flow created in its place (replaced), since
// its translation is not the one the server knows and the flow is dead with
// it; an assured one is a flow this gateway carries in both directions, so
// it is left alone and counted as a conflict, as is a flow whose translated
// tuple another entry holds. Failures are counted; none stops the rest.
// Calling it again creates nothing new. The error is only for a namespace
// or socket that cannot be used.
func (c *Committer) Commit(egress netip.Addr, policy Policy) (CommitResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var res CommitResult
	egress = egress.Unmap()
	flows, legs := c.cache.takeover(egress, &policy, time.Now())
	recs := make([]CachedFlow, 0, len(flows)+len(legs))
	for _, set := range [][]CachedFlow{flows, legs} {
		for _, f := range set {
			if err := policy.admit(&f.Record, egress); err != nil {
				res.Refused++
				res.addErr(err)
				continue
			}
			if len(recs) >= policy.maxFlows() {
				res.Refused++
				res.addErr(errTooMany)
				continue
			}
			recs = append(recs, f)
		}
	}
	defer func() { c.report(egress, &res) }()
	if len(recs) == 0 {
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
	timeout := func(f *CachedFlow) uint32 {
		return uint32(min(max(f.Left, minTimeout), int64(policy.Timeouts.limit(&f.Record)))) //nolint:gosec // within a uint32 limit
	}
	m := msgBuilder{b: make([]byte, 0, commitChunk*256)}
	var seq uint32
	for len(recs) > 0 {
		chunk := recs[:min(commitChunk, len(recs))]
		recs = recs[len(chunk):]
		m.b = m.b[:0]
		first := seq + 1
		for i := range chunk {
			seq++
			appendCreate(&m, &chunk[i].Record, seq, timeout(&chunk[i]))
		}
		if err := sock.send(m.b); err != nil {
			// The kernel took none of the chunk.
			res.Failed += len(chunk)
			res.addErr(errors.Unwrap(err))
			continue
		}
		var exist []int
		c.acks(sock, first, seq, &res, func(i int) { exist = append(exist, i) })
		for _, i := range exist {
			seq++
			c.resolve(sock, &chunk[i], &seq, timeout(&chunk[i]), &res)
		}
	}
	return res, nil
}

var errTooMany = errors.New("more flows than the policy's bound")

func (c *Committer) report(egress netip.Addr, res *CommitResult) {
	for name, n := range map[string]int{
		"created": res.Created, "existing": res.Existing, "replaced": res.Replaced,
		"conflict": res.Conflict, "refused": res.Refused, "failed": res.Failed,
	} {
		committed.WithLabelValues(name).Add(float64(n))
	}
	if res.Failed > 0 || res.Conflict > 0 || res.Refused > 0 {
		c.log.Info("some cached flows could not be committed with their binding", "egress", egress,
			"conflict", res.Conflict, "refused", res.Refused, "failed", res.Failed, "errors", res.Errors)
	}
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

// acks reads the acks of creates first through last, calling exists with
// the index of each the kernel answered EEXIST.
func (c *Committer) acks(sock *nlSocket, first, last uint32, res *CommitResult, exists func(int)) {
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
				exists(int(m.seq - first))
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

// resolve settles a create the kernel answered EEXIST: it reads the entry
// with the flow's original tuple and compares its binding (see Commit).
func (c *Committer) resolve(sock *nlSocket, f *CachedFlow, seq *uint32, timeout uint32, res *CommitResult) {
	r := &f.Record
	m := msgBuilder{}
	appendGet(&m, r, *seq)
	e, code, err := c.request(sock, m.b, *seq, true)
	switch {
	case err != nil:
		res.Failed++
		res.addErr(err)
		return
	case code == unix.ENOENT:
		// No entry has the original tuple: another holds the translated
		// one.
		res.Conflict++
		return
	case code != 0:
		res.Failed++
		res.addErr(code)
		return
	}
	if sameBinding(&e, r) {
		res.Existing++
		return
	}
	if e.status&ipsAssured != 0 {
		res.Conflict++
		return
	}
	*seq++
	m.b = m.b[:0]
	appendDelete(&m, r, *seq)
	if _, code, err := c.request(sock, m.b, *seq, false); err != nil || (code != 0 && code != unix.ENOENT) {
		res.Failed++
		res.addErr(err)
		res.addErr(code)
		return
	}
	*seq++
	m.b = m.b[:0]
	appendCreate(&m, r, *seq, timeout)
	switch _, code, err := c.request(sock, m.b, *seq, false); {
	case err != nil:
		res.Failed++
		res.addErr(err)
	case code == 0:
		res.Replaced++
	case code == unix.EEXIST:
		// Taken again in between.
		res.Conflict++
	default:
		res.Failed++
		res.addErr(code)
	}
}

// sameBinding reports whether an entry translates r's flow to r's NAT
// address and port: its reply goes to them.
func sameBinding(e *ctEntry, r *Record) bool {
	port := e.reply.dport
	if r.Key.Proto == ProtoICMP || r.Key.Proto == ProtoICMPv6 {
		port = e.reply.icmpID
	}
	return e.reply.dst == r.NAT.Addr() && port == r.NAT.Port()
}

// request sends one request and reads its answer: the entry, for a get
// (entry set), and the errno of the ack or error.
func (c *Committer) request(sock *nlSocket, b []byte, seq uint32, entry bool) (ctEntry, unix.Errno, error) {
	if err := sock.send(b); err != nil {
		return ctEntry{}, 0, err
	}
	for {
		msgs, err := sock.recv()
		if err != nil {
			if errors.Is(err, unix.EAGAIN) {
				c.drain(sock)
			}
			return ctEntry{}, 0, fmt.Errorf("conntrack answer: %w", err)
		}
		for _, m := range msgs {
			if m.seq != seq {
				continue
			}
			if m.typ == nlmError {
				code, err := errno(m)
				if err != nil {
					return ctEntry{}, 0, err
				}
				return ctEntry{}, errnoOf(code), nil
			}
			if entry && m.typ == nfnlSubsysCTNetlink<<8|ctMsgNew {
				e, err := parseEntry(m.data)
				return e, 0, err
			}
		}
	}
}

// maxFlows is the policy's bound on one takeover's flows.
func (p *Policy) maxFlows() int {
	if p.MaxFlows <= 0 {
		return 1 << 16
	}
	return p.MaxFlows
}
