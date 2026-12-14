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
	flows, legs, pair := c.cache.takeover(egress, &policy, time.Now())
	defer func() { c.report(egress, &res) }()
	budget := policy.maxFlows()
	admit := func(f *CachedFlow) bool {
		if err := policy.admit(&f.Record, egress); err != nil {
			res.Refused++
			res.addErr(err)
			return false
		}
		if budget == 0 {
			res.Refused++
			res.addErr(errTooMany)
			return false
		}
		budget--
		return true
	}
	// The IPv6 legs go first: a NAT64 flow's IPv4 leg is created only once
	// its IPv6 leg holds the synced binding here. Otherwise the client's
	// next packet gets another Xlat6 port, and the IPv4 leg, which then
	// matches nothing of the synced flow, could only take the original
	// tuple of a flow of this gateway's own that uses that port.
	legAt := make([]int, len(legs)) // legs[i]'s index in legRecs, or -1
	var legRecs []CachedFlow
	for i := range legs {
		legAt[i] = -1
		if admit(&legs[i]) {
			legAt[i] = len(legRecs)
			legRecs = append(legRecs, legs[i])
		}
	}
	nat64 := policy.NAT64.IsValid() && policy.Xlat4.IsValid() && policy.Xlat6.IsValid()
	var recs []CachedFlow
	var recLeg []int // recs[i]'s IPv6 leg in legRecs, or -1
	for i := range flows {
		f := flows[i]
		if !admit(&f) {
			continue
		}
		leg := -1
		if nat64 && f.Key.Src == policy.Xlat4 {
			if pair[i] < 0 || legAt[pair[i]] < 0 {
				budget++
				res.Refused++
				res.addErr(errNoLeg)
				continue
			}
			leg = legAt[pair[i]]
		}
		recs = append(recs, f)
		recLeg = append(recLeg, leg)
	}
	if len(legRecs)+len(recs) == 0 {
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
	cm := &commitRun{c: c, sock: sock, res: &res, timeout: func(f *CachedFlow) uint32 {
		return uint32(min(max(f.Left, minTimeout), int64(policy.Timeouts.limit(&f.Record)))) //nolint:gosec // within a uint32 limit
	}}
	legOut := cm.create(legRecs)
	kept := recs[:0]
	for i := range recs {
		if l := recLeg[i]; l >= 0 {
			switch legOut[l] {
			case outCreated, outExisting, outReplaced:
			default:
				// The pair cannot have its binding here.
				res.Conflict++
				continue
			}
		}
		kept = append(kept, recs[i])
	}
	cm.create(kept)
	return res, nil
}

// outcome is what became of one create.
type outcome uint8

const (
	outFailed outcome = iota
	outCreated
	outExisting
	outReplaced
	outConflict
)

func (r *CommitResult) count(o outcome) {
	switch o {
	case outCreated:
		r.Created++
	case outExisting:
		r.Existing++
	case outReplaced:
		r.Replaced++
	case outConflict:
		r.Conflict++
	default:
		r.Failed++
	}
}

// commitRun is one Commit's socket and counters.
type commitRun struct {
	c       *Committer
	sock    *nlSocket
	res     *CommitResult
	timeout func(*CachedFlow) uint32
	seq     uint32
	m       msgBuilder
}

// create creates recs in chunks, settles every create the kernel answers
// EEXIST, counts each outcome and returns them in recs' order.
func (r *commitRun) create(recs []CachedFlow) []outcome {
	out := make([]outcome, len(recs))
	for at := 0; at < len(recs); at += commitChunk {
		chunk := recs[at:min(at+commitChunk, len(recs))]
		r.m.b = r.m.b[:0]
		first := r.seq + 1
		for i := range chunk {
			r.seq++
			appendCreate(&r.m, &chunk[i].Record, r.seq, r.timeout(&chunk[i]))
		}
		if err := r.sock.send(r.m.b); err != nil {
			// The kernel took none of the chunk: they stay outFailed.
			r.res.addErr(errors.Unwrap(err))
			continue
		}
		exists := r.c.acks(r.sock, first, r.seq, out[at:at+len(chunk)], r.res)
		for _, i := range exists {
			r.seq++
			out[at+i] = r.c.resolve(r.sock, &chunk[i], &r.seq, r.timeout(&chunk[i]), r.res)
		}
	}
	for _, o := range out {
		r.res.count(o)
	}
	return out
}

var errNoLeg = errors.New("NAT64 flow without its IPv6 leg")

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

// acks reads the acks of creates first through last into out (one per
// request, outFailed for any whose answer is lost) and returns the indexes
// of those the kernel answered EEXIST.
func (c *Committer) acks(sock *nlSocket, first, last uint32, out []outcome, res *CommitResult) []int {
	want := int(last - first + 1)
	got := 0
	var exists []int
	for got < want {
		msgs, err := sock.recv()
		if err != nil {
			// A lost or late ack: the rest of the chunk is unknown, so it
			// counts as failed. A retry creates what is missing.
			res.addErr(errors.Unwrap(err))
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOBUFS) {
				c.drain(sock)
			}
			return exists
		}
		for _, m := range msgs {
			if m.typ != nlmError || m.seq < first || m.seq > last {
				continue
			}
			got++
			i := int(m.seq - first)
			code, err := errno(m)
			switch {
			case err != nil:
				out[i] = outFailed
			case code == 0:
				out[i] = outCreated
			case errnoOf(code) == unix.EEXIST:
				exists = append(exists, i)
			default:
				out[i] = outFailed
				res.addErr(errnoOf(code))
			}
		}
	}
	return exists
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
func (c *Committer) resolve(sock *nlSocket, f *CachedFlow, seq *uint32, timeout uint32, res *CommitResult) outcome {
	r := &f.Record
	m := msgBuilder{}
	appendGet(&m, r, *seq)
	e, code, err := c.request(sock, m.b, *seq, true)
	switch {
	case err != nil:
		res.addErr(err)
		return outFailed
	case code == unix.ENOENT:
		// No entry has the original tuple: another holds the translated
		// one.
		return outConflict
	case code != 0:
		res.addErr(code)
		return outFailed
	}
	if sameBinding(&e, r) {
		return outExisting
	}
	if e.status&ipsAssured != 0 {
		return outConflict
	}
	*seq++
	m.b = m.b[:0]
	appendDelete(&m, r, *seq)
	if _, code, err := c.request(sock, m.b, *seq, false); err != nil || (code != 0 && code != unix.ENOENT) {
		if err == nil {
			err = code
		}
		res.addErr(err)
		return outFailed
	}
	*seq++
	m.b = m.b[:0]
	appendCreate(&m, r, *seq, timeout)
	switch _, code, err := c.request(sock, m.b, *seq, false); {
	case err != nil:
		res.addErr(err)
		return outFailed
	case code == 0:
		return outReplaced
	case code == unix.EEXIST:
		// Taken again in between.
		return outConflict
	default:
		res.addErr(code)
		return outFailed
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
