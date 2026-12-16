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

// Re-porting a connection whose first SYN goes unanswered.
//
// EKS run 49853626081 (2026-12-16) caught why a new connection through a
// slot that had just moved to another instance sometimes timed out: the
// gateway sent the SYN out of the slot, translated, and the server
// answered at once, but the VPC lost every SYN-ACK of that one connection
// for 7 s in one region and 32 s in another, the flow logs showing them
// leave the server's interface and never reach the slot's. Connections
// opened around it through the same slot and address were answered. A
// client's retransmitted SYN keeps its connection's addresses and ports,
// and the gateway's conntrack entry keeps the translated port, so every
// retry met the same loss.
//
// A gateway therefore deletes the conntrack entry of a TCP connection it
// translated whose SYN has had no answer for After (800 ms by default):
// the client's retransmission (Linux, macOS and Windows clients retry
// after 1 s) makes a new entry, which the source NAT gives a new random
// port, so the retry is a different connection to the network. That needs
// the gateway's translation to pick a random port (snat in the data path):
// one that kept the client's port when free would give the retry the same
// tuple again. It does so
// once per connection: if the retry is not answered either, its entry
// stays, so a server slower than After to answer still gets connected on
// the client's next retry.

import (
	"net/netip"
	"time"
)

// DefaultSynRetryAfter is how long a translated SYN waits for its answer
// before its entry is deleted.
const DefaultSynRetryAfter = 800 * time.Millisecond

// synRetryRemember is how long a connection re-ported once is not
// re-ported again: past the 127 s a Linux client tries a connection for
// (tcp_syn_retries 6), and the 120 s conntrack keeps an unanswered SYN.
const synRetryRemember = 3 * time.Minute

// synWaiting is a translated SYN waiting for its answer.
type synWaiting struct {
	key FlowKey
	id  uint32
	due time.Time
	// answered is set when an event shows the answer, so the entry is
	// not looked up.
	answered bool
}

// synQueue holds translated SYNs in the order their entries were made,
// which is the order they fall due, and the connections re-ported once.
type synQueue struct {
	after   time.Duration
	max     int
	fifo    []*synWaiting
	byID    map[uint32]*synWaiting
	retried map[FlowKey]time.Time
	// overflow counts SYNs not queued because max were waiting.
	overflow uint64
}

func newSynQueue(after time.Duration, maxWaiting int) *synQueue {
	return &synQueue{after: after, max: maxWaiting, byID: map[uint32]*synWaiting{}, retried: map[FlowKey]time.Time{}}
}

// waitingSyn reports whether e is the entry of a TCP connection this
// gateway translated to one of its egress addresses whose SYN has not been
// answered, and its original tuple.
func waitingSyn(e *ctEntry, egress func(netip.Addr) bool) (FlowKey, bool) {
	o, rp := &e.orig, &e.reply
	if o.proto != ProtoTCP || !e.hasID || !e.hasTCP || e.tcp.State != tcpStateSynSent ||
		e.status&ipsSrcNAT == 0 || e.status&ipsSeenReply != 0 ||
		!rp.dst.IsValid() || !egress(rp.dst) || rp.dst == o.src {
		return FlowKey{}, false
	}
	return FlowKey{Proto: ProtoTCP, Src: o.src, Dst: o.dst, SrcPort: o.sport, DstPort: o.dport}, true
}

// made takes a new entry's event, received at now.
func (q *synQueue) made(e *ctEntry, egress func(netip.Addr) bool, now time.Time) {
	k, ok := waitingSyn(e, egress)
	if !ok {
		return
	}
	if _, ok := q.byID[e.id]; ok {
		return
	}
	if len(q.byID) >= q.max {
		q.overflow++
		return
	}
	w := &synWaiting{key: k, id: e.id, due: now.Add(q.after)}
	q.fifo = append(q.fifo, w)
	q.byID[e.id] = w
}

// changed takes an update event: an entry whose SYN was answered, or that
// left SYN_SENT, is no longer waited on.
func (q *synQueue) changed(e *ctEntry) {
	if !e.hasID {
		return
	}
	w, ok := q.byID[e.id]
	if !ok {
		return
	}
	if e.status&ipsSeenReply != 0 || (e.hasTCP && e.tcp.State != tcpStateSynSent) {
		w.answered = true
		delete(q.byID, e.id)
	}
}

// due returns the SYNs whose wait ended by now and that are still to be
// checked: not answered, and their connection not re-ported before.
func (q *synQueue) due(now time.Time) []*synWaiting {
	var out []*synWaiting
	n := 0
	for _, w := range q.fifo {
		if w.due.After(now) {
			break
		}
		n++
		if w.answered {
			continue
		}
		delete(q.byID, w.id)
		if until, ok := q.retried[w.key]; ok && now.Before(until) {
			continue
		}
		out = append(out, w)
	}
	q.fifo = append(q.fifo[:0], q.fifo[n:]...)
	for k, until := range q.retried {
		if !now.Before(until) {
			delete(q.retried, k)
		}
	}
	return out
}

// reported records that w's connection was re-ported at now.
func (q *synQueue) reported(w *synWaiting, now time.Time) {
	q.retried[w.key] = now.Add(synRetryRemember)
}

// next is when the next SYN falls due, zero if none waits.
func (q *synQueue) next() time.Time {
	for _, w := range q.fifo {
		if !w.answered {
			return w.due
		}
	}
	return time.Time{}
}
