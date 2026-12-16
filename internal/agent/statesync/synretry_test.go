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
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

var (
	synEgress = netip.MustParseAddr("192.0.2.1")
	synClient = netip.MustParseAddr("10.1.0.2")
	synServer = netip.MustParseAddr("203.0.113.10")
)

func isSynEgress(a netip.Addr) bool { return a == synEgress }

// synEntry is the entry of a TCP connection from synClient:port to
// synServer:80 translated to synEgress:natPort, its SYN unanswered.
func synEntry(id uint32, port, natPort uint16) ctEntry {
	return ctEntry{
		orig:   ctTuple{src: synClient, dst: synServer, proto: ProtoTCP, sport: port, dport: 80, hasProto: true},
		reply:  ctTuple{src: synServer, dst: synEgress, proto: ProtoTCP, sport: 80, dport: natPort, hasProto: true},
		status: ipsSrcNAT | ipsConfirmed,
		id:     id, hasID: true,
		tcp: TCPInfo{State: tcpStateSynSent}, hasTCP: true,
	}
}

// Only a TCP connection this gateway translated to one of its egress
// addresses, still in SYN_SENT and unanswered, is waited on.
func TestWaitingSyn(t *testing.T) {
	base := synEntry(7, 40000, 31266)
	if k, ok := waitingSyn(&base, isSynEgress); !ok || k != (FlowKey{Proto: ProtoTCP, Src: synClient, Dst: synServer, SrcPort: 40000, DstPort: 80}) {
		t.Fatalf("an unanswered translated SYN: %v %v", k, ok)
	}
	for name, change := range map[string]func(e *ctEntry){
		"answered":             func(e *ctEntry) { e.status |= ipsSeenReply },
		"past SYN_SENT":        func(e *ctEntry) { e.tcp.State = tcpStateSynSent + 1 },
		"not translated":       func(e *ctEntry) { e.status &^= ipsSrcNAT },
		"another address":      func(e *ctEntry) { e.reply.dst = netip.MustParseAddr("192.0.2.9") },
		"UDP":                  func(e *ctEntry) { e.orig.proto = ProtoUDP },
		"no id":                func(e *ctEntry) { e.hasID = false },
		"no TCP state":         func(e *ctEntry) { e.hasTCP = false },
		"to the egress itself": func(e *ctEntry) { e.orig.src = synEgress },
	} {
		e := base
		change(&e)
		if _, ok := waitingSyn(&e, isSynEgress); ok {
			t.Errorf("%s: waited on", name)
		}
	}
}

// A SYN falls due After its entry was made, in order; one answered in the
// meantime does not; and a connection is re-ported once.
func TestSynQueue(t *testing.T) {
	t0 := time.Unix(1_797_441_910, 0)
	q := newSynQueue(800*time.Millisecond, 10)
	a, b, c := synEntry(1, 40000, 1001), synEntry(2, 40001, 1002), synEntry(3, 40002, 1003)
	q.made(&a, isSynEgress, t0)
	q.made(&b, isSynEgress, t0.Add(100*time.Millisecond))
	q.made(&c, isSynEgress, t0.Add(200*time.Millisecond))
	q.made(&a, isSynEgress, t0.Add(300*time.Millisecond)) // the same entry again: ignored
	if got := q.next(); !got.Equal(t0.Add(800 * time.Millisecond)) {
		t.Fatalf("next = %v", got)
	}
	if due := q.due(t0.Add(799 * time.Millisecond)); len(due) != 0 {
		t.Fatalf("due early: %d", len(due))
	}
	// b's SYN-ACK arrives.
	ans := b
	ans.status |= ipsSeenReply
	ans.tcp.State = tcpStateSynSent + 1
	q.changed(&ans)
	due := q.due(t0.Add(time.Second))
	if len(due) != 2 || due[0].id != 1 || due[1].id != 3 {
		t.Fatalf("due = %+v", due)
	}
	if !q.next().IsZero() {
		t.Fatalf("next after all due = %v", q.next())
	}
	q.reported(due[0], t0.Add(time.Second))
	// The client's retry: a new entry of the same connection, its new port.
	retry := synEntry(4, 40000, 2001)
	q.made(&retry, isSynEgress, t0.Add(1100*time.Millisecond))
	if due := q.due(t0.Add(2 * time.Second)); len(due) != 0 {
		t.Fatalf("a connection re-ported twice: %+v", due)
	}
	// Past synRetryRemember the same ports are a new connection.
	later := synEntry(5, 40000, 3001)
	at := t0.Add(time.Second + synRetryRemember)
	q.made(&later, isSynEgress, at)
	if due := q.due(at.Add(time.Second)); len(due) != 1 || due[0].id != 5 {
		t.Fatalf("a connection of the same ports minutes later: %+v", due)
	}
	if len(q.byID) != 0 || len(q.fifo) != 0 {
		t.Fatalf("left behind: %d waiting, %d queued", len(q.byID), len(q.fifo))
	}
}

// Past MaxWaiting new SYNs are counted, not queued.
func TestSynQueueFull(t *testing.T) {
	q := newSynQueue(time.Second, 2)
	now := time.Now()
	for i := range uint32(3) {
		e := synEntry(i+1, uint16(40000+i), uint16(1000+i)) //nolint:gosec // small
		q.made(&e, isSynEgress, now)
	}
	if len(q.byID) != 2 || q.overflow != 1 {
		t.Fatalf("waiting %d, overflow %d", len(q.byID), q.overflow)
	}
}

// The delete names the entry's id, and an entry's id is read back.
func TestDeleteIDRequest(t *testing.T) {
	r := &Record{Key: FlowKey{Proto: ProtoTCP, Src: synClient, Dst: synServer, SrcPort: 40000, DstPort: 80}}
	var m msgBuilder
	appendDeleteID(&m, r, 0xdeadbeef, 9)
	msgs, err := splitMessages(m.b)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("%v %d", err, len(msgs))
	}
	if msgs[0].typ != nfnlSubsysCTNetlink<<8|ctMsgDelete || msgs[0].flags != nlmFRequest|nlmFAck || msgs[0].seq != 9 {
		t.Fatalf("header %+v", msgs[0])
	}
	var id uint32
	var orig bool
	if err := attrs(msgs[0].data[nfgenLen:], func(typ uint16, v []byte) error {
		switch typ {
		case ctaID:
			id = binary.BigEndian.Uint32(v)
		case ctaTupleOrig:
			tup, err := parseTuple(v)
			orig = err == nil && tup.src == synClient && tup.sport == 40000 && tup.dport == 80
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if id != 0xdeadbeef || !orig {
		t.Fatalf("id %#x, original tuple %v", id, orig)
	}
	// An entry carrying CTA_ID parses with it.
	var e msgBuilder
	at := e.header(nfnlSubsysCTNetlink<<8|ctMsgNew, 0, 1, afInet)
	e.tuple(ctaTupleOrig, synClient, synServer, ProtoTCP, 40000, 80, 0, 0)
	e.tuple(ctaTupleReply, synServer, synEgress, ProtoTCP, 80, 1001, 0, 0)
	e.be32(ctaID, 42)
	e.finish(at)
	msgs, _ = splitMessages(e.b)
	got, err := parseEntry(msgs[0].data)
	if err != nil || !got.hasID || got.id != 42 {
		t.Fatalf("parsed %+v %v", got, err)
	}
}
