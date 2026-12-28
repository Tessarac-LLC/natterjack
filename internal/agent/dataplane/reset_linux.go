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

package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Resetting the TCP connections a flush ended.
//
// A flushed TCP connection cannot go on: its next packet is steered to
// another gateway, which sends it from another public address. The server
// answers with a reset, but a cloud firewall that tracks connections per
// interface (an EC2 security group) drops it, since that interface never
// saw the connection start, and the client retransmits until its own
// timeout, some 15 minutes. So the agent records the connections it
// flushes, by address and port, and the node answers the next packet of
// each with a reset itself:
//
//   - only a recorded connection, so a healthy one that conntrack lost
//     (an agent or node restart, an entry that timed out, steering just
//     turned on, an asymmetric path) is never reset;
//   - only a packet that conntrack has not seen answered (state new or
//     invalid), so a new connection that reuses the address and port is
//     never reset once its SYN was answered;
//   - never a SYN or a reset;
//   - at the forward hook for pods (in eBPF mode too: the fast path hands
//     steered packets to the host stack), and at the output hook for the
//     node itself, ahead of nothing a connection needs, since it is over.
//
// The record of a connection expires after resetTimeout, about Linux's
// default retransmission window: a connection idle for longer meets no
// reset and times out as it did before.
const (
	// resetSet names the set, and resetChain the chain that resets its
	// connections: not "reset", an nft keyword, so the ruleset nft lists
	// reads back.
	resetSet   = "flushed"
	resetChain = "reset_flushed"
	// resetTimeout is how long a flushed connection's record lives.
	resetTimeout = 15 * time.Minute
	// resetMax bounds each family's records: a set of concatenated keys
	// with timeouts costs some 100 bytes an element in the kernel.
	resetMax = 65536
	// resetBatch is how many records go into one transaction.
	resetBatch = 2048
)

// resetKey is the key type of the reset set of family: source and
// destination address, source and destination port.
func resetKey(v6 bool) nftables.SetDatatype {
	a := nftables.TypeIPAddr
	if v6 {
		a = nftables.TypeIP6Addr
	}
	return nftables.MustConcatSetType(a, a, nftables.TypeInetService, nftables.TypeInetService)
}

func resetSetOf(t *nftables.Table, v6 bool) *nftables.Set {
	return &nftables.Set{
		Table: t, Name: resetSet, KeyType: resetKey(v6), Concatenation: true,
		HasTimeout: true, Timeout: resetTimeout, Size: resetMax,
	}
}

// keepSet adds s, or keeps the set of that name with its elements: what
// the agent wrote there outlives the table's refresh. A set of another
// kind is replaced, empty.
func (r *ruleset) keepSet(s *nftables.Set) error {
	if old, ok := r.sets[s.Name]; ok {
		delete(r.sets, s.Name)
		if !sameKind(old, s) || old.Timeout != s.Timeout || old.Size != s.Size {
			r.c.DelSet(old)
		}
	}
	return r.c.AddSet(s, nil) //nolint:wrapcheck // callers name the set
}

// resetRules answers a recorded flushed connection's next packet with a
// TCP reset, from the forward hook (pods) and the output hook (the node).
func (r *ruleset) resetRules(v6 bool) error {
	set := resetSetOf(r.t, v6)
	if err := r.keepSet(set); err != nil {
		return fmt.Errorf("set %s: %w", resetSet, err)
	}
	ch := r.regularChain(resetChain)
	r.rule(ch, l4(unix.IPPROTO_TCP), tcpNotSynOrRst(), ctUnanswered(), tupleIn(set, v6),
		[]expr.Any{&expr.Counter{}, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST}})
	// Ahead of the agent's other filter chains: a recorded connection's
	// packet is never forwarded or sent.
	fwd := r.base("reset_forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter-20, nil)
	out := r.base("reset_output", nftables.ChainTypeFilter, nftables.ChainHookOutput, prioFilter-20, nil)
	r.rule(fwd, jump(resetChain))
	r.rule(out, jump(resetChain))
	return nil
}

// tcpNotSynOrRst matches a TCP segment with neither SYN nor RST set.
func tcpNotSynOrRst() []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 1, Mask: []byte{0x06}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{0}},
	}
}

// ctUnanswered matches a packet of a flow conntrack has seen no answer to,
// or has no entry for: state neither established nor related.
func ctUnanswered() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: native(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: native(0)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: native(0)},
	}
}

// tupleIn looks the packet's addresses and ports up in set: each part
// in its own 4-byte register from the first, as a concatenation is laid
// out.
func tupleIn(set *nftables.Set, v6 bool) []expr.Any {
	const first = 8 // the first 4-byte register
	off, n := uint32(12), uint32(4)
	if v6 {
		off, n = 8, 16
	}
	words := n / 4
	return []expr.Any{
		&expr.Payload{DestRegister: first, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: n},
		&expr.Payload{DestRegister: first + words, Base: expr.PayloadBaseNetworkHeader, Offset: off + n, Len: n},
		&expr.Payload{DestRegister: first + 2*words, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		&expr.Payload{DestRegister: first + 2*words + 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Lookup{SourceRegister: first, SetName: set.Name, SetID: set.ID},
	}
}

// resetTuple is a TCP connection a flush ended, as its client sends it.
type resetTuple struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

// key is the tuple as the reset set holds it.
func (t resetTuple) key() []byte {
	b := append(t.src.AsSlice(), t.dst.AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, t.srcPort)
	b = append(b, 0, 0)
	b = binary.BigEndian.AppendUint16(b, t.dstPort)
	return append(b, 0, 0)
}

// recordingFilter matches what filter matches and records the TCP
// connections among them, by their original direction.
type recordingFilter struct {
	filter netlink.CustomConntrackFilter
	tcp    *[]resetTuple
}

func (f recordingFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if !f.filter.MatchConntrackFlow(flow) {
		return false
	}
	if flow.Forward.Protocol == unix.IPPROTO_TCP {
		src, ok1 := netip.AddrFromSlice(flow.Forward.SrcIP)
		dst, ok2 := netip.AddrFromSlice(flow.Forward.DstIP)
		if ok1 && ok2 {
			*f.tcp = append(*f.tcp, resetTuple{src: src.Unmap(), dst: dst.Unmap(), srcPort: flow.Forward.SrcPort, dstPort: flow.Forward.DstPort})
		}
	}
	return true
}

// recordResets adds the flushed connections to the reset set of their
// family's table, in batches. The kernel takes a batch whole or not at all:
// one it refuses (the set filling up, most often) is split in halves, down
// to single records, so that a set with room for some takes them all. What
// cannot be added is counted and logged: those connections time out as
// before.
func (d *Dataplane) recordResets(family netlink.InetFamily, tuples []resetTuple) {
	if len(tuples) == 0 {
		return
	}
	v6 := family == unix.AF_INET6
	tf := nftables.TableFamilyIPv4
	if v6 {
		tf = nftables.TableFamilyIPv6
	}
	set := resetSetOf(&nftables.Table{Family: tf, Name: TableName}, v6)
	var elems []nftables.SetElement
	for _, t := range tuples {
		if t.src.Is6() == v6 && t.dst.Is6() == v6 {
			elems = append(elems, nftables.SetElement{Key: t.key()})
		}
	}
	add := func(batch []nftables.SetElement) error {
		c, err := nftables.New()
		if err != nil {
			return fmt.Errorf("nftables: %w", err)
		}
		if err := c.SetAddElements(set, batch); err != nil {
			return fmt.Errorf("add to set %s: %w", resetSet, err)
		}
		return c.Flush() //nolint:wrapcheck // named by the caller's log
	}
	var recorded int
	var last error
	full := false
	var put func(batch []nftables.SetElement)
	put = func(batch []nftables.SetElement) {
		if full {
			return
		}
		err := add(batch)
		switch {
		case err == nil:
			recorded += len(batch)
		case len(batch) > 1:
			put(batch[:len(batch)/2])
			put(batch[len(batch)/2:])
		default:
			// One record refused: the set is full (ENFILE), and nothing
			// after it fits either; or the kernel refused it otherwise.
			last, full = err, errors.Is(err, unix.ENFILE)
		}
	}
	for start := 0; start < len(elems) && !full; start += resetBatch {
		put(elems[start:min(start+resetBatch, len(elems))])
	}
	resetsRecorded.Add(uint64(recorded)) //nolint:gosec // a count is never negative
	if left := len(tuples) - recorded; left > 0 {
		resetsDropped.Add(uint64(left))
		d.log.Error(last, "could not record flushed TCP connections to reset: they time out instead", "family", family, "recorded", recorded, "not recorded", left)
		return
	}
	d.log.Info("recorded flushed TCP connections to reset at their next packet", "family", family, "connections", recorded)
}
