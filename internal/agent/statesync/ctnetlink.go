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

// The conntrack netlink (ctnetlink) messages this package sends and reads,
// encoded by hand: github.com/vishvananda/netlink, the repository's netlink
// library, cannot create an entry with a NAT binding (no CTA_NAT_SRC), does
// not read an entry's status or subscribe to events, and sends one request
// at a time. The constants are the kernel's uapi
// (linux/netfilter/nfnetlink_conntrack.h, nf_conntrack_common.h,
// nf_conntrack_tcp.h). This file is portable so the encoding and the parser
// are tested and fuzzed on any system.

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	nlmsgHdrLen = 16
	nfgenLen    = 4

	nlmNoop  = 0x1
	nlmError = 0x2
	nlmDone  = 0x3

	nlmFRequest  = 0x1
	nlmFMulti    = 0x2
	nlmFAck      = 0x4
	nlmFDumpIntr = 0x10
	nlmFRoot     = 0x100
	nlmFMatch    = 0x200
	nlmFDump     = nlmFRoot | nlmFMatch
	nlmFExcl     = 0x200
	nlmFCreate   = 0x400

	nlaFNested    = 0x8000
	nlaFByteOrder = 0x4000
	nlaTypeMask   = ^uint16(nlaFNested | nlaFByteOrder)

	nfnlSubsysCTNetlink = 1
	ctMsgNew            = 0
	ctMsgGet            = 1
	ctMsgDelete         = 2

	afInet  = 2
	afInet6 = 10

	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaStatus     = 3
	ctaProtoinfo  = 4
	ctaNATSrc     = 6
	ctaTimeout    = 7
	ctaMark       = 8
	ctaID         = 12

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3
	ctaProtoICMPID  = 4
	ctaProtoICMPTyp = 5
	ctaProtoICMPCod = 6
	ctaProtoICMP6ID = 7
	ctaProtoICMP6Ty = 8
	ctaProtoICMP6Co = 9

	ctaProtoinfoTCP   = 1
	ctaTCPState       = 1
	ctaTCPWScaleOrig  = 2
	ctaTCPWScaleReply = 3
	ctaTCPFlagsOrig   = 4
	ctaTCPFlagsReply  = 5

	ctaNATV4MinIP = 1
	ctaNATV4MaxIP = 2
	ctaNATProto   = 3
	ctaNATV6MinIP = 4
	ctaNATV6MaxIP = 5

	ctaProtoNATPortMin = 1
	ctaProtoNATPortMax = 2

	ipsSeenReply = 1 << 1
	ipsAssured   = 1 << 2
	ipsConfirmed = 1 << 3
	ipsSrcNAT    = 1 << 4

	// TCP flags a takeover keeps from the original entry: they describe
	// the endpoints, not the window positions this node never saw.
	tcpFlagWindowScale = 0x01
	tcpFlagSACKPerm    = 0x02
	tcpFlagCloseInit   = 0x04
	tcpFlagBeLiberal   = 0x08
	tcpKeptFlags       = tcpFlagWindowScale | tcpFlagSACKPerm | tcpFlagCloseInit
)

var (
	errAttr      = errors.New("malformed netlink attribute")
	errNoTuple   = errors.New("entry without its tuples")
	errNotSynced = errors.New("entry not synced")
)

// ctTuple is one direction of a conntrack entry.
type ctTuple struct {
	src, dst         netip.Addr
	proto            uint8
	sport, dport     uint16 // TCP and UDP
	icmpID           uint16
	icmpType, icmpCd uint8
	hasProto         bool
}

// ctEntry is what this package reads of a conntrack entry.
type ctEntry struct {
	orig, reply ctTuple
	status      uint32
	timeout     uint32
	mark        uint32
	// id is the entry's CTA_ID, unique among the namespace's live
	// entries: a delete that names it removes that entry and no later one
	// with the same tuple.
	id     uint32
	hasID  bool
	tcp    TCPInfo
	hasTCP bool
}

// attrs walks a run of netlink attributes. It never reads past b.
func attrs(b []byte, fn func(typ uint16, v []byte) error) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return errAttr
		}
		l := int(binary.NativeEndian.Uint16(b))
		typ := binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask
		if l < 4 || l > len(b) {
			return errAttr
		}
		if err := fn(typ, b[4:l]); err != nil {
			return err
		}
		l = (l + 3) &^ 3
		if l >= len(b) {
			return nil
		}
		b = b[l:]
	}
	return nil
}

func be16(v []byte) (uint16, error) {
	if len(v) < 2 {
		return 0, errAttr
	}
	return binary.BigEndian.Uint16(v), nil
}

func be32(v []byte) (uint32, error) {
	if len(v) < 4 {
		return 0, errAttr
	}
	return binary.BigEndian.Uint32(v), nil
}

func u8(v []byte) (uint8, error) {
	if len(v) < 1 {
		return 0, errAttr
	}
	return v[0], nil
}

func parseTuple(b []byte) (ctTuple, error) {
	var t ctTuple
	err := attrs(b, func(typ uint16, v []byte) error {
		switch typ {
		case ctaTupleIP:
			return attrs(v, func(typ uint16, v []byte) error {
				var a netip.Addr
				switch typ {
				case ctaIPv4Src, ctaIPv4Dst:
					if len(v) != 4 {
						return errAttr
					}
					a = netip.AddrFrom4([4]byte(v))
				case ctaIPv6Src, ctaIPv6Dst:
					if len(v) != 16 {
						return errAttr
					}
					a = netip.AddrFrom16([16]byte(v))
				default:
					return nil
				}
				if typ == ctaIPv4Src || typ == ctaIPv6Src {
					t.src = a
				} else {
					t.dst = a
				}
				return nil
			})
		case ctaTupleProto:
			return attrs(v, func(typ uint16, v []byte) error {
				var err error
				switch typ {
				case ctaProtoNum:
					t.proto, err = u8(v)
					t.hasProto = true
				case ctaProtoSrcPort:
					t.sport, err = be16(v)
				case ctaProtoDstPort:
					t.dport, err = be16(v)
				case ctaProtoICMPID, ctaProtoICMP6ID:
					t.icmpID, err = be16(v)
				case ctaProtoICMPTyp, ctaProtoICMP6Ty:
					t.icmpType, err = u8(v)
				case ctaProtoICMPCod, ctaProtoICMP6Co:
					t.icmpCd, err = u8(v)
				}
				return err
			})
		}
		return nil
	})
	return t, err
}

// parseEntry parses a ctnetlink entry: the message payload after the netlink
// header, starting with the nfgenmsg.
func parseEntry(b []byte) (ctEntry, error) {
	var e ctEntry
	if len(b) < nfgenLen {
		return e, errAttr
	}
	var haveOrig, haveReply bool
	err := attrs(b[nfgenLen:], func(typ uint16, v []byte) error {
		var err error
		switch typ {
		case ctaTupleOrig:
			e.orig, err = parseTuple(v)
			haveOrig = true
		case ctaTupleReply:
			e.reply, err = parseTuple(v)
			haveReply = true
		case ctaStatus:
			e.status, err = be32(v)
		case ctaTimeout:
			e.timeout, err = be32(v)
		case ctaMark:
			e.mark, err = be32(v)
		case ctaID:
			e.id, err = be32(v)
			e.hasID = true
		case ctaProtoinfo:
			err = attrs(v, func(typ uint16, v []byte) error {
				if typ != ctaProtoinfoTCP {
					return nil
				}
				e.hasTCP = true
				return attrs(v, func(typ uint16, v []byte) error {
					var err error
					switch typ {
					case ctaTCPState:
						e.tcp.State, err = u8(v)
					case ctaTCPWScaleOrig:
						e.tcp.WScaleOrig, err = u8(v)
					case ctaTCPWScaleReply:
						e.tcp.WScaleReply, err = u8(v)
					case ctaTCPFlagsOrig:
						e.tcp.FlagsOrig, err = u8(v) // struct nf_ct_tcp_flags: flags, then mask
					case ctaTCPFlagsReply:
						e.tcp.FlagsReply, err = u8(v)
					}
					return err
				})
			})
		}
		return err
	})
	if err != nil {
		return e, err
	}
	if !haveOrig || !haveReply || !e.orig.hasProto {
		return e, errNoTuple
	}
	return e, nil
}

// record turns an entry into a record if it was source-NATed to an address
// egress accepts. The translated source is the reply's destination.
func (e *ctEntry) record(op Op, egress func(netip.Addr) bool, markMask uint32) (Record, error) {
	o, rp := &e.orig, &e.reply
	if op == OpUpdate && e.status&ipsSrcNAT == 0 {
		return Record{}, errNotSynced
	}
	if !rp.dst.IsValid() || !egress(rp.dst) || rp.dst == o.src {
		return Record{}, errNotSynced
	}
	r := Record{
		Op:      op,
		Key:     FlowKey{Proto: o.proto, Src: o.src, Dst: o.dst},
		Timeout: e.timeout,
		Mark:    e.mark & markMask,
	}
	switch o.proto {
	case ProtoTCP, ProtoUDP:
		r.Key.SrcPort, r.Key.DstPort = o.sport, o.dport
		r.NAT = netip.AddrPortFrom(rp.dst, rp.dport)
	case ProtoICMP, ProtoICMPv6:
		r.Key.SrcPort, r.Key.DstPort = o.icmpID, uint16(o.icmpType)<<8|uint16(o.icmpCd)
		r.NAT = netip.AddrPortFrom(rp.dst, rp.icmpID)
	default:
		return Record{}, errNotSynced
	}
	if e.status&ipsSeenReply != 0 {
		r.Status |= StatusSeenReply
	}
	if e.status&ipsAssured != 0 {
		r.Status |= StatusAssured
	}
	if o.proto == ProtoTCP {
		r.TCP = e.tcp
	}
	if err := r.Valid(); err != nil {
		return Record{}, errNotSynced
	}
	return r, nil
}

// msgBuilder appends netlink attributes, nesting with begin and end.
type msgBuilder struct {
	b     []byte
	stack []int
}

func (m *msgBuilder) attr(typ uint16, v []byte) {
	l := 4 + len(v)
	m.b = binary.NativeEndian.AppendUint16(m.b, uint16(l)) //nolint:gosec // attributes here are a few bytes
	m.b = binary.NativeEndian.AppendUint16(m.b, typ)
	m.b = append(m.b, v...)
	for range (4 - l%4) % 4 {
		m.b = append(m.b, 0)
	}
}

func (m *msgBuilder) u8(typ uint16, v uint8) { m.attr(typ, []byte{v}) }
func (m *msgBuilder) be16(typ uint16, v uint16) {
	m.attr(typ, binary.BigEndian.AppendUint16(nil, v))
}

func (m *msgBuilder) be32(typ uint16, v uint32) {
	m.attr(typ, binary.BigEndian.AppendUint32(nil, v))
}

func (m *msgBuilder) begin(typ uint16) {
	m.stack = append(m.stack, len(m.b))
	m.b = binary.NativeEndian.AppendUint16(m.b, 0)
	m.b = binary.NativeEndian.AppendUint16(m.b, typ|nlaFNested)
}

func (m *msgBuilder) end() {
	at := m.stack[len(m.stack)-1]
	m.stack = m.stack[:len(m.stack)-1]
	binary.NativeEndian.PutUint16(m.b[at:], uint16(len(m.b)-at)) //nolint:gosec // a nest here is under 200 bytes
}

// header starts a netlink message with its nfgenmsg; finish sets its length.
func (m *msgBuilder) header(msgType, flags uint16, seq uint32, family uint8) int {
	at := len(m.b)
	m.b = binary.NativeEndian.AppendUint32(m.b, 0)
	m.b = binary.NativeEndian.AppendUint16(m.b, msgType)
	m.b = binary.NativeEndian.AppendUint16(m.b, flags)
	m.b = binary.NativeEndian.AppendUint32(m.b, seq)
	m.b = binary.NativeEndian.AppendUint32(m.b, 0)
	m.b = append(m.b, family, 0, 0, 0) // nfgenmsg: family, version 0, res_id 0
	return at
}

func (m *msgBuilder) finish(at int) {
	binary.NativeEndian.PutUint32(m.b[at:], uint32(len(m.b)-at)) //nolint:gosec // a message here is under 300 bytes
}

func (m *msgBuilder) tuple(typ uint16, src, dst netip.Addr, proto uint8, sport, dport uint16, icmpType uint8, icmpCode uint8) {
	m.begin(typ)
	m.begin(ctaTupleIP)
	if src.Is4() {
		m.attr(ctaIPv4Src, src.AsSlice())
		m.attr(ctaIPv4Dst, dst.AsSlice())
	} else {
		m.attr(ctaIPv6Src, src.AsSlice())
		m.attr(ctaIPv6Dst, dst.AsSlice())
	}
	m.end()
	m.begin(ctaTupleProto)
	m.u8(ctaProtoNum, proto)
	switch proto {
	case ProtoICMP:
		m.be16(ctaProtoICMPID, sport)
		m.u8(ctaProtoICMPTyp, icmpType)
		m.u8(ctaProtoICMPCod, icmpCode)
	case ProtoICMPv6:
		m.be16(ctaProtoICMP6ID, sport)
		m.u8(ctaProtoICMP6Ty, icmpType)
		m.u8(ctaProtoICMP6Co, icmpCode)
	default:
		m.be16(ctaProtoSrcPort, sport)
		m.be16(ctaProtoDstPort, dport)
	}
	m.end()
	m.end()
}

func family(r *Record) uint8 {
	if r.Key.Src.Is6() {
		return afInet6
	}
	return afInet
}

// tuples appends r's original tuple and, when reply is set, its untranslated
// reply tuple: the original inverted, with an ICMP query's reply type.
func tuples(m *msgBuilder, r *Record, reply bool) {
	k := &r.Key
	switch k.Proto {
	case ProtoICMP, ProtoICMPv6:
		typ, code := uint8(k.DstPort>>8), uint8(k.DstPort) //nolint:gosec // the type and code halves
		m.tuple(ctaTupleOrig, k.Src, k.Dst, k.Proto, k.SrcPort, 0, typ, code)
		if reply {
			// Valid records carry only query types, which have one.
			rtyp, _ := icmpReplyType(k.Proto, typ)
			m.tuple(ctaTupleReply, k.Dst, k.Src, k.Proto, k.SrcPort, 0, rtyp, code)
		}
	default:
		m.tuple(ctaTupleOrig, k.Src, k.Dst, k.Proto, k.SrcPort, k.DstPort, 0, 0)
		if reply {
			m.tuple(ctaTupleReply, k.Dst, k.Src, k.Proto, k.DstPort, k.SrcPort, 0, 0)
		}
	}
}

// appendGet appends a request for the entry with r's original tuple.
func appendGet(m *msgBuilder, r *Record, seq uint32) {
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgGet, nlmFRequest, seq, family(r))
	tuples(m, r, false)
	m.finish(at)
}

// appendDelete appends a request deleting the entry with r's original
// tuple.
func appendDelete(m *msgBuilder, r *Record, seq uint32) {
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgDelete, nlmFRequest|nlmFAck, seq, family(r))
	tuples(m, r, false)
	m.finish(at)
}

// appendDeleteID appends a request deleting the entry with r's original
// tuple only if it is still the entry with that id: the kernel answers
// ENOENT when the tuple now belongs to another.
func appendDeleteID(m *msgBuilder, r *Record, id, seq uint32) {
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgDelete, nlmFRequest|nlmFAck, seq, family(r))
	tuples(m, r, false)
	m.be32(ctaID, id)
	m.finish(at)
}

// appendCreate appends a request creating r's entry, with its reply tuple
// untranslated and its NAT binding as CTA_NAT_SRC: given an already
// translated reply, conntrack sees no translation left to do and the entry
// translates nothing (measured 2026-12-12, Linux 7.0).
func appendCreate(m *msgBuilder, r *Record, seq, timeout uint32) {
	k := &r.Key
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgNew, nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl, seq, family(r))
	tuples(m, r, true)
	m.begin(ctaNATSrc)
	nat := r.NAT.Addr().AsSlice()
	if r.NAT.Addr().Is4() {
		m.attr(ctaNATV4MinIP, nat)
		m.attr(ctaNATV4MaxIP, nat)
	} else {
		m.attr(ctaNATV6MinIP, nat)
		m.attr(ctaNATV6MaxIP, nat)
	}
	m.begin(ctaNATProto)
	m.be16(ctaProtoNATPortMin, r.NAT.Port())
	m.be16(ctaProtoNATPortMax, r.NAT.Port())
	m.end()
	m.end()
	m.be32(ctaTimeout, timeout)
	// The kernel marks a created entry confirmed before it applies the
	// status, and refuses (EBUSY) a status that would clear that bit.
	status := uint32(ipsConfirmed)
	if r.Status&StatusSeenReply != 0 {
		status |= ipsSeenReply
	}
	if r.Status&StatusAssured != 0 {
		status |= ipsAssured
	}
	m.be32(ctaStatus, status)
	if r.Mark != 0 {
		m.be32(ctaMark, r.Mark)
	}
	if k.Proto == ProtoTCP {
		// The window positions are not in ctnetlink, so this node cannot
		// rebuild them; liberal tracking spares the flow's next packets the
		// window check that would otherwise mark them invalid, untranslated.
		m.begin(ctaProtoinfo)
		m.begin(ctaProtoinfoTCP)
		m.u8(ctaTCPState, r.TCP.State)
		m.attr(ctaTCPFlagsOrig, []byte{r.TCP.FlagsOrig&tcpKeptFlags | tcpFlagBeLiberal, 0xff})
		m.attr(ctaTCPFlagsReply, []byte{r.TCP.FlagsReply&tcpKeptFlags | tcpFlagBeLiberal, 0xff})
		m.u8(ctaTCPWScaleOrig, r.TCP.WScaleOrig)
		m.u8(ctaTCPWScaleReply, r.TCP.WScaleReply)
		m.end()
		m.end()
	}
	m.finish(at)
}

// appendDump appends a request to dump one family's conntrack table.
func appendDump(m *msgBuilder, seq uint32, family uint8) {
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgGet, nlmFRequest|nlmFDump, seq, family)
	m.finish(at)
}

// nlMsg is one netlink message in a buffer.
type nlMsg struct {
	typ, flags uint16
	seq        uint32
	data       []byte
}

// splitMessages splits a buffer of netlink messages. It never reads past b.
func splitMessages(b []byte) ([]nlMsg, error) {
	var out []nlMsg
	for len(b) >= nlmsgHdrLen {
		l := int(binary.NativeEndian.Uint32(b))
		if l < nlmsgHdrLen || l > len(b) {
			return out, errAttr
		}
		out = append(out, nlMsg{
			typ:   binary.NativeEndian.Uint16(b[4:]),
			flags: binary.NativeEndian.Uint16(b[6:]),
			seq:   binary.NativeEndian.Uint32(b[8:]),
			data:  b[nlmsgHdrLen:l],
		})
		l = (l + 3) &^ 3
		if l >= len(b) {
			break
		}
		b = b[l:]
	}
	return out, nil
}

// errno returns the error code of an NLMSG_ERROR message: 0 for an ack.
func errno(m nlMsg) (int32, error) {
	if len(m.data) < 4 {
		return 0, errAttr
	}
	return int32(binary.NativeEndian.Uint32(m.data)), nil //nolint:gosec // the kernel's int, a negative errno
}
