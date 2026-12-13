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

// Package statesync replicates a gateway's source-NATed conntrack entries to
// the other gateways of its pool and zone, and commits them to the kernel
// when a gateway takes over a dead one's egress address, so the dead
// gateway's established flows keep their public address and port.
//
// The source side reads conntrack in the gateway namespace (Source), the
// transport streams records over mutual TLS 1.3 (Replicator and Server), the
// receiver keeps them in memory (Cache), and takeover writes them back to
// conntrack (Committer).
package statesync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Op says what a record does to the receiver's copy of a flow.
type Op uint8

const (
	// OpUpdate adds the flow or replaces the receiver's copy.
	OpUpdate Op = 1
	// OpDestroy removes the flow.
	OpDestroy Op = 2
)

// Status holds the conntrack status bits a takeover needs.
type Status uint8

const (
	// StatusSeenReply is IPS_SEEN_REPLY: the server answered.
	StatusSeenReply Status = 1 << 0
	// StatusAssured is IPS_ASSURED: the kernel will not evict the entry
	// early under pressure.
	StatusAssured Status = 1 << 1
)

// IP protocol numbers the records carry. Other protocols are not synced.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// FlowKey is a flow's original tuple, as the client sent it. For ICMP and
// ICMPv6, SrcPort is the query's identifier and DstPort is type<<8|code;
// the type is one conntrack tracks as a query (see icmpReplyType).
type FlowKey struct {
	Proto            uint8
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
}

// TCPInfo is conntrack's TCP protocol state for a flow: the state and each
// direction's window scale and flags (IP_CT_TCP_FLAG_*).
type TCPInfo struct {
	State                   uint8
	WScaleOrig, WScaleReply uint8
	FlagsOrig, FlagsReply   uint8
}

// Record is one flow as a gateway saw it: its original tuple and the source
// address and port its NAT chose. The receiver rebuilds the reply tuple from
// the original, since conntrack applies a NAT binding only to an entry whose
// reply side is not yet translated.
type Record struct {
	Op  Op
	Key FlowKey
	// NAT is the translated source: the egress address and the port.
	NAT    netip.AddrPort
	Status Status
	// Timeout is the seconds left before the entry expires, when read.
	Timeout uint32
	// Mark is the entry's mark, within the mark bits the agent owns.
	Mark uint32
	// TCP is set for TCP flows only.
	TCP TCPInfo
}

// The encoding. A frame's payload starts with the version and the frame
// type; a records frame then holds a count and the records. Each record:
//
//	op u8, flags u8 (bit 0 IPv6, bit 1 seen reply, bit 2 assured), proto u8,
//	src, dst, NAT address (4 or 16 bytes each),
//	src port, dst port, NAT port (u16 each), timeout u32, mark u32,
//	for TCP only: state, wscale orig, wscale reply, flags orig, flags reply.
//
// All integers are big-endian.
const (
	// Version is the encoding's version. A receiver refuses other versions,
	// so a mixed-version pool loses sync, not correctness.
	Version uint8 = 1

	flagIPv6      = 1 << 0
	flagSeenReply = 1 << 1
	flagAssured   = 1 << 2
	knownFlags    = flagIPv6 | flagSeenReply | flagAssured

	recordFixed  = 3 + 2*3 + 4 + 4 // everything but the addresses and TCP
	tcpLen       = 5
	minRecordLen = recordFixed + 3*4
	maxRecordLen = recordFixed + 3*16 + tcpLen
)

var (
	errShort       = errors.New("record truncated")
	errBadOp       = errors.New("unknown record op")
	errBadFlags    = errors.New("unknown record flags")
	errBadProto    = errors.New("protocol not synced")
	errBadFamily   = errors.New("addresses of mixed families")
	errBadICMPFam  = errors.New("ICMP protocol does not match the address family")
	errBadICMPType = errors.New("ICMP type is not a query conntrack tracks")
	errBadTCPState = errors.New("TCP state is not one conntrack keeps")
	errBadVersion  = errors.New("unknown encoding version")
	errBadType     = errors.New("unknown frame type")
	errBadCount    = errors.New("record count larger than the frame")
	errTrailing    = errors.New("bytes after the last record")
	errEmptyFrame  = errors.New("empty frame")
	errUnsupported = errors.New("record cannot be encoded")
)

func supported(proto uint8, v6 bool) error {
	switch proto {
	case ProtoTCP, ProtoUDP:
		return nil
	case ProtoICMP:
		if v6 {
			return errBadICMPFam
		}
		return nil
	case ProtoICMPv6:
		if !v6 {
			return errBadICMPFam
		}
		return nil
	}
	return errBadProto
}

// Valid reports why a record cannot be encoded, or nil.
func (r *Record) Valid() error {
	if r.Op != OpUpdate && r.Op != OpDestroy {
		return errBadOp
	}
	src, dst, nat := r.Key.Src, r.Key.Dst, r.NAT.Addr()
	if !src.IsValid() || !dst.IsValid() || !nat.IsValid() {
		return fmt.Errorf("%w: an address is missing", errUnsupported)
	}
	v6 := !src.Is4()
	if src.Is4In6() || dst.Is4In6() || nat.Is4In6() || src.Zone() != "" || dst.Zone() != "" || nat.Zone() != "" {
		return fmt.Errorf("%w: mapped or zoned address", errUnsupported)
	}
	if dst.Is4() == v6 || nat.Is4() == v6 {
		return errBadFamily
	}
	if err := supported(r.Key.Proto, v6); err != nil {
		return err
	}
	switch r.Key.Proto {
	case ProtoICMP, ProtoICMPv6:
		if _, ok := icmpReplyType(r.Key.Proto, uint8(r.Key.DstPort>>8)); !ok { //nolint:gosec // the type half
			return errBadICMPType
		}
	case ProtoTCP:
		// A destroy event carries no protocol info, so its state is 0.
		if r.Op == OpUpdate && (r.TCP.State == tcpStateNone || r.TCP.State > tcpStateMax) {
			return errBadTCPState
		}
	}
	return nil
}

// TCP states conntrack keeps (enum tcp_conntrack): 1 SYN_SENT to 9
// SYN_SENT2. 0 is NONE, never a confirmed entry's; the kernel refuses a
// create with a state of 10 or more.
const (
	tcpStateNone        = 0
	tcpStateSynSent     = 1
	tcpStateSynRecv     = 2
	tcpStateEstablished = 3
	tcpStateFinWait     = 4
	tcpStateCloseWait   = 5
	tcpStateLastAck     = 6
	tcpStateTimeWait    = 7
	tcpStateClose       = 8
	tcpStateSynSent2    = 9
	tcpStateMax         = tcpStateSynSent2
)

// icmpReplyType returns the reply type of an ICMP or ICMPv6 query that
// conntrack tracks, and false for any other type. These are the types that
// may open a conntrack entry (valid_new in nf_conntrack_proto_icmp.c and
// nf_conntrack_proto_icmpv6.c) and their replies (invmap there): echo,
// timestamp, information and address mask for ICMP; echo and node
// information for ICMPv6. Every other type is an error or untracked, so it
// never has an entry of its own to sync.
func icmpReplyType(proto, typ uint8) (uint8, bool) {
	if proto == ProtoICMP {
		switch typ {
		case 8, 13, 15, 17: // echo, timestamp, info, address mask
			if typ == 8 {
				return 0, true
			}
			return typ + 1, true
		}
		return 0, false
	}
	switch typ {
	case 128, 139: // echo request, node information query
		return typ + 1, true
	}
	return 0, false
}

// AppendRecord appends r's encoding to b.
func AppendRecord(b []byte, r *Record) ([]byte, error) {
	if err := r.Valid(); err != nil {
		return b, err
	}
	var flags uint8
	if r.Key.Src.Is6() {
		flags |= flagIPv6
	}
	if r.Status&StatusSeenReply != 0 {
		flags |= flagSeenReply
	}
	if r.Status&StatusAssured != 0 {
		flags |= flagAssured
	}
	b = append(b, byte(r.Op), flags, r.Key.Proto)
	b = appendAddr(b, r.Key.Src)
	b = appendAddr(b, r.Key.Dst)
	b = appendAddr(b, r.NAT.Addr())
	b = binary.BigEndian.AppendUint16(b, r.Key.SrcPort)
	b = binary.BigEndian.AppendUint16(b, r.Key.DstPort)
	b = binary.BigEndian.AppendUint16(b, r.NAT.Port())
	b = binary.BigEndian.AppendUint32(b, r.Timeout)
	b = binary.BigEndian.AppendUint32(b, r.Mark)
	if r.Key.Proto == ProtoTCP {
		t := r.TCP
		b = append(b, t.State, t.WScaleOrig, t.WScaleReply, t.FlagsOrig, t.FlagsReply)
	}
	return b, nil
}

// appendAddr appends an address's bytes: 4 for IPv4, 16 for IPv6.
func appendAddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		v := a.As4()
		return append(b, v[:]...)
	}
	v := a.As16()
	return append(b, v[:]...)
}

// decodeRecord decodes one record from the front of b and returns the rest.
func decodeRecord(b []byte, r *Record) ([]byte, error) {
	if len(b) < 3 {
		return nil, errShort
	}
	op, flags, proto := Op(b[0]), b[1], b[2]
	if op != OpUpdate && op != OpDestroy {
		return nil, errBadOp
	}
	if flags&^knownFlags != 0 {
		return nil, errBadFlags
	}
	v6 := flags&flagIPv6 != 0
	if err := supported(proto, v6); err != nil {
		return nil, err
	}
	alen := 4
	if v6 {
		alen = 16
	}
	need := recordFixed + 3*alen
	if proto == ProtoTCP {
		need += tcpLen
	}
	if len(b) < need {
		return nil, errShort
	}
	p := b[3:]
	addr := func() netip.Addr {
		var a netip.Addr
		if v6 {
			a = netip.AddrFrom16([16]byte(p[:16]))
		} else {
			a = netip.AddrFrom4([4]byte(p[:4]))
		}
		p = p[alen:]
		return a
	}
	*r = Record{Op: op, Key: FlowKey{Proto: proto}}
	r.Key.Src, r.Key.Dst = addr(), addr()
	nat := addr()
	r.Key.SrcPort = binary.BigEndian.Uint16(p)
	r.Key.DstPort = binary.BigEndian.Uint16(p[2:])
	r.NAT = netip.AddrPortFrom(nat, binary.BigEndian.Uint16(p[4:]))
	r.Timeout = binary.BigEndian.Uint32(p[6:])
	r.Mark = binary.BigEndian.Uint32(p[10:])
	p = p[14:]
	if flags&flagSeenReply != 0 {
		r.Status |= StatusSeenReply
	}
	if flags&flagAssured != 0 {
		r.Status |= StatusAssured
	}
	if proto == ProtoTCP {
		r.TCP = TCPInfo{State: p[0], WScaleOrig: p[1], WScaleReply: p[2], FlagsOrig: p[3], FlagsReply: p[4]}
		p = p[tcpLen:]
	}
	// What the encoder refuses, the decoder refuses: IPv4-mapped
	// addresses, ICMP types and TCP states conntrack does not keep. So
	// decoding and encoding again gives back the input.
	if err := r.Valid(); err != nil {
		return nil, err
	}
	return p, nil
}
