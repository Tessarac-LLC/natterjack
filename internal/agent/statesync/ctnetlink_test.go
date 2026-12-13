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
)

// natSrc reads CTA_NAT_SRC from a create request: the range's addresses and
// ports.
func natSrc(t *testing.T, msg []byte) (minIP, maxIP netip.Addr, minPort, maxPort uint16) {
	t.Helper()
	err := attrs(msg[nfgenLen:], func(typ uint16, v []byte) error {
		if typ != ctaNATSrc {
			return nil
		}
		return attrs(v, func(typ uint16, v []byte) error {
			switch typ {
			case ctaNATV4MinIP, ctaNATV6MinIP:
				minIP, _ = netip.AddrFromSlice(v)
			case ctaNATV4MaxIP, ctaNATV6MaxIP:
				maxIP, _ = netip.AddrFromSlice(v)
			case ctaNATProto:
				return attrs(v, func(typ uint16, v []byte) error {
					p := binary.BigEndian.Uint16(v)
					if typ == ctaProtoNATPortMin {
						minPort = p
					} else {
						maxPort = p
					}
					return nil
				})
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

// The create request carries the untranslated reply tuple (the original,
// inverted) and the NAT result as CTA_NAT_SRC: the shape the lab showed
// conntrack translates with.
func TestCreateRequest(t *testing.T) {
	for _, r := range sampleRecords()[:5] {
		var m msgBuilder
		appendCreate(&m, &r, 42, 300)
		msgs, err := splitMessages(m.b)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("%v %d", err, len(msgs))
		}
		msg := msgs[0]
		if msg.typ != nfnlSubsysCTNetlink<<8|ctMsgNew || msg.seq != 42 ||
			msg.flags != nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl {
			t.Fatalf("header %+v", msg)
		}
		wantFamily := uint8(afInet)
		if r.Key.Src.Is6() {
			wantFamily = afInet6
		}
		if msg.data[0] != wantFamily {
			t.Fatalf("family %d", msg.data[0])
		}
		e, err := parseEntry(msg.data)
		if err != nil {
			t.Fatal(err)
		}
		k := r.Key
		if e.orig.src != k.Src || e.orig.dst != k.Dst || e.orig.proto != k.Proto {
			t.Fatalf("orig %+v", e.orig)
		}
		if e.reply.src != k.Dst || e.reply.dst != k.Src {
			t.Fatalf("reply is not the untranslated original: %+v", e.reply)
		}
		switch k.Proto {
		case ProtoTCP, ProtoUDP:
			if e.orig.sport != k.SrcPort || e.orig.dport != k.DstPort || e.reply.sport != k.DstPort || e.reply.dport != k.SrcPort {
				t.Fatalf("ports orig %+v reply %+v", e.orig, e.reply)
			}
		default:
			if e.orig.icmpID != k.SrcPort || e.reply.icmpID != k.SrcPort || uint16(e.orig.icmpType)<<8|uint16(e.orig.icmpCd) != k.DstPort {
				t.Fatalf("icmp orig %+v reply %+v", e.orig, e.reply)
			}
			want := uint8(icmpEchoReply)
			if k.Proto == ProtoICMPv6 {
				want = icmpv6EchoReply
			}
			if e.reply.icmpType != want {
				t.Fatalf("reply type %d", e.reply.icmpType)
			}
		}
		lo, hi, plo, phi := natSrc(t, msg.data)
		if lo != r.NAT.Addr() || hi != r.NAT.Addr() || plo != r.NAT.Port() || phi != r.NAT.Port() {
			t.Fatalf("NAT %v-%v %d-%d, want %v", lo, hi, plo, phi, r.NAT)
		}
		if e.timeout != 300 || e.mark != r.Mark {
			t.Fatalf("timeout %d mark %#x", e.timeout, e.mark)
		}
		if e.status != ipsConfirmed|ipsSeenReply|ipsAssured && k.Proto == ProtoTCP {
			t.Fatalf("status %#x", e.status)
		}
		if k.Proto == ProtoTCP {
			if !e.hasTCP || e.tcp.State != r.TCP.State || e.tcp.WScaleOrig != 7 || e.tcp.WScaleReply != 9 {
				t.Fatalf("tcp %+v", e.tcp)
			}
			// Kept flags plus liberal tracking; MAXACK_SET (0x20) dropped.
			if e.tcp.FlagsOrig != 0x03|tcpFlagBeLiberal || e.tcp.FlagsReply != 0x03|tcpFlagBeLiberal {
				t.Fatalf("tcp flags %#x %#x", e.tcp.FlagsOrig, e.tcp.FlagsReply)
			}
		} else if e.hasTCP {
			t.Fatal("TCP info on a non-TCP flow")
		}
	}
}

// kernelEntry builds an entry as the kernel reports one: original tuple,
// translated reply tuple, status, timeout, mark.
func kernelEntry(proto uint8, src, dst, natTo netip.AddrPort, status, mark uint32) []byte {
	var m msgBuilder
	at := m.header(nfnlSubsysCTNetlink<<8|ctMsgNew, 0, 0, afInet)
	m.tuple(ctaTupleOrig, src.Addr(), dst.Addr(), proto, src.Port(), dst.Port(), 0, 0)
	m.tuple(ctaTupleReply, dst.Addr(), natTo.Addr(), proto, dst.Port(), natTo.Port(), 0, 0)
	m.be32(ctaStatus, status)
	m.be32(ctaTimeout, 117)
	m.be32(ctaMark, mark)
	if proto == ProtoTCP {
		m.begin(ctaProtoinfo)
		m.begin(ctaProtoinfoTCP)
		m.u8(ctaTCPState, 3)
		m.u8(ctaTCPWScaleOrig, 7)
		m.u8(ctaTCPWScaleReply, 8)
		m.attr(ctaTCPFlagsOrig, []byte{0x23, 0})
		m.attr(ctaTCPFlagsReply, []byte{0x03, 0})
		m.end()
		m.end()
	}
	m.finish(at)
	return m.b[nlmsgHdrLen:]
}

func TestEntryToRecord(t *testing.T) {
	src, dst := ap("10.0.0.5:40000"), ap("198.51.100.1:443")
	nat := ap("192.0.2.1:1025")
	egress := func(a netip.Addr) bool { return a == egressA }
	natted := uint32(ipsSrcNAT | ipsSeenReply | ipsAssured | 1<<3)

	e, err := parseEntry(kernelEntry(ProtoTCP, src, dst, nat, natted, 0xdead0003))
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.record(OpUpdate, egress, 0x000f0000|0xffff)
	if err != nil {
		t.Fatal(err)
	}
	want := Record{
		Op: OpUpdate, Key: FlowKey{Proto: ProtoTCP, Src: src.Addr(), Dst: dst.Addr(), SrcPort: 40000, DstPort: 443},
		NAT: nat, Status: StatusSeenReply | StatusAssured, Timeout: 117, Mark: 0x000d0003,
		TCP: TCPInfo{State: 3, WScaleOrig: 7, WScaleReply: 8, FlagsOrig: 0x23, FlagsReply: 0x03},
	}
	if r != want {
		t.Fatalf("got %+v\nwant %+v", r, want)
	}

	cases := map[string][]byte{
		"not NATed":      kernelEntry(ProtoUDP, src, dst, src, ipsSeenReply, 0),
		"no SRC_NAT bit": kernelEntry(ProtoUDP, src, dst, nat, ipsSeenReply, 0),
		"other egress":   kernelEntry(ProtoUDP, src, dst, ap("192.0.2.9:1025"), natted, 0),
		"unsynced proto": kernelEntry(132, src, dst, nat, natted, 0),
	}
	for name, b := range cases {
		e, err := parseEntry(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r, err := e.record(OpUpdate, egress, ^uint32(0)); err == nil {
			t.Errorf("%s: synced %+v", name, r)
		}
	}
	// A destroy event is synced whatever its status says.
	e, _ = parseEntry(kernelEntry(ProtoUDP, src, dst, nat, 0, 0))
	if r, err := e.record(OpDestroy, egress, ^uint32(0)); err != nil || r.Op != OpDestroy {
		t.Fatalf("destroy: %+v %v", r, err)
	}
	if _, err := parseEntry([]byte{2, 0, 0, 0}); err == nil {
		t.Fatal("entry without tuples parsed")
	}
}

func TestSplitMessagesAndErrno(t *testing.T) {
	var m msgBuilder
	for i := range 3 {
		at := m.header(nlmError, 0, uint32(i+1), 0)
		m.b = m.b[:len(m.b)-nfgenLen]
		m.b = binary.NativeEndian.AppendUint32(m.b, uint32(int32(-i)))
		m.finish(at)
	}
	msgs, err := splitMessages(m.b)
	if err != nil || len(msgs) != 3 {
		t.Fatalf("%v %d", err, len(msgs))
	}
	for i, msg := range msgs {
		code, err := errno(msg)
		if err != nil || code != int32(-i) || msg.seq != uint32(i+1) {
			t.Fatalf("%d: %d %v", i, code, err)
		}
	}
	if _, err := splitMessages(append([]byte{0xff, 0xff, 0, 0}, make([]byte, 12)...)); err == nil {
		t.Fatal("accepted a length past the buffer")
	}
	if _, err := errno(nlMsg{}); err == nil {
		t.Fatal("errno of an empty message")
	}
	var dump msgBuilder
	appendDump(&dump, 9, afInet6)
	msgs, _ = splitMessages(dump.b)
	if len(msgs) != 1 || msgs[0].flags != nlmFRequest|nlmFDump || msgs[0].data[0] != afInet6 {
		t.Fatalf("dump request %+v", msgs)
	}
}
