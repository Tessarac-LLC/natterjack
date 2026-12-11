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
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The translator run on crafted packets with the kernel's test runner: the
// edges a live flow rarely reaches.

// tcActShot is the tc verdict that drops a packet.
const tcActShot = 2

// sum is the Internet checksum's one's-complement sum of b.
func sum(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func fold16(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func pseudo6(src, dst netip.Addr, length int, next byte) []byte {
	b := append(src.AsSlice(), dst.AsSlice()...)
	b = binary.BigEndian.AppendUint32(b, uint32(length)) //nolint:gosec // test lengths fit
	return append(b, 0, 0, 0, next)
}

func ipv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	h := make([]byte, 20)
	h[0], h[8], h[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload))) //nolint:gosec // test lengths fit
	copy(h[12:], src.AsSlice())
	copy(h[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(h[10:], fold16(sum(h)))
	return append(h, payload...)
}

func ipv6(src, dst netip.Addr, next byte, payload []byte) []byte {
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, next, 64
	binary.BigEndian.PutUint16(h[4:], uint16(len(payload))) //nolint:gosec // test lengths fit
	copy(h[8:], src.AsSlice())
	copy(h[24:], dst.AsSlice())
	return append(h, payload...)
}

func udp(sport, dport uint16, n int) []byte {
	b := make([]byte, 8+n)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(8+n)) //nolint:gosec // test lengths fit
	return b
}

func ether(proto uint16, l3 []byte) []byte {
	b := make([]byte, 14)
	binary.BigEndian.PutUint16(b[12:], proto)
	return append(b, l3...)
}

// icmp6Error is an ICMPv6 error of type and the 32-bit field rest, about an
// inner IPv6 packet, with a valid checksum.
func icmp6Error(src, dst netip.Addr, typ byte, rest uint32, inner []byte) []byte {
	m := make([]byte, 8)
	m[0] = typ
	binary.BigEndian.PutUint32(m[4:], rest)
	m = append(m, inner...)
	binary.BigEndian.PutUint16(m[2:], fold16(sum(pseudo6(src, dst, len(m), unix.IPPROTO_ICMPV6))+sum(m)))
	return ipv6(src, dst, unix.IPPROTO_ICMPV6, m)
}

// icmp4FragNeeded is an ICMPv4 fragmentation-needed error with mtu, about
// an inner IPv4 packet whose total length is innerLen.
func icmp4FragNeeded(src, dst netip.Addr, mtu uint16, inner []byte) []byte {
	m := make([]byte, 8)
	m[0], m[1] = 3, 4
	binary.BigEndian.PutUint16(m[6:], mtu)
	m = append(m, inner...)
	binary.BigEndian.PutUint16(m[2:], fold16(sum(m)))
	return ipv4(src, dst, unix.IPPROTO_ICMP, m)
}

func xlatProgram(t *testing.T) (*ebpf.Program, Config) {
	t.Helper()
	cfg := DefaultConfig()
	ns := newNS(t)
	var prog *ebpf.Program
	inNS(t, ns, func() error {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: XlatLink}}); err != nil {
			return err
		}
		l, err := netlink.LinkByName(XlatLink)
		if err != nil {
			return err
		}
		coll, err := loadXlat(l, xlatParams{prefix: WellKnownPrefix}, cfg)
		if err != nil {
			return err
		}
		t.Cleanup(coll.Close)
		prog = coll.Programs["nj_xlat"]
		return nil
	})
	return prog, cfg
}

func runXlat(t *testing.T, prog *ebpf.Program, pkt []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, len(pkt)+256)
	ret, err := prog.Run(&ebpf.RunOptions{Data: pkt, DataOut: out})
	must(t, err)
	return ret, out
}

func TestTranslatorEdges(t *testing.T) {
	privileged(t)
	prog, cfg := xlatProgram(t)
	internet := netip.MustParseAddr("203.0.113.1")
	remote6 := embed(WellKnownPrefix, internet)

	t.Run("packet too big MTU to fragmentation needed", func(t *testing.T) {
		// Inner packet: a reply from the internet host to the flow, as the
		// pod saw it, after NAT66 put Xlat6 back.
		inner := ipv6(remote6, cfg.Xlat6, unix.IPPROTO_UDP, udp(53, 4000, 0))
		for mtu, want := range map[uint32]uint16{
			0: 68, 10: 68, 19: 68, 87: 68, 88: 68, 89: 69, 1280: 1260, 9001: 8981, 70000: 65535, 0xffffffff: 65535,
		} {
			pkt := ether(unix.ETH_P_IPV6, icmp6Error(cfg.Xlat6, remote6, 2, mtu, inner))
			ret, out := runXlat(t, prog, pkt)
			if ret != tcActRedirect {
				t.Fatalf("MTU %d: verdict %d", mtu, ret)
			}
			l3 := out[14:]
			icmp := l3[20:]
			if icmp[0] != 3 || icmp[1] != 4 {
				t.Fatalf("MTU %d: ICMPv4 type %d code %d, want 3/4", mtu, icmp[0], icmp[1])
			}
			if got := binary.BigEndian.Uint16(icmp[6:]); got != want {
				t.Errorf("packet too big with MTU %d became fragmentation needed with MTU %d, want %d", mtu, got, want)
			}
			total := int(binary.BigEndian.Uint16(l3[2:]))
			if fold16(sum(icmp[:total-20])) != 0 {
				t.Errorf("MTU %d: ICMPv4 checksum is wrong", mtu)
			}
			if fold16(sum(l3[:20])) != 0 {
				t.Errorf("MTU %d: IPv4 header checksum is wrong", mtu)
			}
		}
	})

	t.Run("fragmentation needed without an MTU takes the RFC 1191 plateau", func(t *testing.T) {
		for innerLen, want := range map[int]uint32{
			1500: 1492 + 20, 600: 1280, 9000: 8166 + 20, 65000: 32000 + 20, 2002: 1492 + 20, 2003: 2002 + 20,
		} {
			inner := ipv4(cfg.Xlat4, internet, unix.IPPROTO_UDP, udp(4000, 53, 0))
			binary.BigEndian.PutUint16(inner[2:], uint16(innerLen)) //nolint:gosec // test lengths fit
			binary.BigEndian.PutUint16(inner[10:], 0)
			binary.BigEndian.PutUint16(inner[10:], fold16(sum(inner[:20])))
			pkt := ether(unix.ETH_P_IP, icmp4FragNeeded(internet, cfg.Xlat4, 0, inner))
			ret, out := runXlat(t, prog, pkt)
			if ret != tcActRedirect {
				t.Fatalf("inner %d: verdict %d", innerLen, ret)
			}
			l3 := out[14:]
			icmp := l3[40:]
			if icmp[0] != 2 {
				t.Fatalf("inner %d: ICMPv6 type %d, want packet too big", innerLen, icmp[0])
			}
			if got := binary.BigEndian.Uint32(icmp[4:]); got != want {
				t.Errorf("fragmentation needed with no MTU for a %d-byte packet became packet too big with MTU %d, want %d", innerLen, got, want)
			}
			plen := int(binary.BigEndian.Uint16(l3[4:]))
			src, _ := netip.AddrFromSlice(l3[8:24])
			dst, _ := netip.AddrFromSlice(l3[24:40])
			if fold16(sum(pseudo6(src, dst, plen, unix.IPPROTO_ICMPV6))+sum(icmp[:plen])) != 0 {
				t.Errorf("inner %d: ICMPv6 checksum is wrong", innerLen)
			}
		}
	})

	t.Run("a zero payload length is dropped", func(t *testing.T) {
		pkt := ipv6(cfg.Xlat6, remote6, unix.IPPROTO_UDP, udp(4000, 53, 20))
		binary.BigEndian.PutUint16(pkt[4:], 0)
		if ret, _ := runXlat(t, prog, ether(unix.ETH_P_IPV6, pkt)); ret != tcActShot {
			t.Fatalf("an IPv6 packet with payload length 0 got verdict %d, want dropped", ret)
		}
	})
}
