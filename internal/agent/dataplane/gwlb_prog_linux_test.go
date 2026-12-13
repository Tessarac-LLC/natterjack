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
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The Gateway Load Balancer programs run on crafted packets with the
// kernel's test runner: every check on what comes in, and the exact bytes of
// what goes back.

const tcActOK = 0

// awsClass is the GENEVE option class of AWS's Gateway Load Balancer.
const awsClass = 0x0108

// geneveOpt is one GENEVE option: class, type and data (a multiple of 4).
func geneveOpt(class uint16, typ byte, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, class)
	b = append(b, typ, byte(len(data)/4))
	return append(b, data...)
}

// awsOptions are the options the load balancer sends: its endpoint, an
// attachment when attachment is not zero, and the flow cookie.
func awsOptions(endpoint, attachment uint64, cookie uint32) []byte {
	o := geneveOpt(awsClass, 1, binary.BigEndian.AppendUint64(nil, endpoint))
	if attachment != 0 {
		o = append(o, geneveOpt(awsClass, 2, binary.BigEndian.AppendUint64(nil, attachment))...)
	}
	return append(o, geneveOpt(awsClass, 3, binary.BigEndian.AppendUint32(nil, cookie))...)
}

// geneveHeader is a GENEVE header of version 0 carrying protocol and opts,
// with VNI 0 as the load balancer sends it.
func geneveHeader(proto uint16, opts []byte) []byte {
	b := []byte{byte(len(opts) / 4), 0}
	b = binary.BigEndian.AppendUint16(b, proto)
	b = append(b, 0, 0, 0, 0)
	return append(b, opts...)
}

func udpWith(sport, dport uint16, payload []byte) []byte {
	b := udp(sport, dport, 0)
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(payload))) //nolint:gosec // test lengths fit
	return append(b, payload...)
}

// tcpSegment is a bare TCP header from sport to dport with flags.
func tcpSegment(sport, dport uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	b[12], b[13] = 5<<4, flags
	return b
}

// encapsulated is a frame from the load balancer at gwlb, port sport, to
// target, with GENEVE header hdr around inner.
func encapsulated(gwlb, target netip.Addr, sport uint16, hdr, inner []byte) []byte {
	return ether(unix.ETH_P_IP, ipv4(gwlb, target, unix.IPPROTO_UDP, udpWith(sport, 6081, append(append([]byte{}, hdr...), inner...))))
}

var (
	lbAddr     = netip.MustParseAddr("10.0.32.5")
	lbSubnet   = netip.MustParsePrefix("10.0.32.0/28")
	lbTarget   = netip.MustParseAddr("10.0.9.30")
	lbClient   = netip.MustParseAddr("10.0.40.5")
	lbClient6  = netip.MustParseAddr("2001:db8:40::5")
	lbInternet = netip.MustParseAddr("203.0.113.1")
)

type gwlbProgs struct {
	in, out *ebpf.Program
	coll    *ebpf.Collection
}

// gwlbPrograms loads the programs with lbTarget as the target and lbSubnet
// as the load balancer's.
func gwlbPrograms(t *testing.T) gwlbProgs {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(gwlbObject))
	must(t, err)
	coll, err := ebpf.NewCollection(spec)
	must(t, err)
	t.Cleanup(coll.Close)
	must(t, coll.Maps["nj_gwlb_targets"].Put(lbTarget.As4(), uint8(1)))
	must(t, coll.Maps["nj_gwlb_sources"].Put(lpmKey{Len: uint32(lbSubnet.Bits()), Addr: be32(lbSubnet.Addr())}, uint8(1)))
	return gwlbProgs{in: coll.Programs[gwlbIn], out: coll.Programs[gwlbOut], coll: coll}
}

func (g gwlbProgs) run(t *testing.T, prog *ebpf.Program, pkt []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, len(pkt)+512)
	opts := &ebpf.RunOptions{Data: pkt, DataOut: out}
	ret, err := prog.Run(opts)
	must(t, err)
	return ret, out[:len(opts.DataOut)]
}

func (g gwlbProgs) stat(t *testing.T, i uint32) uint64 {
	t.Helper()
	var per []uint64
	must(t, g.coll.Maps["nj_gwlb_stats"].Lookup(i, &per))
	var n uint64
	for _, v := range per {
		n += v
	}
	return n
}

// Counter indexes, as gwlb.c numbers them.
const (
	statDecap = iota
	statEncap
	statStale
	dropSource
	dropMalformed
	dropOptions
	dropFailed
)

// flowKey is gwlb.c's struct flow_key.
type flowKey struct {
	Src, Dst     [16]byte
	Sport, Dport uint16 // network order, as the packet has them
	Proto        uint8
	Family       uint8
	Pad          uint16
}

// gwlbFlow is gwlb.c's struct flow.
type gwlbFlow struct {
	GWLB, Target [4]byte
	Sport        uint16 // network order
	Len          uint16
	Hdr          [72]byte
}

func netPort(p uint16) uint16 {
	b := binary.BigEndian.AppendUint16(nil, p)
	return binary.NativeEndian.Uint16(b)
}

// replyKey is the key of the flow whose replies go from src:sport to
// dst:dport.
func replyKey(src, dst netip.Addr, proto uint8, sport, dport uint16) flowKey {
	k := flowKey{Proto: proto, Family: 4}
	if src.Is6() {
		k.Family = 6
		k.Src, k.Dst = src.As16(), dst.As16()
	} else {
		s, d := src.As4(), dst.As4()
		copy(k.Src[:], s[:])
		copy(k.Dst[:], d[:])
	}
	if proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP {
		k.Sport, k.Dport = netPort(sport), netPort(dport)
	}
	return k
}

func TestGWLBPrograms(t *testing.T) {
	privileged(t)
	g := gwlbPrograms(t)
	opts := awsOptions(0x0123456789abcdef, 0x1122334455667788, 0xc0ffee01)
	hdr := geneveHeader(unix.ETH_P_IP, opts)
	request := ipv4(lbClient, lbInternet, unix.IPPROTO_UDP, udpWith(40001, 9000, []byte("hello")))

	t.Run("decapsulates and records the flow under its reply's 5-tuple", func(t *testing.T) {
		before := g.stat(t, statDecap)
		ret, out := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51000, hdr, request))
		if ret != tcActOK {
			t.Fatalf("verdict %d, want pass", ret)
		}
		if !bytes.Equal(out[14:], request) || binary.BigEndian.Uint16(out[12:]) != unix.ETH_P_IP {
			t.Fatalf("decapsulated\n%s\nwant\n%s", hex.Dump(out), hex.Dump(request))
		}
		var f gwlbFlow
		must(t, g.coll.Maps["nj_gwlb_flows"].Lookup(replyKey(lbInternet, lbClient, unix.IPPROTO_UDP, 9000, 40001), &f))
		if f.GWLB != lbAddr.As4() || f.Target != lbTarget.As4() || f.Sport != netPort(51000) || !bytes.Equal(f.Hdr[:f.Len], hdr) {
			t.Fatalf("recorded %+v", f)
		}
		if g.stat(t, statDecap) != before+1 {
			t.Fatal("decapsulation not counted")
		}
	})

	t.Run("the reply goes back byte for byte as the load balancer wants it", func(t *testing.T) {
		reply := ipv4(lbInternet, lbClient, unix.IPPROTO_UDP, udpWith(9000, 40001, []byte("hello yourself")))
		ret, out := g.run(t, g.out, ether(unix.ETH_P_IP, reply))
		if ret != tcActRedirect {
			t.Fatalf("verdict %d, want redirect to the neighbor", ret)
		}
		// Built independently: outer IPv4 from the target to the load
		// balancer, ID 0, DF, TTL 64; UDP from its port to 6081, checksum 0;
		// the header as it came, cookie and all.
		outer := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, unix.IPPROTO_UDP, 0, 0}
		outer = append(outer, lbTarget.AsSlice()...)
		outer = append(outer, lbAddr.AsSlice()...)
		total := 20 + 8 + len(hdr) + len(reply)
		binary.BigEndian.PutUint16(outer[2:], uint16(total)) //nolint:gosec // test lengths fit
		binary.BigEndian.PutUint16(outer[10:], fold16(sum(outer)))
		outer = append(outer, udpWith(51000, 6081, nil)...)
		binary.BigEndian.PutUint16(outer[24:], uint16(total-20)) //nolint:gosec // test lengths fit
		want := append(append(outer, hdr...), reply...)
		if !bytes.Equal(out[14:], want) || binary.BigEndian.Uint16(out[12:]) != unix.ETH_P_IP {
			t.Fatalf("encapsulated\n%s\nwant\n%s", hex.Dump(out[14:]), hex.Dump(want))
		}
	})

	t.Run("a new cookie is used for later replies", func(t *testing.T) {
		newHdr := geneveHeader(unix.ETH_P_IP, awsOptions(0x0123456789abcdef, 0x1122334455667788, 0xbadc0de5))
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51002, newHdr, request)); ret != tcActOK {
			t.Fatalf("verdict %d", ret)
		}
		reply := ipv4(lbInternet, lbClient, unix.IPPROTO_UDP, udpWith(9000, 40001, []byte("again")))
		_, out := g.run(t, g.out, ether(unix.ETH_P_IP, reply))
		if got := out[14+28 : 14+28+len(newHdr)]; !bytes.Equal(got, newHdr) {
			t.Fatalf("header after the cookie changed\n%s\nwant\n%s", hex.Dump(got), hex.Dump(newHdr))
		}
		if got := binary.BigEndian.Uint16(out[14+20:]); got != 51002 {
			t.Fatalf("source port %d, want the load balancer's new 51002", got)
		}
	})

	t.Run("no attachment option is fine", func(t *testing.T) {
		h := geneveHeader(unix.ETH_P_IP, awsOptions(7, 0, 9))
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51000, h, request)); ret != tcActOK {
			t.Fatalf("verdict %d", ret)
		}
	})

	t.Run("an unknown option that is not critical is kept and returned", func(t *testing.T) {
		o := append(geneveOpt(0x0200, 0x05, []byte{1, 2, 3, 4}), awsOptions(7, 0, 10)...)
		h := geneveHeader(unix.ETH_P_IP, o)
		tcp := ipv4(lbClient, lbInternet, unix.IPPROTO_TCP, tcpSegment(40002, 443, 0x02))
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51003, h, tcp)); ret != tcActOK {
			t.Fatalf("verdict %d", ret)
		}
		_, out := g.run(t, g.out, ether(unix.ETH_P_IP, ipv4(lbInternet, lbClient, unix.IPPROTO_TCP, tcpSegment(443, 40002, 0x12))))
		if got := out[14+28 : 14+28+len(h)]; !bytes.Equal(got, h) {
			t.Fatalf("header\n%s\nwant\n%s", hex.Dump(got), hex.Dump(h))
		}
	})

	t.Run("IPv6 inside, for NAT64", func(t *testing.T) {
		h6 := geneveHeader(unix.ETH_P_IPV6, awsOptions(8, 0, 11))
		remote := embed(WellKnownPrefix, lbInternet)
		req6 := ipv6(lbClient6, remote, unix.IPPROTO_TCP, tcpSegment(40003, 80, 0x02))
		ret, out := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51004, h6, req6))
		// The kernel reads the frame's type again through the device's
		// ingress.
		if ret != tcActRedirect {
			t.Fatalf("verdict %d, want redirect", ret)
		}
		if !bytes.Equal(out[14:], req6) || binary.BigEndian.Uint16(out[12:]) != unix.ETH_P_IPV6 {
			t.Fatalf("decapsulated\n%s", hex.Dump(out))
		}
		rep6 := ipv6(remote, lbClient6, unix.IPPROTO_TCP, tcpSegment(80, 40003, 0x12))
		ret, out = g.run(t, g.out, ether(unix.ETH_P_IPV6, rep6))
		if ret != tcActRedirect {
			t.Fatalf("reply verdict %d", ret)
		}
		l3 := out[14:]
		if binary.BigEndian.Uint16(out[12:]) != unix.ETH_P_IP || l3[0] != 0x45 || fold16(sum(l3[:20])) != 0 ||
			!bytes.Equal(l3[28:28+len(h6)], h6) || !bytes.Equal(l3[28+len(h6):], rep6) || binary.BigEndian.Uint16(l3[22:]) != 6081 {
			t.Fatalf("IPv6 reply encapsulated as\n%s", hex.Dump(out))
		}
	})

	t.Run("IPv6 fragments are neither recorded nor wrapped", func(t *testing.T) {
		remote := embed(WellKnownPrefix, lbInternet)
		// A Fragment header, then the first piece of a UDP datagram.
		frag := append([]byte{unix.IPPROTO_UDP, 0, 0, 1, 0, 0, 0, 7}, udpWith(40004, 53, []byte("piece"))...)
		h6 := geneveHeader(unix.ETH_P_IPV6, awsOptions(8, 0, 12))
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51006, h6, ipv6(lbClient6, remote, 44, frag))); ret != tcActRedirect {
			t.Fatalf("an IPv6 fragment from the load balancer: verdict %d, want decapsulated", ret)
		}
		var f gwlbFlow
		if err := g.coll.Maps["nj_gwlb_flows"].Lookup(replyKey(remote, lbClient6, 44, 0, 0), &f); err == nil {
			t.Fatal("an IPv6 fragment was recorded as a flow")
		}
		// Even with a flow on file for its addresses, a reply fragment goes
		// as it is: the load balancer drops fragments an appliance made.
		must(t, g.coll.Maps["nj_gwlb_flows"].Put(replyKey(remote, lbClient6, 44, 0, 0), gwlbFlow{GWLB: lbAddr.As4(), Target: lbTarget.As4(), Len: uint16(len(h6))}))
		reply := ipv6(remote, lbClient6, 44, frag)
		if ret, out := g.run(t, g.out, ether(unix.ETH_P_IPV6, reply)); ret != tcActOK || !bytes.Equal(out[14:], reply) {
			t.Fatalf("an IPv6 reply fragment: verdict %d, want passed as it is", ret)
		}
	})

	t.Run("ICMP echo replies match the 3-tuple", func(t *testing.T) {
		echoReq := ipv4(lbClient, lbInternet, unix.IPPROTO_ICMP, []byte{8, 0, 0, 0, 0, 1, 0, 1})
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51005, hdr, echoReq)); ret != tcActOK {
			t.Fatalf("verdict %d", ret)
		}
		ret, _ := g.run(t, g.out, ether(unix.ETH_P_IP, ipv4(lbInternet, lbClient, unix.IPPROTO_ICMP, []byte{0, 0, 0, 0, 0, 1, 0, 1})))
		if ret != tcActRedirect {
			t.Fatalf("echo reply verdict %d, want encapsulated", ret)
		}
	})

	t.Run("refused", func(t *testing.T) {
		bad := func(mutate func(h []byte) []byte) []byte { return mutate(append([]byte{}, hdr...)) }
		for name, c := range map[string]struct {
			pkt    []byte
			reason uint32
		}{
			"a source outside the load balancer's subnet": {encapsulated(netip.MustParseAddr("10.0.32.16"), lbTarget, 51000, hdr, request), dropSource},
			"version 1":                                     {encapsulated(lbAddr, lbTarget, 51000, bad(func(h []byte) []byte { h[0] |= 0x40; return h }), request), dropMalformed},
			"a control packet":                              {encapsulated(lbAddr, lbTarget, 51000, bad(func(h []byte) []byte { h[1] |= 0x80; return h }), request), dropMalformed},
			"an Ethernet payload":                           {encapsulated(lbAddr, lbTarget, 51000, bad(func(h []byte) []byte { h[2], h[3] = 0x65, 0x58; return h }), request), dropMalformed},
			"no endpoint option":                            {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, geneveOpt(awsClass, 3, []byte{1, 2, 3, 4})), request), dropOptions},
			"no flow cookie":                                {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, geneveOpt(awsClass, 1, make([]byte, 8))), request), dropOptions},
			"no options":                                    {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, nil), request), dropOptions},
			"a cookie of the wrong length":                  {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, append(geneveOpt(awsClass, 1, make([]byte, 8)), geneveOpt(awsClass, 3, make([]byte, 8))...)), request), dropOptions},
			"an unknown critical option":                    {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, append(opts, geneveOpt(0x0200, 0x81, nil)...)), request), dropOptions},
			"options longer than the header says":           {encapsulated(lbAddr, lbTarget, 51000, bad(func(h []byte) []byte { h[0]--; return h }), request), dropMalformed},
			"more options than kept":                        {encapsulated(lbAddr, lbTarget, 51000, geneveHeader(unix.ETH_P_IP, append(opts, geneveOpt(0x0200, 1, make([]byte, 36))...)), request), dropOptions},
			"an inner packet of the other family":           {encapsulated(lbAddr, lbTarget, 51000, bad(func(h []byte) []byte { h[2], h[3] = 0x86, 0xdd; return h }), request), dropMalformed},
			"a truncated inner packet":                      {encapsulated(lbAddr, lbTarget, 51000, hdr, request[:12]), dropMalformed},
			"an inner packet to a target, the health check": {encapsulated(lbAddr, lbTarget, 51000, hdr, ipv4(lbClient, lbTarget, unix.IPPROTO_TCP, tcpSegment(40009, 6088, 0x02))), dropMalformed},
		} {
			before := g.stat(t, c.reason)
			if ret, _ := g.run(t, g.in, c.pkt); ret != tcActShot {
				t.Errorf("%s: verdict %d, want dropped", name, ret)
			}
			if g.stat(t, c.reason) != before+1 {
				t.Errorf("%s: not counted under reason %d", name, c.reason)
			}
		}
		// A fragment, and IP options: the load balancer sends neither.
		frag := encapsulated(lbAddr, lbTarget, 51000, hdr, request)
		frag[14+6] = 0x20
		binary.BigEndian.PutUint16(frag[14+10:], 0)
		binary.BigEndian.PutUint16(frag[14+10:], fold16(sum(frag[14:34])))
		if ret, _ := g.run(t, g.in, frag); ret != tcActShot {
			t.Errorf("a fragment to a target: verdict %d, want dropped", ret)
		}
		// The IP length longer than the frame.
		long := encapsulated(lbAddr, lbTarget, 51000, hdr, request)
		binary.BigEndian.PutUint16(long[14+2:], uint16(len(long)))     //nolint:gosec // test lengths fit
		binary.BigEndian.PutUint16(long[14+24:], uint16(len(long)-34)) //nolint:gosec // test lengths fit
		if ret, _ := g.run(t, g.in, long); ret != tcActShot {
			t.Errorf("an IP length past the frame: verdict %d, want dropped", ret)
		}
	})

	t.Run("left alone", func(t *testing.T) {
		for name, pkt := range map[string][]byte{
			"GENEVE to an address that is not a target": encapsulated(lbAddr, netip.MustParseAddr("10.0.9.10"), 51000, hdr, request),
			"UDP to a target on another port":           ether(unix.ETH_P_IP, ipv4(lbAddr, lbTarget, unix.IPPROTO_UDP, udpWith(51000, 6082, hdr))),
			"TCP to a target, the health check":         ether(unix.ETH_P_IP, ipv4(lbAddr, lbTarget, unix.IPPROTO_TCP, tcpSegment(50000, 6088, 0x02))),
			"IPv6":                                      ether(unix.ETH_P_IPV6, ipv6(lbClient6, lbClient6, unix.IPPROTO_UDP, udpWith(1, 6081, hdr))),
		} {
			ret, out := g.run(t, g.in, pkt)
			if ret != tcActOK || !bytes.Equal(out, pkt) {
				t.Errorf("%s: verdict %d, changed %v; want passed unchanged", name, ret, !bytes.Equal(out, pkt))
			}
		}
		for name, pkt := range map[string][]byte{
			"a packet of no recorded flow": ipv4(lbInternet, lbClient, unix.IPPROTO_UDP, udpWith(9000, 40999, nil)),
			"a fragment of a recorded flow": func() []byte {
				p := ipv4(lbInternet, lbClient, unix.IPPROTO_UDP, udpWith(9000, 40001, nil))
				p[6] = 0x20
				return p
			}(),
			"an encapsulated reply, again": ipv4(lbTarget, lbAddr, unix.IPPROTO_UDP, udpWith(9000, 6081, nil)),
			"a recorded flow's other half": ipv4(lbClient, lbInternet, unix.IPPROTO_UDP, udpWith(40001, 9000, nil)),
		} {
			ret, out := g.run(t, g.out, ether(unix.ETH_P_IP, pkt))
			if ret != tcActOK || !bytes.Equal(out[14:], pkt) {
				t.Errorf("%s: verdict %d; want passed unchanged", name, ret)
			}
		}
	})

	t.Run("a target that moved away sends no more", func(t *testing.T) {
		must(t, g.coll.Maps["nj_gwlb_targets"].Delete(lbTarget.As4()))
		defer func() { must(t, g.coll.Maps["nj_gwlb_targets"].Put(lbTarget.As4(), uint8(1))) }()
		before := g.stat(t, statStale)
		reply := ipv4(lbInternet, lbClient, unix.IPPROTO_UDP, udpWith(9000, 40001, nil))
		if ret, _ := g.run(t, g.out, ether(unix.ETH_P_IP, reply)); ret != tcActOK {
			t.Fatalf("verdict %d, want passed", ret)
		}
		if g.stat(t, statStale) != before+1 {
			t.Fatal("not counted stale")
		}
		var f gwlbFlow
		if err := g.coll.Maps["nj_gwlb_flows"].Lookup(replyKey(lbInternet, lbClient, unix.IPPROTO_UDP, 9000, 40001), &f); err == nil {
			t.Fatal("the stale flow was kept")
		}
		// Nor is a new one taken on it.
		if ret, _ := g.run(t, g.in, encapsulated(lbAddr, lbTarget, 51000, hdr, request)); ret != tcActOK {
			t.Fatalf("GENEVE to a former target: verdict %d, want passed to the stack, which refuses it", ret)
		}
	})
}

func TestSavedMTU(t *testing.T) {
	for raw, want := range map[string]int{
		"02:00:00:00:09:0a 1500":   1500,
		"02:00:00:00:09:0A 9001\n": 9001,
		"02:00:00:00:09:0b 1500":   0, // another interface's
		"1500":                     0, // an older format
		"02:00:00:00:09:0a 67":     0,
		"02:00:00:00:09:0a x":      0,
		"":                         0,
	} {
		got, ok := savedMTU(raw, "02:00:00:00:09:0a")
		if (want == 0) == ok || got != want && ok {
			t.Errorf("savedMTU(%q) = %d, %v; want %d", raw, got, ok, want)
		}
	}
}
