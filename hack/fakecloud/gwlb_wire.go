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

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"

	"golang.org/x/sys/unix"
)

// The fake Gateway Load Balancer's wire format, apart from its sockets so
// that it is tested on any system.

// awsClass is the GENEVE option class of AWS's TLVs.
const awsClass = 0x0108

type flowKey struct {
	proto        uint8
	src, dst     netip.Addr
	sport, dport uint16
}

// hash spreads flows over targets, as the load balancer's 5-tuple
// stickiness does. FNV-1a's low bits depend only on the low bits of each
// byte (it multiplies by an odd prime), so the target of two picked by its
// lowest bit was decided by the parity of the ports' two bytes: Linux
// gives a host's successive connections to one destination ports two
// apart, of one high byte, so every TCP connection of a test went to the
// same gateway. The finalizer (MurmurHash3's) mixes every bit into every
// other.
func (k flowKey) hash() uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte{k.proto})
	_, _ = h.Write(k.src.AsSlice())
	_, _ = h.Write(k.dst.AsSlice())
	_ = binary.Write(h, binary.BigEndian, k.sport)
	_ = binary.Write(h, binary.BigEndian, k.dport)
	x := h.Sum32()
	x ^= x >> 16
	x *= 0x85ebca6b
	x ^= x >> 13
	x *= 0xc2b2ae35
	x ^= x >> 16
	return x
}

// parseInner reads an IP packet's flow; ok is false for anything else.
func parseInner(p []byte) (flowKey, bool) {
	var k flowKey
	if len(p) < 1 {
		return k, false
	}
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return k, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return k, false
		}
		k.proto = p[9]
		k.src = netip.AddrFrom4([4]byte(p[12:16]))
		k.dst = netip.AddrFrom4([4]byte(p[16:20]))
		l4 = p[ihl:]
	case 6:
		if len(p) < 40 {
			return k, false
		}
		k.proto = p[6]
		k.src = netip.AddrFrom16([16]byte(p[8:24]))
		k.dst = netip.AddrFrom16([16]byte(p[24:40]))
		l4 = p[40:]
	default:
		return k, false
	}
	switch k.proto {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		if len(l4) < 4 {
			return k, false
		}
		k.sport, k.dport = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		if len(l4) >= 6 {
			k.sport = binary.BigEndian.Uint16(l4[4:]) // the echo identifier
		}
	}
	return k, true
}

func (k flowKey) reversed() flowKey {
	r := flowKey{proto: k.proto, src: k.dst, dst: k.src, sport: k.dport, dport: k.sport}
	if k.proto == unix.IPPROTO_ICMP || k.proto == unix.IPPROTO_ICMPV6 {
		r.sport, r.dport = k.sport, k.dport
	}
	return r
}

// geneveOptions are the AWS TLVs: the endpoint (type 1, 8 bytes), the
// attachment (type 2, 8 bytes) and the flow cookie (type 3, 4 bytes).
func geneveOptions(cookie uint32, endpoint uint64) []byte {
	opt := func(typ byte, v []byte) []byte {
		h := []byte{awsClass >> 8, awsClass & 0xff, typ, byte(len(v) / 4)} //nolint:gosec // 8 or 4 bytes
		return append(h, v...)
	}
	var e, a [8]byte
	binary.BigEndian.PutUint64(e[:], endpoint)
	binary.BigEndian.PutUint64(a[:], ^endpoint)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], cookie)
	out := opt(1, e[:])
	out = append(out, opt(2, a[:])...)
	return append(out, opt(3, c[:])...)
}

// decap checks a GENEVE packet as the load balancer does and returns the
// inner packet and its flow cookie.
func decap(p []byte) ([]byte, uint32, error) {
	if len(p) < 8 {
		return nil, 0, errors.New("short GENEVE header")
	}
	if p[0]>>6 != 0 {
		return nil, 0, fmt.Errorf("GENEVE version %d", p[0]>>6)
	}
	optLen := int(p[0]&0x3f) * 4
	if len(p) < 8+optLen {
		return nil, 0, errors.New("options run past the packet")
	}
	var cookie uint32
	seen := map[byte]bool{}
	for o := p[8 : 8+optLen]; len(o) >= 4; {
		l := int(o[3]&0x1f) * 4
		if len(o) < 4+l {
			return nil, 0, errors.New("an option runs past the options")
		}
		if binary.BigEndian.Uint16(o) == awsClass {
			seen[o[2]] = true
			if o[2] == 3 && l == 4 {
				cookie = binary.BigEndian.Uint32(o[4:])
			}
		}
		o = o[4+l:]
	}
	for _, typ := range []byte{1, 2, 3} {
		if !seen[typ] {
			return nil, 0, fmt.Errorf("AWS option type %d is missing", typ)
		}
	}
	return p[8+optLen:], cookie, nil
}

// subnetHost is the address at host index n of an IPv4 subnet.
func subnetHost(cidr string, n int) netip.Addr {
	p := netip.MustParsePrefix(cidr).Masked()
	b := p.Addr().As4()
	b[3] += byte(n) //nolint:gosec // small host numbers in a /24
	return netip.AddrFrom4(b)
}
