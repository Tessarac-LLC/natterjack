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
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// geneveHeader builds the GENEVE header the fake sends and a gateway must
// return: version 0, the options' length in 4-byte words, the protocol of
// the inner packet, VNI 0.
func geneveHeader(cookie uint32, endpoint uint64, proto uint16) []byte {
	opts := geneveOptions(cookie, endpoint)
	h := make([]byte, 8, 8+len(opts))
	h[0] = byte(len(opts) / 4)
	binary.BigEndian.PutUint16(h[2:], proto)
	return append(h, opts...)
}

func udpPacket(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 28)
	p[0], p[9] = 0x45, 17
	copy(p[12:], netip.MustParseAddr(src).AsSlice())
	copy(p[16:], netip.MustParseAddr(dst).AsSlice())
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	return p
}

func TestGeneveOptionsRoundTrip(t *testing.T) {
	opts := geneveOptions(0xdeadbeef, 0x0102030405060708)
	// Three options of 4-byte headers: 8 + 8 + 4 bytes of values.
	if len(opts) != 32 {
		t.Fatalf("options are %d bytes, want 32", len(opts))
	}
	inner := udpPacket("10.250.1.100", "203.0.113.1", 40000, 80)
	pkt := append(geneveHeader(0xdeadbeef, 0x0102030405060708, 0x0800), inner...)
	got, cookie, err := decap(pkt)
	if err != nil || cookie != 0xdeadbeef || !bytes.Equal(got, inner) {
		t.Fatalf("decap: cookie %08x, %v, inner equal %v", cookie, err, bytes.Equal(got, inner))
	}
}

func TestDecapRefusesWhatTheLoadBalancerWould(t *testing.T) {
	good := append(geneveHeader(1, 2, 0x0800), udpPacket("10.0.0.1", "10.0.0.2", 1, 2)...)
	cases := map[string]func([]byte) []byte{
		"version 1":            func(p []byte) []byte { p[0] |= 0x40; return p },
		"options past the end": func(p []byte) []byte { p[0] = 0x3f; return p[:40] },
		"no cookie": func(p []byte) []byte {
			// Turn the type-3 option into another class.
			p[8+24] = 0x99
			return p
		},
		"short": func(p []byte) []byte { return p[:4] },
	}
	for name, mutate := range cases {
		p := mutate(bytes.Clone(good))
		if _, _, err := decap(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := decap(good); err != nil {
		t.Fatal(err)
	}
}

func TestFlowsReverse(t *testing.T) {
	out, ok := parseInner(udpPacket("10.250.1.100", "203.0.113.1", 40000, 80))
	back, ok2 := parseInner(udpPacket("203.0.113.1", "10.250.1.100", 80, 40000))
	if !ok || !ok2 || back.reversed() != out {
		t.Fatalf("a reply's flow %+v reversed is %+v, want %+v", back, back.reversed(), out)
	}
	if _, ok := parseInner([]byte{0x45, 0}); ok {
		t.Error("a truncated packet parsed")
	}
}

func TestSubnetHost(t *testing.T) {
	if got := subnetHost("10.250.1.0/24", 5); got.String() != "10.250.1.5" {
		t.Fatalf("got %s", got)
	}
}

// Successive connections from one host to one destination, ports two
// apart as Linux gives them, are spread over two targets: with the bare
// FNV-1a hash, the target chosen by its lowest bit was the same for all of
// them, and a test that waited for a flow through one gateway never got
// one.
func TestFlowHashSpreadsSuccessivePorts(t *testing.T) {
	src, dst := netip.MustParseAddr("10.250.1.100"), netip.MustParseAddr("203.0.113.1")
	for _, base := range []uint16{40000, 40192, 51200} {
		seen := map[uint32]int{}
		for i := range uint16(16) {
			k := flowKey{proto: 6, src: src, dst: dst, sport: base + 2*i, dport: 7000}
			seen[k.hash()%2]++
		}
		if len(seen) != 2 || seen[0] < 3 || seen[1] < 3 {
			t.Fatalf("16 connections from port %d up, two apart: targets %v", base, seen)
		}
	}
}
