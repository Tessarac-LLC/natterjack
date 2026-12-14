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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func tcpRecord(src, dst, nat string) Record {
	s, d := ap(src), ap(dst)
	return Record{
		Op:      OpUpdate,
		Key:     FlowKey{Proto: ProtoTCP, Src: s.Addr(), Dst: d.Addr(), SrcPort: s.Port(), DstPort: d.Port()},
		NAT:     ap(nat),
		Status:  StatusSeenReply | StatusAssured,
		Timeout: 431999,
		Mark:    0x00030000,
		TCP:     TCPInfo{State: 3, WScaleOrig: 7, WScaleReply: 9, FlagsOrig: 0x23, FlagsReply: 0x03},
	}
}

func udpRecord(src, dst, nat string) Record {
	r := tcpRecord(src, dst, nat)
	r.Key.Proto, r.TCP, r.Status, r.Timeout = ProtoUDP, TCPInfo{}, StatusSeenReply, 29
	return r
}

func sampleRecords() []Record {
	icmp := udpRecord("10.0.0.5:4242", "198.51.100.1:2048", "192.0.2.1:777")
	icmp.Key.Proto = ProtoICMP
	icmp6 := udpRecord("[fd00::5]:4242", "[2001:db8::1]:32768", "[2001:db8:1::1]:777")
	icmp6.Key.Proto = ProtoICMPv6
	destroy := udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1000")
	destroy.Op = OpDestroy
	return []Record{
		tcpRecord("10.0.0.5:40000", "198.51.100.1:443", "192.0.2.1:40000"),
		tcpRecord("[fd00::5]:40000", "[2001:db8::1]:443", "[2001:db8:1::1]:1025"),
		udpRecord("10.0.0.5:5353", "198.51.100.1:53", "192.0.2.1:61000"),
		icmp, icmp6, destroy,
	}
}

func TestRecordRoundTrip(t *testing.T) {
	in := sampleRecords()
	payload, skipped := AppendFrame(nil, FrameRecords, in)
	if skipped != 0 {
		t.Fatalf("skipped %d valid records", skipped)
	}
	f, err := DecodeFrame(payload)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != FrameRecords || !reflect.DeepEqual(f.Records, in) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", f.Records, in)
	}
	// Compact: an IPv4 UDP record is 29 bytes, a TCP one 34.
	one, _ := AppendRecord(nil, &in[2])
	if len(one) != 29 {
		t.Errorf("IPv4 UDP record is %d bytes, want 29", len(one))
	}
	one, _ = AppendRecord(nil, &in[0])
	if len(one) != 34 {
		t.Errorf("IPv4 TCP record is %d bytes, want 34", len(one))
	}
}

func TestRecordValid(t *testing.T) {
	base := udpRecord("10.0.0.5:1", "198.51.100.1:2", "192.0.2.1:3")
	cases := map[string]func(*Record){
		"no op":          func(r *Record) { r.Op = 0 },
		"unknown op":     func(r *Record) { r.Op = 9 },
		"no source":      func(r *Record) { r.Key.Src = netip.Addr{} },
		"no NAT address": func(r *Record) { r.NAT = netip.AddrPort{} },
		"mixed families": func(r *Record) { r.NAT = ap("[2001:db8::1]:3") },
		"mixed dst":      func(r *Record) { r.Key.Dst = netip.MustParseAddr("2001:db8::1") },
		"mapped":         func(r *Record) { r.Key.Src = netip.MustParseAddr("::ffff:10.0.0.5") },
		"zoned":          func(r *Record) { r.Key.Src = netip.MustParseAddr("fe80::1%eth0") },
		"SCTP":           func(r *Record) { r.Key.Proto = 132 },
		"ICMP over IPv6": func(r *Record) {
			*r = udpRecord("[fd00::5]:1", "[2001:db8::1]:2", "[2001:db8::2]:3")
			r.Key.Proto = ProtoICMP
		},
		"ICMPv6 over v4": func(r *Record) { r.Key.Proto = ProtoICMPv6 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			mutate(&r)
			if _, err := AppendRecord(nil, &r); err == nil {
				t.Fatal("encoded an invalid record")
			}
			_, skipped := AppendFrame(nil, FrameRecords, []Record{base, r})
			if skipped != 1 {
				t.Fatalf("skipped %d, want 1", skipped)
			}
		})
	}
}

func TestDecodeFrameRefuses(t *testing.T) {
	good, _ := AppendFrame(nil, FrameRecords, sampleRecords())
	withRecord := func(rec []byte) []byte {
		b := []byte{Version, byte(FrameRecords), 0, 0, 0, 1}
		return append(b, rec...)
	}
	rec, _ := AppendRecord(nil, &sampleRecords()[0])
	badFlags := bytes.Clone(rec)
	badFlags[1] |= 0x80
	badOp := bytes.Clone(rec)
	badOp[0] = 0
	badProto := bytes.Clone(rec)
	badProto[2] = 132
	cases := map[string]struct {
		in   []byte
		want error
	}{
		"empty":           {nil, errEmptyFrame},
		"one byte":        {[]byte{Version}, errEmptyFrame},
		"version":         {[]byte{2, byte(FrameRecords), 0, 0, 0, 0}, errBadVersion},
		"type":            {[]byte{Version, 9}, errBadType},
		"no count":        {[]byte{Version, byte(FrameRecords), 0, 0}, errShort},
		"huge count":      {[]byte{Version, byte(FrameRecords), 0xff, 0xff, 0xff, 0xff, 1, 2, 3}, errBadCount},
		"count over body": {withRecord(rec)[:6+20], errBadCount},
		"trailing":        {append(bytes.Clone(good), 0), errTrailing},
		"resync body":     {[]byte{Version, byte(FrameResyncStart), 0}, errTrailing},
		"flags":           {withRecord(badFlags), errBadFlags},
		"op":              {withRecord(badOp), errBadOp},
		"proto":           {withRecord(badProto), errBadProto},
		"truncated":       {withRecord(rec[:len(rec)-1]), errShort},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeFrame(c.in)
			if !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
		})
	}
	// Every truncation of a valid frame is refused, never a panic.
	for i := range len(good) {
		if _, err := DecodeFrame(good[:i]); err == nil {
			t.Fatalf("accepted a frame cut to %d of %d bytes", i, len(good))
		}
	}
}

// A count that would need a huge allocation is refused before allocating.
func TestDecodeFrameHugeCountDoesNotAllocate(t *testing.T) {
	in := []byte{Version, byte(FrameRecords), 0xff, 0xff, 0xff, 0xff}
	in = append(in, make([]byte, 64)...)
	allocs := testing.AllocsPerRun(100, func() { _, _ = DecodeFrame(in) })
	if allocs > 2 {
		t.Fatalf("%v allocations for a refused count", allocs)
	}
}

func TestResyncFrames(t *testing.T) {
	for _, typ := range []FrameType{FrameResyncStart, FrameResyncEnd} {
		b, _ := AppendFrame(nil, typ, sampleRecords())
		f, err := DecodeFrame(b)
		if err != nil || f.Type != typ || f.Records != nil {
			t.Fatalf("%d: %+v %v", typ, f, err)
		}
	}
}

func TestReadWriteFrame(t *testing.T) {
	var w bytes.Buffer
	payload, _ := AppendFrame(nil, FrameRecords, sampleRecords())
	if err := WriteFrame(&w, payload); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&w, []byte{Version, byte(FrameResyncEnd)}); err != nil {
		t.Fatal(err)
	}
	var buf []byte
	got, buf, err := ReadFrame(&w, buf)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("first frame: %v", err)
	}
	got, _, err = ReadFrame(&w, buf)
	if err != nil || !bytes.Equal(got, []byte{Version, byte(FrameResyncEnd)}) {
		t.Fatalf("second frame: %v", err)
	}
	if _, _, err := ReadFrame(&w, buf); err == nil {
		t.Fatal("read past the end")
	}

	if err := WriteFrame(&w, nil); err == nil {
		t.Fatal("wrote an empty frame")
	}
	if err := WriteFrame(&w, make([]byte, MaxFrameSize+1)); err == nil {
		t.Fatal("wrote an oversized frame")
	}
}

func TestReadFrameRefusesBadLengths(t *testing.T) {
	for _, n := range []uint32{0, MaxFrameSize + 1, 0xffffffff} {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		in := append(b[:], make([]byte, 16)...)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, _, err := ReadFrame(bytes.NewReader(in), nil); err == nil {
			t.Fatalf("accepted length %d", n)
		}
		runtime.ReadMemStats(&after)
		if d := after.TotalAlloc - before.TotalAlloc; d > 64<<10 {
			t.Fatalf("length %d: allocated %d bytes before refusing", n, d)
		}
	}
	// A frame cut short is an error, not a short payload.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 100)
	_, _, err := ReadFrame(strings.NewReader(string(b[:])+"short"), nil)
	if err == nil {
		t.Fatal("accepted a truncated frame")
	}
}

// The decoder refuses every record the encoder refuses, so a frame decoded
// and encoded again is the frame received: IPv4-mapped addresses, ICMP
// types conntrack does not track as queries, TCP states it does not keep.
func TestDecodeRefusesWhatEncodeRefuses(t *testing.T) {
	v6 := udpRecord("[fd00::5]:1000", "[2001:db8::1]:53", "[2001:db8:1::1]:1000")
	enc := func(r Record) []byte {
		b, skipped := AppendFrame(nil, FrameRecords, []Record{r})
		if skipped != 0 {
			t.Fatalf("could not encode %+v", r)
		}
		return b
	}
	const addrs = 2 + 4 + 3 // version, type, count, op, flags, proto
	mapped := netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()
	cases := map[string][]byte{}
	for i, name := range []string{"mapped source", "mapped destination", "mapped NAT"} {
		b := enc(v6)
		copy(b[addrs+16*i:], mapped)
		cases[name] = b
	}
	icmp := sampleRecords()[3]
	b := enc(icmp)
	b[addrs+12+2] = 3 // the type byte of DstPort: destination unreachable
	cases["ICMP error type"] = b
	tcp := tcpRecord("10.0.0.5:40000", "198.51.100.1:443", "192.0.2.1:40000")
	for _, st := range []byte{0, 10, 255} {
		b := enc(tcp)
		b[len(b)-5] = st
		cases[fmt.Sprintf("TCP state %d", st)] = b
	}
	for name, b := range cases {
		if f, err := DecodeFrame(b); err == nil {
			t.Errorf("%s: decoded %+v", name, f.Records)
		}
	}
	// A TCP destroy carries no state, and is fine.
	d := tcp
	d.Op, d.TCP = OpDestroy, TCPInfo{}
	if _, err := DecodeFrame(enc(d)); err != nil {
		t.Fatal(err)
	}
}
