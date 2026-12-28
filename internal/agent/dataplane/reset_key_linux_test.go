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
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A record's key is laid out as the set's concatenated type and the
// rule's registers read it: each part padded to 4 bytes.
func TestResetTupleKey(t *testing.T) {
	v4 := resetTuple{src: netip.MustParseAddr("10.244.0.5"), dst: netip.MustParseAddr("203.0.113.1"), srcPort: 0x1234, dstPort: 443}
	want4 := []byte{10, 244, 0, 5, 203, 0, 113, 1, 0x12, 0x34, 0, 0, 0x01, 0xbb, 0, 0}
	if got := v4.key(); !bytes.Equal(got, want4) || len(got) != int(resetKey(false).Bytes) {
		t.Fatalf("IPv4 key %x (%d bytes), want %x (%d)", got, len(got), want4, resetKey(false).Bytes)
	}
	v6 := resetTuple{src: netip.MustParseAddr("fd00::5"), dst: netip.MustParseAddr("64:ff9b::cb00:7101"), srcPort: 1, dstPort: 2}
	got := v6.key()
	if len(got) != int(resetKey(true).Bytes) || len(got) != 40 {
		t.Fatalf("IPv6 key of %d bytes, want 40 (%d)", len(got), resetKey(true).Bytes)
	}
	if !bytes.Equal(got[32:], []byte{0, 1, 0, 0, 0, 2, 0, 0}) {
		t.Fatalf("IPv6 key ports %x", got[32:])
	}
}

// The filter matches what its inner filter matches, and records the TCP
// connections among them only, as their clients send them.
func TestRecordingFilter(t *testing.T) {
	flow := func(proto uint8, mark uint32, src string) *netlink.ConntrackFlow {
		return &netlink.ConntrackFlow{
			Forward: netlink.IPTuple{SrcIP: net.ParseIP(src), DstIP: net.ParseIP("203.0.113.1"), Protocol: proto, SrcPort: 4000, DstPort: 443},
			Reverse: netlink.IPTuple{SrcIP: net.ParseIP("203.0.113.1"), DstIP: net.ParseIP("10.0.1.50"), Protocol: proto, SrcPort: 443, DstPort: 61000},
			Mark:    mark,
		}
	}
	var tcp []resetTuple
	f := recordingFilter{filter: markFilter{mask: 0x00ff0000, marks: map[uint32]bool{firstMark: true}}, tcp: &tcp}
	for _, c := range []struct {
		flow  *netlink.ConntrackFlow
		match bool
	}{
		{flow(unix.IPPROTO_TCP, firstMark|0x1, "10.244.0.5"), true},
		{flow(unix.IPPROTO_UDP, firstMark, "10.244.0.6"), true},
		{flow(unix.IPPROTO_TCP, 2*firstMark, "10.244.0.7"), false},
		{flow(unix.IPPROTO_TCP, 0, "10.244.0.8"), false},
	} {
		if got := f.MatchConntrackFlow(c.flow); got != c.match {
			t.Fatalf("flow from %s mark %#x: match %v, want %v", c.flow.Forward.SrcIP, c.flow.Mark, got, c.match)
		}
	}
	want := resetTuple{src: netip.MustParseAddr("10.244.0.5"), dst: netip.MustParseAddr("203.0.113.1"), srcPort: 4000, dstPort: 443}
	if len(tcp) != 1 || tcp[0] != want {
		t.Fatalf("recorded %+v, want only %+v (the original direction, unmapped)", tcp, want)
	}
}
