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
	"net/netip"
	"testing"
)

// FuzzDecodeFrame: no input panics, a decoded frame allocates at most one
// record per minimum record length, and re-encoding a decoded frame gives
// back the input byte for byte, so the decoder accepts nothing it could not
// have been sent.
func FuzzDecodeFrame(f *testing.F) {
	good, _ := AppendFrame(nil, FrameRecords, sampleRecords())
	f.Add(good)
	f.Add([]byte{Version, byte(FrameResyncStart)})
	f.Add([]byte{Version, byte(FrameRecords), 0xff, 0xff, 0xff, 0xff})
	// An IPv6 record whose NAT address is IPv4-mapped.
	mapped, _ := AppendFrame(nil, FrameRecords, sampleRecords()[1:2])
	copy(mapped[2+4+3+32:], netip.MustParseAddr("::ffff:192.0.2.1").AsSlice())
	f.Add(mapped)
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := DecodeFrame(b)
		if err != nil {
			return
		}
		for i := range fr.Records {
			if err := fr.Records[i].Valid(); err != nil {
				t.Fatalf("decoded an invalid record %+v: %v", fr.Records[i], err)
			}
		}
		if len(fr.Records)*minRecordLen > len(b) {
			t.Fatalf("%d records from %d bytes", len(fr.Records), len(b))
		}
		again, skipped := AppendFrame(nil, fr.Type, fr.Records)
		if skipped != 0 {
			t.Fatalf("decoded %d records it cannot encode", skipped)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("re-encoding differs:\n in %x\nout %x", b, again)
		}
	})
}

// FuzzParseEntry: the netlink parsers never panic or read out of bounds,
// whatever the kernel (or a corrupt buffer) hands them.
func FuzzParseEntry(f *testing.F) {
	var m msgBuilder
	for _, r := range sampleRecords() {
		appendCreate(&m, &r, 1, 30)
	}
	f.Add(m.b)
	f.Add(m.b[nlmsgHdrLen:])
	egress := func(netip.Addr) bool { return true }
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, _ := splitMessages(b)
		for _, msg := range msgs {
			_, _ = errno(msg)
			if e, err := parseEntry(msg.data); err == nil {
				r, err := e.record(OpUpdate, egress, ^uint32(0))
				if err == nil {
					if _, err := AppendRecord(nil, &r); err != nil {
						t.Fatalf("parsed a record it cannot encode: %+v: %v", r, err)
					}
				}
			}
		}
		_, _ = parseEntry(b)
	})
}
