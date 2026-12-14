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
	"fmt"
	"io"
)

// FrameType says what a frame carries.
type FrameType uint8

const (
	// FrameRecords carries flow records.
	FrameRecords FrameType = 1
	// FrameResyncStart opens a full resync: every flow the sender has
	// follows, in records frames.
	FrameResyncStart FrameType = 2
	// FrameResyncEnd closes a full resync: the receiver drops the sender's
	// flows the resync did not name.
	FrameResyncEnd FrameType = 3
)

const (
	// MaxFrameSize bounds a frame's payload. A reader refuses a larger
	// length before it allocates anything.
	MaxFrameSize = 1 << 20
	// recordsPerFrame keeps a records frame under MaxFrameSize with the
	// largest records.
	recordsPerFrame = (MaxFrameSize - 6) / maxRecordLen
)

// Frame is a decoded frame.
type Frame struct {
	Type    FrameType
	Records []Record
}

// AppendFrame appends a frame's payload (without its length prefix) to b.
// Records that cannot be encoded are skipped and counted in skipped.
func AppendFrame(b []byte, t FrameType, recs []Record) (out []byte, skipped int) {
	b = append(b, Version, byte(t))
	if t != FrameRecords {
		return b, 0
	}
	at := len(b)
	b = append(b, 0, 0, 0, 0)
	n := 0
	for i := range recs {
		var err error
		if b, err = AppendRecord(b, &recs[i]); err != nil {
			skipped++
			continue
		}
		n++
	}
	binary.BigEndian.PutUint32(b[at:], uint32(n)) //nolint:gosec // n <= len(recs), an int from a slice
	return b, skipped
}

// DecodeFrame decodes a frame's payload. It never panics, and it allocates
// at most one Record per minimum record length of input.
func DecodeFrame(b []byte) (Frame, error) {
	if len(b) < 2 {
		return Frame{}, errEmptyFrame
	}
	if b[0] != Version {
		return Frame{}, fmt.Errorf("%w %d", errBadVersion, b[0])
	}
	f := Frame{Type: FrameType(b[1])}
	body := b[2:]
	switch f.Type {
	case FrameResyncStart, FrameResyncEnd:
		if len(body) != 0 {
			return Frame{}, errTrailing
		}
		return f, nil
	case FrameRecords:
	default:
		return Frame{}, fmt.Errorf("%w %d", errBadType, b[1])
	}
	if len(body) < 4 {
		return Frame{}, errShort
	}
	n := binary.BigEndian.Uint32(body)
	body = body[4:]
	if uint64(n)*minRecordLen > uint64(len(body)) {
		return Frame{}, errBadCount
	}
	f.Records = make([]Record, n)
	var err error
	for i := range f.Records {
		if body, err = decodeRecord(body, &f.Records[i]); err != nil {
			return Frame{}, fmt.Errorf("record %d: %w", i, err)
		}
	}
	if len(body) != 0 {
		return Frame{}, errTrailing
	}
	return f, nil
}

// WriteFrame writes a payload with its length prefix.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxFrameSize {
		return fmt.Errorf("frame of %d bytes: must be 1 to %d", len(payload), MaxFrameSize)
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(payload))) //nolint:gosec // bounded by MaxFrameSize above
	if _, err := w.Write(h[:]); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}

// ReadFrame reads one length-prefixed payload into buf, growing it up to
// MaxFrameSize, and returns the payload, which is valid until the next call.
func ReadFrame(r io.Reader, buf []byte) ([]byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, buf, fmt.Errorf("read frame length: %w", err)
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > MaxFrameSize {
		return nil, buf, fmt.Errorf("frame of %d bytes: must be 1 to %d", n, MaxFrameSize)
	}
	if uint32(cap(buf)) < n { //nolint:gosec // a capacity is never negative
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, buf, fmt.Errorf("read frame: %w", err)
	}
	return buf, buf, nil
}
