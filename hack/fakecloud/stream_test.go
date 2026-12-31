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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The stream client sees one source for a flow that keeps it, and every
// answer; a server that goes away mid-stream ends the TCP stream with an
// error.
func TestStream(t *testing.T) {
	tcp, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serveStream(t.Context(), tcp, udp)
	for _, proto := range []string{"tcp", "udp"} {
		var out bytes.Buffer
		first := t.TempDir() + "/first"
		if err := runStream([]string{"-proto", proto, "-target", tcp.Addr().String(), "-duration", "600ms", "-interval", "20ms", "-first", first}, &out); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(first); err != nil || !strings.HasPrefix(string(b), "127.0.0.1:") {
			t.Fatalf("%s: first source %q, %v", proto, b, err)
		}
		var res StreamResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.Err != "" || len(res.Sources) != 1 || !strings.HasPrefix(res.Sources[0], "127.0.0.1:") || res.Received < res.Sent/2 || res.Received < 5 || res.MaxGapMs > 1000 {
			t.Fatalf("%s: %+v", proto, res)
		}
	}
	// The server goes away.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan time.Time, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
		closed <- time.Now()
		_ = c.Close()
	}()
	res := streamFlow("tcp", ln.Addr().String(), 500*time.Millisecond, 20*time.Millisecond, streamOptions{})
	if res.Err == "" {
		t.Fatalf("a closed stream reported no error: %+v", res)
	}
	// When: soon after the server closed it, about 100ms in. The server
	// accepts before the client's dial returns and the stream starts, so the
	// close is dated from the stream's own start, not assumed at 100ms.
	start, err := time.Parse(time.RFC3339Nano, res.StartedAt)
	if err != nil {
		t.Fatal(err)
	}
	at := (<-closed).Sub(start).Milliseconds()
	if at < 50 || res.ErrMs < at || res.ErrMs > at+350 {
		t.Fatalf("the error is dated %dms into the stream, the close %dms, want soon after: %+v", res.ErrMs, at, res)
	}
}

// pipeDial dials one end of an in-memory connection whose other end the
// test holds: a write blocks until that end reads.
func pipeDial(peer chan<- net.Conn) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		peer <- b
		return a, nil
	}
}

// A peer that stops taking data (a TCP connection whose window closed)
// must not keep the client past its duration: each write gives up after
// stallTimeout, is counted, and the client ends on time with its record.
func TestStreamEndsOnTimeWhenThePeerStopsReading(t *testing.T) {
	peer := make(chan net.Conn, 1)
	start := time.Now()
	res := streamFlow("tcp", "peer", 1500*time.Millisecond, 20*time.Millisecond, streamOptions{dial: pipeDial(peer)})
	took := time.Since(start)
	_ = (<-peer).Close()
	if took > 1500*time.Millisecond+stallTimeout+shutdownGrace+readerStop+500*time.Millisecond {
		t.Fatalf("the client took %s for a 1.5s stream", took)
	}
	if res.WriteStalls == 0 || res.Sent != 0 || res.Received != 0 {
		t.Fatalf("writes to a peer that never reads: %+v", res)
	}
}

// stuckConn's reads ignore deadlines and closing, as a read that never
// returns would.
type stuckConn struct {
	net.Conn
	block chan struct{}
}

func (c stuckConn) Read([]byte) (int, error) { <-c.block; return 0, net.ErrClosed }

// A reader that never returns does not keep the client either: it ends
// shutdownGrace after its duration and says so.
func TestStreamEndsWhenItsReaderIsStuck(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _, _ = b.Read(make([]byte, 1<<20)) }() // takes the first write, then nothing
		return stuckConn{Conn: a, block: block}, nil
	}
	start := time.Now()
	res := streamFlow("udp", "peer", 300*time.Millisecond, 20*time.Millisecond, streamOptions{dial: dial})
	if took := time.Since(start); took > 300*time.Millisecond+stallTimeout+shutdownGrace+readerStop+500*time.Millisecond {
		t.Fatalf("the client took %s for a 300ms stream", took)
	}
	if res.Err != "the reader did not stop" {
		t.Fatalf("a stuck reader was not reported: %+v", res)
	}
}

// With -progress the client writes partial records while it runs (the
// first as soon as the first answer comes, naming its source), then the
// final one, which is not partial.
func TestStreamProgress(t *testing.T) {
	tcp, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serveStream(t.Context(), tcp, udp)
	var out bytes.Buffer
	if err := runStream([]string{"-proto", "tcp", "-target", tcp.Addr().String(), "-duration", "700ms", "-interval", "20ms", "-progress", "200ms"}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var recs []StreamResult
	for _, l := range lines {
		var r StreamResult
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
		recs = append(recs, r)
	}
	if len(recs) < 3 {
		t.Fatalf("want partial records and a final one, got %d lines: %s", len(recs), out.String())
	}
	first, final := recs[0], recs[len(recs)-1]
	if !first.Partial || len(first.Sources) != 1 || first.Received != 1 {
		t.Fatalf("the first record is not the first answer's: %+v", first)
	}
	for _, r := range recs[:len(recs)-1] {
		if !r.Partial || r.AtMs <= 0 {
			t.Fatalf("a progress record is not marked partial with its time: %+v", r)
		}
	}
	if final.Partial || final.AtMs != 0 || len(final.Sources) != 1 || final.Received < 10 || final.Err != "" {
		t.Fatalf("final record: %+v", final)
	}
}

// The record says when the longest gap began, and when the flow started,
// so a gap can be set beside the run's other clocks: a TCP peer that
// answers, goes quiet for 400 ms from about 200 ms in, then answers again.
func TestStreamRecordsWhenTheLongestGapBegan(t *testing.T) {
	peer := make(chan net.Conn, 1)
	go func() {
		c := <-peer
		r := bufio.NewScanner(c)
		start := time.Now()
		quiet := false
		for r.Scan() {
			if !quiet && time.Since(start) > 200*time.Millisecond {
				quiet = true
				time.Sleep(400 * time.Millisecond)
			}
			if _, err := fmt.Fprintf(c, "%s 198.51.100.1:1000\n", r.Text()); err != nil {
				return
			}
		}
	}()
	before := time.Now()
	res := streamFlow("tcp", "peer", time.Second, 20*time.Millisecond, streamOptions{dial: pipeDial(peer)})
	if res.MaxGapMs < 350 || res.MaxGapAtMs < 150 || res.MaxGapAtMs > 300 {
		t.Fatalf("longest gap %d ms from %d ms; want about 400 from about 200: %+v", res.MaxGapMs, res.MaxGapAtMs, res)
	}
	at, err := time.Parse(time.RFC3339Nano, res.StartedAt)
	if err != nil || at.Before(before.Add(-time.Second)) || at.After(before.Add(time.Second)) {
		t.Fatalf("started at %q (%v); want about %v", res.StartedAt, err, before.UTC())
	}
}

// Answers still on their way when the duration is up are awaited: a slow
// path must not count its last messages unanswered.
func TestStreamAwaitsTheLastAnswers(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			r := bufio.NewScanner(b)
			for r.Scan() {
				line := r.Text()
				time.AfterFunc(200*time.Millisecond, func() { _, _ = fmt.Fprintf(b, "%s 192.0.2.1:7\n", line) })
			}
		}()
		return a, nil
	}
	res := streamFlow("tcp", "peer", 500*time.Millisecond, 20*time.Millisecond, streamOptions{dial: dial})
	if res.Sent < 10 || res.Received != res.Sent || res.Err != "" {
		t.Fatalf("%d of %d answered (%q): the last answers were cut", res.Received, res.Sent, res.Err)
	}
}

// A datagram lost near the end is not a gap: waiting for its answer after
// the end does not count.
func TestStreamWaitForALostAnswerIsNoGap(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 128)
			for n := 0; ; n++ {
				k, err := b.Read(buf)
				if err != nil {
					return
				}
				if n == 5 {
					continue // lost
				}
				_, _ = fmt.Fprintf(b, "%s 192.0.2.1:7", buf[:k])
			}
		}()
		return a, nil
	}
	res := streamFlow("udp", "peer", 400*time.Millisecond, 20*time.Millisecond, streamOptions{dial: dial})
	if res.Received != res.Sent-1 || res.MaxGapMs > 500 {
		t.Fatalf("%d of %d answered, longest gap %d ms: the wait after the end counted as a gap", res.Received, res.Sent, res.MaxGapMs)
	}
}
