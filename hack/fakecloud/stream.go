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
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The stream test: a long-lived TCP connection and a UDP flow through a
// gateway, to the internet host, which answers every message with the
// address and port it came from. A flow that survives a gateway's death
// keeps one source throughout and goes on answering.

// streamPort is the internet host's stream port, TCP and UDP.
const streamPort = 7000

// serveStream answers on the internet host: each line (TCP) or datagram
// (UDP) "N" with "N <source address:port>".
func serveStream(ctx context.Context, tcp net.Listener, udp net.PacketConn) {
	go func() {
		<-ctx.Done()
		_ = tcp.Close()
		_ = udp.Close()
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewScanner(c)
				for r.Scan() {
					if _, err := fmt.Fprintf(c, "%s %s\n", r.Text(), c.RemoteAddr()); err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(fmt.Appendf(nil, "%s %s", buf[:n], from), from)
		}
	}()
}

// StreamResult is what the stream client saw.
type StreamResult struct {
	Proto    string   `json:"proto"`
	Sent     int      `json:"sent"`
	Received int      `json:"received"`
	Sources  []string `json:"sources"`
	// MaxGapMs is the longest time between two answers, MaxGapAtMs when
	// it began (the answer before it), and LastMs when the last answer
	// came, all from the start; StartedAt is the start (RFC 3339, UTC), so
	// the gap can be set beside the other clocks of a run.
	MaxGapMs   int64  `json:"maxGapMs"`
	MaxGapAtMs int64  `json:"maxGapAtMs"`
	LastMs     int64  `json:"lastMs"`
	StartedAt  string `json:"startedAt,omitempty"`
	// WriteStalls counts messages a TCP connection could not take within
	// stallTimeout: the peer stopped taking data. The client goes on, so
	// it still ends on time.
	WriteStalls int    `json:"writeStalls,omitempty"`
	Err         string `json:"err,omitempty"`
	// ErrMs is when Err happened, from the start.
	ErrMs int64 `json:"errMs,omitempty"`
	// Partial marks a progress record, written while the flow runs; AtMs
	// is when it was taken, from the start. The last record has neither.
	Partial bool  `json:"partial,omitempty"`
	AtMs    int64 `json:"atMs,omitempty"`
}

// stallTimeout bounds one write, and shutdownGrace how long the client
// waits for its reader once the duration is up: a peer that stops taking
// data, or a read that does not return, must not keep the client past its
// duration (an EKS run lost both records of a flow that never ended).
const (
	stallTimeout  = time.Second
	shutdownGrace = 3 * time.Second
	// readerStop is how long the reader has to return once its deadline
	// is set, after the answers were awaited.
	readerStop = 500 * time.Millisecond
)

// streamOptions are the client's hooks: onFirst is told the first answer's
// source; report gets a progress record every progress interval and as
// soon as the first answer comes; dial replaces the network, for tests.
type streamOptions struct {
	onFirst  func(src string)
	progress time.Duration
	report   func(StreamResult)
	dial     func(ctx context.Context, proto, target string) (net.Conn, error)
}

// runStream is "fakecloud stream": it sends a message every interval for
// duration and prints a StreamResult as one JSON line; with -progress, a
// partial one every progress interval before it, so a flow that never
// ends still shows how far it got.
func runStream(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stream", flag.ContinueOnError)
	proto := fs.String("proto", "tcp", "tcp or udp")
	target := fs.String("target", fmt.Sprintf("203.0.113.1:%d", streamPort), "the internet host's stream address")
	duration := fs.Duration("duration", time.Minute, "how long to stream")
	every := fs.Duration("interval", 100*time.Millisecond, "time between messages")
	first := fs.String("first", "", "file to write the first answer's source to, as soon as it comes")
	progress := fs.Duration("progress", 0, "write a partial record this often, and on the first answer (0: only the last)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("stream: %w", err)
	}
	var outMu sync.Mutex
	write := func(r StreamResult) error {
		outMu.Lock()
		defer outMu.Unlock()
		return json.NewEncoder(out).Encode(r)
	}
	opts := streamOptions{progress: *progress}
	if *first != "" {
		opts.onFirst = func(src string) { _ = os.WriteFile(*first, []byte(src+"\n"), 0o644) } //nolint:gosec // read by the test as another user
	}
	if *progress > 0 {
		opts.report = func(r StreamResult) { _ = write(r) }
	}
	res := streamFlow(*proto, *target, *duration, *every, opts)
	if err := write(res); err != nil {
		return fmt.Errorf("stream: %w", err)
	}
	return nil
}

// streamFlow streams for duration, and returns by then (and shutdownGrace
// and readerStop) whatever the network does: once the duration is up it
// sends nothing more and waits, up to shutdownGrace, for the answers still
// on their way.
func streamFlow(proto, target string, duration, every time.Duration, opts streamOptions) StreamResult {
	res := StreamResult{Proto: proto}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	dial := opts.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	c, err := dial(ctx, proto, target)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	res.StartedAt = start.UTC().Format(time.RFC3339Nano)
	var mu sync.Mutex
	last := start
	// snapshot is a progress record; the caller holds no lock.
	snapshot := func() StreamResult {
		mu.Lock()
		defer mu.Unlock()
		r := res
		r.Sources = slices.Clone(res.Sources)
		r.Partial, r.AtMs = true, time.Since(start).Milliseconds()
		return r
	}
	got := func(line string) {
		mu.Lock()
		now := time.Now()
		if gap := now.Sub(last).Milliseconds(); gap > res.MaxGapMs {
			res.MaxGapMs, res.MaxGapAtMs = gap, last.Sub(start).Milliseconds()
		}
		last = now
		res.LastMs = now.Sub(start).Milliseconds()
		res.Received++
		firstSrc := ""
		if _, src, ok := strings.Cut(strings.TrimSpace(line), " "); ok && !slices.Contains(res.Sources, src) {
			res.Sources = append(res.Sources, src)
			if len(res.Sources) == 1 {
				firstSrc = src
			}
		}
		mu.Unlock()
		if firstSrc == "" {
			return
		}
		if opts.onFirst != nil {
			opts.onFirst(firstSrc)
		}
		if opts.report != nil {
			opts.report(snapshot())
		}
	}
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if res.Err == "" && ctx.Err() == nil {
			res.Err, res.ErrMs = err.Error(), time.Since(start).Milliseconds()
		}
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		if proto == "tcp" {
			r := bufio.NewScanner(c)
			for r.Scan() {
				got(r.Text())
			}
			if err := r.Err(); err != nil {
				fail(err)
			} else {
				fail(errors.New("the server closed the connection"))
			}
			return
		}
		buf := make([]byte, 128)
		for {
			n, err := c.Read(buf)
			if err != nil {
				// A refused datagram (an ICMP error) is not the end.
				if ctx.Err() != nil {
					return
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				fail(err)
				time.Sleep(every)
				continue
			}
			got(string(buf[:n]))
		}
	}()
	if opts.report != nil && opts.progress > 0 {
		go func() {
			t := time.NewTicker(opts.progress)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					opts.report(snapshot())
				}
			}
		}()
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			// Nothing more is sent. The gap since the last answer counts
			// to here, the end of the stream, not to the end of the wait
			// below: with a UDP datagram lost the wait never sees every
			// answer and would add itself to the gap. The answers still on
			// their way are awaited, up to shutdownGrace, before the reader
			// is stopped: cutting it at once counted the last message
			// unanswered.
			mu.Lock()
			if gap := time.Since(last).Milliseconds(); gap > res.MaxGapMs {
				res.MaxGapMs, res.MaxGapAtMs = gap, last.Sub(start).Milliseconds()
			}
			mu.Unlock()
			end := time.Now().Add(shutdownGrace)
			for time.Now().Before(end) {
				mu.Lock()
				answered := res.Received >= res.Sent
				mu.Unlock()
				if answered {
					break
				}
				select {
				case <-readDone:
				case <-time.After(10 * time.Millisecond):
				}
			}
			_ = c.SetDeadline(time.Now())
			select {
			case <-readDone:
			case <-time.After(readerStop):
				mu.Lock()
				if res.Err == "" {
					res.Err = "the reader did not stop"
				}
				mu.Unlock()
			}
			mu.Lock()
			defer mu.Unlock()
			r := res
			r.Sources = slices.Clone(res.Sources)
			return r
		case <-tick.C:
			// A tick that fired while a write stalled is not a reason to
			// write again once the duration is up: the end comes first.
			if ctx.Err() != nil {
				continue
			}
		}
		msg := strconv.Itoa(n)
		if proto == "tcp" {
			msg += "\n"
		}
		// Never longer than stallTimeout: a write that blocks would keep the
		// loop from seeing the end.
		_ = c.SetWriteDeadline(time.Now().Add(stallTimeout))
		if _, err := c.Write([]byte(msg)); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				mu.Lock()
				res.WriteStalls++
				mu.Unlock()
				continue
			}
			fail(err)
			if proto == "tcp" {
				continue
			}
		}
		mu.Lock()
		res.Sent++
		mu.Unlock()
	}
}
