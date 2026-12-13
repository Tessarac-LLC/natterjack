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
	// MaxGapMs is the longest time between two answers, and LastMs when
	// the last answer came, both from the start.
	MaxGapMs int64  `json:"maxGapMs"`
	LastMs   int64  `json:"lastMs"`
	Err      string `json:"err,omitempty"`
}

// runStream is "fakecloud stream": it sends a message every interval for
// duration and prints a StreamResult.
func runStream(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stream", flag.ContinueOnError)
	proto := fs.String("proto", "tcp", "tcp or udp")
	target := fs.String("target", fmt.Sprintf("203.0.113.1:%d", streamPort), "the internet host's stream address")
	duration := fs.Duration("duration", time.Minute, "how long to stream")
	every := fs.Duration("interval", 100*time.Millisecond, "time between messages")
	first := fs.String("first", "", "file to write the first answer's source to, as soon as it comes")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("stream: %w", err)
	}
	var onFirst func(string)
	if *first != "" {
		onFirst = func(src string) { _ = os.WriteFile(*first, []byte(src+"\n"), 0o644) } //nolint:gosec // read by the test as another user
	}
	res := streamFlow(*proto, *target, *duration, *every, onFirst)
	if err := json.NewEncoder(out).Encode(res); err != nil {
		return fmt.Errorf("stream: %w", err)
	}
	return nil
}

// streamFlow streams; onFirst, when set, is told the first answer's source.
func streamFlow(proto, target string, duration, every time.Duration, onFirst func(string)) StreamResult {
	res := StreamResult{Proto: proto}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, proto, target)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	var mu sync.Mutex
	last := start
	got := func(line string) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if gap := now.Sub(last).Milliseconds(); gap > res.MaxGapMs {
			res.MaxGapMs = gap
		}
		last = now
		res.LastMs = now.Sub(start).Milliseconds()
		res.Received++
		if _, src, ok := strings.Cut(strings.TrimSpace(line), " "); ok && !slices.Contains(res.Sources, src) {
			res.Sources = append(res.Sources, src)
			if len(res.Sources) == 1 && onFirst != nil {
				onFirst(src)
			}
		}
	}
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if res.Err == "" && ctx.Err() == nil {
			res.Err = err.Error()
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
	tick := time.NewTicker(every)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			_ = c.SetDeadline(time.Now())
			<-readDone
			mu.Lock()
			defer mu.Unlock()
			if gap := time.Since(last).Milliseconds(); gap > res.MaxGapMs {
				res.MaxGapMs = gap
			}
			return res
		case <-tick.C:
		}
		msg := strconv.Itoa(n)
		if proto == "tcp" {
			msg += "\n"
		}
		if _, err := c.Write([]byte(msg)); err != nil {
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
