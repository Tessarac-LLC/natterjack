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
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func isReset(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && !op.Timeout()
}

func TestHealthReply(t *testing.T) {
	for req, want := range map[string]string{
		"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n":            "HTTP/1.1 200 OK",
		"GET /healthz?x=1 HTTP/1.0\r\n\r\n":                   "HTTP/1.1 200 OK",
		"HEAD /healthz HTTP/1.1\r\n\r\n":                      "HTTP/1.1 200 OK",
		"GET / HTTP/1.1\r\n\r\n":                              "HTTP/1.1 404 Not Found",
		"POST /healthz HTTP/1.1\r\nContent-Length: 5\r\n\r\n": "HTTP/1.1 400 Bad Request",
		"GET /healthz\r\n\r\n":                                "HTTP/1.1 400 Bad Request",
		"GET /healthz SSH-2.0\r\n\r\n":                        "HTTP/1.1 400 Bad Request",
		"\r\n\r\n":                                            "HTTP/1.1 400 Bad Request",
		"GET /healthz HTTP/1.1\nHost: x\n\n":                  "HTTP/1.1 200 OK",
		"GET http://10.0.9.30:6088/healthz HTTP/1.1\r\n\r\n":  "HTTP/1.1 200 OK",
		"GET http://10.0.9.30:6088 HTTP/1.1\r\n\r\n":          "HTTP/1.1 404 Not Found",
		"get /healthz HTTP/1.1\r\n\r\n":                       "HTTP/1.1 400 Bad Request",
		"\r\nGET /healthz HTTP/1.1\r\n\r\n":                   "HTTP/1.1 200 OK",
		"GET HTTP://10.0.9.30/healthz HTTP/1.1\r\n\r\n":       "HTTP/1.1 200 OK",
	} {
		got := healthReply([]byte(req), true)
		if line, _, _ := strings.Cut(got, "\r\n"); line != want {
			t.Errorf("%q: %q, want %q", req, line, want)
		}
	}
	if got := healthReply([]byte("GET /healthz HTTP/1.1\r\n\r\n"), false); !strings.HasPrefix(got, "HTTP/1.1 503 ") || !strings.HasSuffix(got, "not serving\n") {
		t.Errorf("unhealthy: %q", got)
	}
	if got := healthReply([]byte("HEAD /healthz HTTP/1.1\r\n\r\n"), true); !strings.HasSuffix(got, "\r\n\r\n") {
		t.Errorf("a HEAD reply carries a body: %q", got)
	}
	if got := healthReply([]byte("GET /healthz HTTP/1.1\r\n\r\n"), true); !strings.Contains(got, "Content-Length: 8\r\n") || !strings.HasSuffix(got, "\r\n\r\nserving\n") {
		t.Errorf("healthy reply: %q", got)
	}
}

func TestHealthServer(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var healthy atomic.Bool
	// 127.0.0.1 is the load balancer; Linux answers on all of 127.0.0.0/8,
	// so 127.0.0.2 is another host of the VPC.
	h := newHealthServer(ln, healthy.Load, func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") }, func(error) {})
	go h.serve()
	defer h.close()
	dialFrom := func(src string) net.Conn {
		t.Helper()
		c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}).DialContext(t.Context(), "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	dial := func() net.Conn { t.Helper(); return dialFrom("127.0.0.1") }
	// check asks as the load balancer does and returns the status line,
	// and how long the answer took.
	check := func() (string, time.Duration) {
		t.Helper()
		began := time.Now()
		c := dial()
		_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line), time.Since(began)
	}
	if got, _ := check(); got != "HTTP/1.1 503 Service Unavailable" {
		t.Fatalf("before healthy: %q", got)
	}
	healthy.Store(true)
	if got, _ := check(); got != "HTTP/1.1 200 OK" {
		t.Fatalf("healthy: %q", got)
	}

	// Lines ended by LF alone are understood too, and headers that come
	// with the end of the stream are answered.
	for _, req := range []string{"GET /healthz HTTP/1.1\nHost: x\n\n", "GET /healthz HTTP/1.1\r\n\r\n"} {
		c := dial()
		_, _ = io.WriteString(c, req)
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if line, _ := bufio.NewReader(c).ReadString('\n'); strings.TrimSpace(line) != "HTTP/1.1 200 OK" {
			t.Fatalf("%q: %q", req, line)
		}
	}

	// Headers longer than allowed are cut off as soon as they are read,
	// not at the deadline.
	big := dial()
	_, _ = io.WriteString(big, "GET /healthz HTTP/1.1\r\nX: "+strings.Repeat("a", 5000))
	if !closedWithin(big, healthDeadline/3) {
		t.Fatal("a request with endless headers was kept")
	}
	// A connection that sends nothing is closed after the deadline.
	quiet := dial()
	if !closedWithin(quiet, healthDeadline+500*time.Millisecond) {
		t.Fatal("a silent connection outlived the deadline")
	}

	// Many more connections than are served, each holding on as long as
	// it can: silent, a body declared and never sent, headers trickled.
	// The load balancer's checks are answered at once all the same.
	for i := range 3 * healthClients {
		c := dialFrom("127.0.0.2")
		if i%2 == 0 {
			c = dial()
		}
		switch i % 3 {
		case 1:
			_, _ = io.WriteString(c, "POST /healthz HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
		case 2:
			_, _ = io.WriteString(c, "G")
		}
	}
	for range 10 {
		got, took := check()
		if got != "HTTP/1.1 200 OK" || took > 300*time.Millisecond {
			t.Fatalf("a check beside held connections: %q after %s", got, took)
		}
	}

	// A flood of connections from elsewhere, from many addresses, each
	// held a while, arriving while the load balancer's checks do: it never
	// takes their place, even when a check is slow to send its request.
	stop := make(chan struct{})
	var flood sync.WaitGroup
	for w := range 4 {
		flood.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				src := net.IPv4(127, 0, byte(1+w), byte(2+n%200))
				c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: src}}).DialContext(context.Background(), "tcp4", ln.Addr().String())
				if err == nil {
					go func() { time.Sleep(50 * time.Millisecond); _ = c.Close() }()
				}
			}
		})
	}
	for i := range 50 {
		c := dial()
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if strings.TrimSpace(line) != "HTTP/1.1 200 OK" {
			close(stop)
			flood.Wait()
			t.Fatalf("check %d during a flood from another host: %q %v", i, line, err)
		}
	}
	close(stop)
	flood.Wait()

	// Closing the server closes what it holds.
	held := dial()
	time.Sleep(50 * time.Millisecond)
	h.close()
	if !closedWithin(held, 500*time.Millisecond) {
		t.Fatal("closing the server left a connection open")
	}
}

// closedWithin reports whether the other end closes c within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 512)
	for {
		_, err := c.Read(buf)
		if err != nil {
			return errors.Is(err, io.EOF) || isReset(err)
		}
	}
}

// flakyListener fails its first Accept with an error other than closed.
type flakyListener struct {
	net.Listener
	failed atomic.Bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if !l.failed.Swap(true) {
		return nil, errors.New("accept: too many open files")
	}
	return l.Listener.Accept() //nolint:wrapcheck // test double
}

func TestHealthServerSurvivesAcceptErrors(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var heard atomic.Int32
	h := newHealthServer(&flakyListener{Listener: ln}, func() bool { return true }, func(netip.Addr) bool { return true }, func(error) { heard.Add(1) })
	go h.serve()
	defer h.close()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := bufio.NewReader(c).ReadString('\n'); strings.TrimSpace(line) != "HTTP/1.1 200 OK" {
		t.Fatalf("after an accept error: %q %v", line, err)
	}
	if heard.Load() != 1 {
		t.Fatalf("accept errors reported: %d, want 1", heard.Load())
	}
}

// A host of the load balancer's own subnets that floods pushes out its own
// connections, not the load balancer's checks.
func TestHealthServerFairWithinTheRoom(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newHealthServer(ln, func() bool { return true }, func(netip.Addr) bool { return true }, func(error) {})
	go h.serve()
	defer h.close()
	stop := make(chan struct{})
	var flood sync.WaitGroup
	for range 4 {
		flood.Go(func() {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, err := d.DialContext(context.Background(), "tcp4", ln.Addr().String()); err == nil {
					go func() { time.Sleep(50 * time.Millisecond); _ = c.Close() }()
				}
			}
		})
	}
	defer func() { close(stop); flood.Wait() }()
	for i := range 50 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if strings.TrimSpace(line) != "HTTP/1.1 200 OK" {
			t.Fatalf("check %d while a host of the same subnet floods: %q %v", i, line, err)
		}
	}
}
