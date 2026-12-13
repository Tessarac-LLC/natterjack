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
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The health check is answered without net/http, as AWS's own tunnel
// handler answers it: read the request's headers, write a fixed reply,
// close. net/http reads a request's body, and waits half a second before
// closing on a client it refuses, so a client that declares a body and
// never sends it holds a connection for seconds; enough of them keep the
// load balancer's checks out. Here no connection lives longer than
// healthDeadline whatever it sends.
//
// Connections from the load balancer's subnets have room of their own,
// which no other source's connections take. Other admitted sources (the
// VPC's blocks, in case checks come from elsewhere in the load balancer)
// share a smaller room, and the gateway's rules limit how fast they may
// connect at all. When a room is full, a new connection takes the place of
// the oldest one of the address holding the most: a host that floods
// pushes out its own connections, not the load balancer's checks, which
// come one at a time from each of its addresses.
const (
	// healthPath is where the health check asks.
	healthPath = "/healthz"
	// healthClients is how many connections from the load balancer's
	// subnets are served at once, and healthOthers from anywhere else.
	healthClients = 64
	healthOthers  = 16
	// healthDeadline is the longest a connection is served.
	healthDeadline = time.Second
	// healthHeaderBytes is the most a request's headers may take.
	healthHeaderBytes = 4096
)

// healthServer answers the load balancer's health check on one address.
type healthServer struct {
	ln      net.Listener
	healthy func() bool
	// lb reports whether an address is in the load balancer's subnets.
	lb func(netip.Addr) bool
	// acceptErr hears of errors accepting, other than the listener's
	// closing.
	acceptErr func(error)

	mu sync.Mutex
	// mine and others are the open connections from the load balancer's
	// subnets and from elsewhere, oldest first.
	mine, others []healthConn
	shut         bool
}

type healthConn struct {
	net.Conn
	from netip.Addr
}

func newHealthServer(ln net.Listener, healthy func() bool, lb func(netip.Addr) bool, acceptErr func(error)) *healthServer {
	return &healthServer{ln: ln, healthy: healthy, lb: lb, acceptErr: acceptErr}
}

// serve accepts until the listener is closed. Other errors (out of file
// descriptors or memory, say) pass: it waits and accepts again.
func (h *healthServer) serve() {
	backoff := 5 * time.Millisecond
	for {
		c, err := h.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			h.acceptErr(err)
			time.Sleep(backoff)
			backoff = min(2*backoff, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		hc := healthConn{Conn: c}
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			hc.from = ap.Addr().Unmap()
		}
		var evict net.Conn
		h.mu.Lock()
		if h.shut {
			h.mu.Unlock()
			_ = c.Close()
			continue
		}
		room, limit := &h.others, healthOthers
		if h.lb(hc.from) {
			room, limit = &h.mine, healthClients
		}
		if len(*room) >= limit {
			i := oldestOfBusiest(*room)
			evict = (*room)[i].Conn
			*room = slices.Delete(*room, i, i+1)
		}
		*room = append(*room, hc)
		h.mu.Unlock()
		if evict != nil {
			_ = evict.Close()
		}
		go h.handle(c)
	}
}

// oldestOfBusiest is the index in room of the oldest connection of the
// address with the most connections there.
func oldestOfBusiest(room []healthConn) int {
	count := map[netip.Addr]int{}
	busiest, most := netip.Addr{}, 0
	for _, c := range room {
		count[c.from]++
		if count[c.from] > most {
			busiest, most = c.from, count[c.from]
		}
	}
	for i, c := range room {
		if c.from == busiest {
			return i
		}
	}
	return 0
}

func (h *healthServer) forget(c net.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, room := range []*[]healthConn{&h.mine, &h.others} {
		if i := slices.IndexFunc(*room, func(o healthConn) bool { return o.Conn == c }); i >= 0 {
			*room = slices.Delete(*room, i, i+1)
			return
		}
	}
}

// handle answers one connection and closes it.
func (h *healthServer) handle(c net.Conn) {
	// Out of its room first, so that no live connection is pushed out in
	// favor of this finished one.
	defer func() {
		h.forget(c)
		_ = c.Close()
	}()
	_ = c.SetDeadline(time.Now().Add(healthDeadline))
	var req []byte
	buf := make([]byte, 1024)
	for !headersEnd(req) {
		if len(req) >= healthHeaderBytes {
			return
		}
		n, err := c.Read(buf)
		req = append(req, buf[:n]...)
		if err != nil && !headersEnd(req) {
			return
		}
	}
	_, _ = c.Write([]byte(healthReply(req, h.healthy())))
}

// headersEnd reports whether req holds a request's whole headers: up to an
// empty line, ended by CRLF or, as RFC 9112 lets a server accept, LF alone.
func headersEnd(req []byte) bool {
	return bytes.Contains(req, []byte("\r\n\r\n")) || bytes.Contains(req, []byte("\n\n")) || bytes.Contains(req, []byte("\n\r\n"))
}

// healthReply is the whole reply to a request: 200 or 503 on healthPath,
// 404 elsewhere, 400 for anything not a GET or HEAD.
func healthReply(req []byte, healthy bool) string {
	// Empty lines before the request line are skipped (RFC 9112 2.2).
	line, _, _ := strings.Cut(strings.TrimLeft(string(req), "\r\n"), "\n")
	f := strings.Fields(line)
	if len(f) != 3 || (f[0] != "GET" && f[0] != "HEAD") || !strings.HasPrefix(f[2], "HTTP/1.") {
		return reply("400 Bad Request", "bad request\n", false)
	}
	target := f[1]
	// The absolute form a proxy would send names the path after the host.
	if len(target) > 7 && strings.EqualFold(target[:7], "http://") {
		rest := target[7:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			target = rest[i:]
		} else {
			target = "/"
		}
	}
	path, _, _ := strings.Cut(target, "?")
	head := f[0] == "HEAD"
	switch {
	case path != healthPath:
		return reply("404 Not Found", "not found\n", head)
	case healthy:
		return reply("200 OK", "serving\n", head)
	default:
		return reply("503 Service Unavailable", "not serving\n", head)
	}
}

func reply(status, body string, head bool) string {
	r := "HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\nCache-Control: no-cache\r\nConnection: close\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if head {
		return r
	}
	return r + body
}

// close stops listening and closes every open connection.
func (h *healthServer) close() {
	_ = h.ln.Close()
	h.mu.Lock()
	h.shut = true
	conns := slices.Concat(h.mine, h.others)
	h.mine, h.others = nil, nil
	h.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}
