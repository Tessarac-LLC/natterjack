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
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	benchClient4   = "10.77.0.2"
	benchClientGW4 = "10.77.0.1"
)

// TestNAT64Performance compares NAT64 with IPv4 NAT over the same gateway
// namespace, links and CPU: bulk TCP throughput over a few parallel streams,
// and request-response latency.
func TestNAT64Performance(t *testing.T) {
	privileged(t)
	b := newXlatBed(t)
	// The client also speaks IPv4 to the server, NATed like a tunneled flow.
	nh, err := netlink.NewHandleAt(b.dp.gw.ns)
	must(t, err)
	defer nh.Close()
	gc, err := nh.LinkByName("gc")
	must(t, err)
	must(t, nh.AddrAdd(gc, ipnet(benchClientGW4+"/24")))
	inNS(t, b.client, func() error {
		l, err := netlink.LinkByName("c0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(l, ipnet(benchClient4+"/24")); err != nil {
			return err
		}
		_, dst, _ := net.ParseCIDR("0.0.0.0/0")
		return netlink.RouteAdd(&netlink.Route{Dst: dst, Gw: net.ParseIP(benchClientGW4), LinkIndex: l.Attrs().Index})
	})

	if os.Getenv("NATTERJACK_BENCH_NO_TSO") == "1" {
		gwDo(t, b.dp, func() error {
			return exec.CommandContext(context.Background(), "ethtool", "-K", "gs", "tso", "off", "gso", "off").Run()
		})
		inNS(t, b.server, func() error {
			return exec.CommandContext(context.Background(), "ethtool", "-K", "s0", "gro", "off").Run()
		})
	}
	b.serveTCP(t, 9100, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	b.serveTCP(t, 9101, func(c net.Conn) {
		buf := make([]byte, 1)
		for {
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})

	type result = benchResult
	measure := func(network, host string) result {
		var r result
		inNS(t, b.client, func() error {
			const streams, dur = 4, 2 * time.Second
			// Sockets belong to the namespace they are opened in: open them
			// all on this thread, then write from as many goroutines.
			conns := make([]net.Conn, streams)
			for i := range conns {
				c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), network, net.JoinHostPort(host, "9100"))
				if err != nil {
					return err
				}
				conns[i] = c
			}
			total := make(chan int64, streams)
			for _, c := range conns {
				go func() {
					defer func() { _ = c.Close() }()
					buf := make([]byte, 256<<10)
					var n int64
					end := time.Now().Add(dur)
					for time.Now().Before(end) {
						w, err := c.Write(buf)
						n += int64(w)
						if err != nil {
							break
						}
					}
					total <- n
				}()
			}
			var bytes int64
			for range streams {
				bytes += <-total
			}
			r.gbps = float64(bytes*8) / dur.Seconds() / 1e9

			c, err := (&net.Dialer{}).DialContext(context.Background(), network, net.JoinHostPort(host, "9101"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			raw, _ := c.(*net.TCPConn).SyscallConn()
			_ = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1) })
			lat := make([]float64, 0, 5000)
			one := []byte{1}
			for range 5000 {
				start := time.Now()
				if _, err := c.Write(one); err != nil {
					return err
				}
				if _, err := io.ReadFull(c, one); err != nil {
					return err
				}
				lat = append(lat, float64(time.Since(start).Microseconds()))
			}
			sort.Float64s(lat)
			r.p50, r.p99 = lat[len(lat)/2], lat[len(lat)*99/100]
			return nil
		})
		return r
	}
	// Rounds alternate, so a noisy neighbor on a shared CI machine hits
	// both alike, and the medians are compared.
	var v4s, v6s []result
	for range 5 {
		v4s = append(v4s, measure("tcp4", xlatServer))
		v6s = append(v6s, measure("tcp6", serverNAT64()))
	}
	v4, v6 := median(v4s), median(v6s)
	t.Logf("IPv4 NAT: %.1f Gbit/s, round trip p50 %.0f µs p99 %.0f µs (medians of %d rounds)", v4.gbps, v4.p50, v4.p99, len(v4s))
	t.Logf("NAT64:    %.1f Gbit/s, round trip p50 %.0f µs p99 %.0f µs", v6.gbps, v6.p50, v6.p99)
	// Shared CI machines make these numbers noisy: the gates catch a
	// translator that has fallen off the kernel's fast path (per-packet
	// work in user space, segmentation offload lost both ways), not a
	// few per cent. The numbers themselves are in the log of every run.
	if v4.gbps == 0 || v6.gbps < 0.25*v4.gbps {
		t.Errorf("NAT64 carries %.1f Gbit/s, under a quarter of IPv4 NAT's %.1f", v6.gbps, v4.gbps)
	}
	if v6.p50 > 4*v4.p50+200 {
		t.Errorf("NAT64's median round trip is %.0f µs against IPv4 NAT's %.0f", v6.p50, v4.p50)
	}
}

type benchResult struct{ gbps, p50, p99 float64 }

func median(rs []benchResult) benchResult {
	pick := func(f func(r benchResult) float64) float64 {
		v := make([]float64, 0, len(rs))
		for _, r := range rs {
			v = append(v, f(r))
		}
		sort.Float64s(v)
		return v[len(v)/2]
	}
	return benchResult{
		gbps: pick(func(r benchResult) float64 { return r.gbps }),
		p50:  pick(func(r benchResult) float64 { return r.p50 }),
		p99:  pick(func(r benchResult) float64 { return r.p99 }),
	}
}
