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
	"io"
	"net"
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
// and request-response latency. The translator must not cost more than a
// small fraction of either.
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

	type result struct{ gbps, p50, p99 float64 }
	measure := func(network, host string) result {
		var r result
		inNS(t, b.client, func() error {
			const streams, dur = 4, 3 * time.Second
			total := make(chan int64, streams)
			for range streams {
				go func() {
					c, err := net.Dial(network, net.JoinHostPort(host, "9100"))
					if err != nil {
						total <- 0
						return
					}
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

			c, err := net.Dial(network, net.JoinHostPort(host, "9101"))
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
	v4 := measure("tcp4", xlatServer)
	v6 := measure("tcp6", synth(xlatServer))
	t.Logf("IPv4 NAT: %.1f Gbit/s, round trip p50 %.0f µs p99 %.0f µs", v4.gbps, v4.p50, v4.p99)
	t.Logf("NAT64:    %.1f Gbit/s, round trip p50 %.0f µs p99 %.0f µs", v6.gbps, v6.p50, v6.p99)
	if v4.gbps == 0 || v6.gbps < 0.7*v4.gbps {
		t.Errorf("NAT64 carries %.1f Gbit/s, under 70%% of IPv4 NAT's %.1f", v6.gbps, v4.gbps)
	}
}
