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
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	xlatClient   = "fd00:c::2"
	xlatClientGW = "fd00:c::1"
	xlatServer   = "198.51.100.2"
	xlatPublic   = "198.51.100.1"
)

// xlatBed is a gateway namespace with only the translator in it, between an
// IPv6-only client and an IPv4-only server. nftables does what the gateway
// ruleset does around the translator: NAT66 on the way in, NAT44 on the way
// out.
type xlatBed struct {
	dp             *Dataplane
	client, server netns.NsHandle
}

func newXlatBed(t *testing.T) *xlatBed {
	t.Helper()
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Mode = ModeNFTables
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	gw, err := createGatewayNS(cfg.StateDir)
	must(t, err)
	dp.gw = gw
	t.Cleanup(func() { _ = gw.remove() })
	nh, err := netlink.NewHandleAt(gw.ns)
	must(t, err)
	defer nh.Close()

	b := &xlatBed{dp: dp, client: newNS(t), server: newNS(t)}
	gwDo(t, dp, func() error {
		for k, v := range map[string]string{
			"net/ipv4/ip_forward":                "1",
			"net/ipv6/conf/all/disable_ipv6":     "0",
			"net/ipv6/conf/default/disable_ipv6": "0",
			"net/ipv6/conf/all/forwarding":       "1",
			"net/ipv4/conf/all/rp_filter":        "1",
		} {
			if err := writeSysctl(k, v); err != nil {
				return err
			}
		}
		return nil
	})
	// The client's side is a jumbo-frame network, as a VPC is; the
	// server's is the internet's 1500 bytes.
	for _, side := range []struct {
		ns          netns.NsHandle
		in, out     string
		inA, outA   string
		v6, gateway string
		mtu         int
	}{
		{b.client, "c0", "gc", xlatClient + "/64", xlatClientGW + "/64", "::/0", xlatClientGW, 9001},
		{b.server, "s0", "gs", xlatServer + "/24", xlatPublic + "/24", "", "", 1500},
	} {
		must(t, nh.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: side.out, MTU: side.mtu}, PeerName: side.in, PeerNamespace: netlink.NsFd(side.ns)}))
		l, err := nh.LinkByName(side.out)
		must(t, err)
		a := ipnet(side.outA)
		a.Flags = unix.IFA_F_NODAD
		must(t, nh.AddrAdd(l, a))
		must(t, nh.LinkSetUp(l))
		inNS(t, side.ns, func() error {
			if side.v6 != "" {
				if err := writeSysctl("net/ipv6/conf/all/disable_ipv6", "0"); err != nil {
					return err
				}
			}
			l, err := netlink.LinkByName(side.in)
			if err != nil {
				return err
			}
			a := ipnet(side.inA)
			a.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(l, a); err != nil {
				return err
			}
			if err := netlink.LinkSetUp(l); err != nil {
				return err
			}
			if lo, err := netlink.LinkByName("lo"); err == nil {
				_ = netlink.LinkSetUp(lo)
			}
			if side.v6 == "" {
				return nil
			}
			_, dst, _ := net.ParseCIDR(side.v6)
			return netlink.RouteAdd(&netlink.Route{Dst: dst, Gw: net.ParseIP(side.gateway), LinkIndex: l.Attrs().Index})
		})
	}
	must(t, dp.applyXlat(nh, WellKnownPrefix))
	gwDo(t, dp, func() error {
		cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(`
table ip6 xlatbed {
	chain post { type nat hook postrouting priority srcnat; oifname "nj64" ip6 saddr != ` + DefaultConfig().Xlat6.String() + ` snat to ` + DefaultConfig().Xlat6.String() + ` random; }
}
table ip xlatbed {
	chain post { type nat hook postrouting priority srcnat; oifname "gs" ip saddr != ` + xlatPublic + ` snat to ` + xlatPublic + ` random; }
}`)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return errors.New(string(out))
		}
		return nil
	})
	t.Cleanup(func() { b.dp.closeXlat() })
	return b
}

// serverNAT64 is the server's address in the well-known prefix.
func serverNAT64() string {
	return embed(WellKnownPrefix, netip.MustParseAddr(xlatServer)).String()
}

// serve runs a listener in the server namespace and returns the remote
// addresses it saw.
func (b *xlatBed) serveTCP(t *testing.T, port int, handle func(net.Conn)) <-chan string {
	t.Helper()
	seen := make(chan string, 16)
	var ln net.Listener
	inNS(t, b.server, func() error {
		var err error
		ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(xlatServer, itoa(port)))
		return err
	})
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case seen <- c.RemoteAddr().(*net.TCPAddr).IP.String():
			default: // nobody is reading: never stall the accept loop
			}
			go func() {
				defer func() { _ = c.Close() }()
				handle(c)
			}()
		}
	}()
	return seen
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestNAT64Translator(t *testing.T) {
	privileged(t)
	b := newXlatBed(t)

	t.Run("tcp both ways with segmentation offload", func(t *testing.T) {
		const size = 8 << 20
		seen := b.serveTCP(t, 8080, func(c net.Conn) {
			buf, err := io.ReadAll(io.LimitReader(c, size))
			if err != nil || len(buf) != size {
				return
			}
			_, _ = c.Write(buf) // echo it all back
		})
		want := make([]byte, size)
		_, _ = rand.Read(want)
		var got []byte
		inNS(t, b.client, func() error {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp6", net.JoinHostPort(serverNAT64(), "8080"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			go func() { _, _ = c.Write(want) }()
			got, err = io.ReadAll(io.LimitReader(c, size))
			return err
		})
		if !bytes.Equal(got, want) {
			t.Fatalf("echoed %d bytes, %d of %d match", len(got), commonPrefix(got, want), size)
		}
		if src := <-seen; src != xlatPublic {
			t.Fatalf("server saw the flow from %s, want the gateway's %s", src, xlatPublic)
		}
	})

	// A datagram over the internet's MTU is fragmented in IPv4 and
	// arrives in IPv6 fragments; one over the client's path MTU is
	// fragmented by the client once a packet too big has told it the
	// path's MTU. Both ways go through the translator as fragments.
	t.Run("udp small, over 1260 bytes and fragmented both ways", func(t *testing.T) {
		var pc net.PacketConn
		inNS(t, b.server, func() error {
			var err error
			pc, err = (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", net.JoinHostPort(xlatServer, "5353"))
			return err
		})
		defer func() { _ = pc.Close() }()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(append([]byte(from.String()+"|"), buf[:n]...), from)
			}
		}()
		for _, size := range []int{1, 1200, 1400, 4000, 8000, 30000} {
			payload := bytes.Repeat([]byte{byte(size)}, size)
			var reply []byte
			inNS(t, b.client, func() error {
				c, err := (&net.Dialer{}).DialContext(context.Background(), "udp6", net.JoinHostPort(serverNAT64(), "5353"))
				if err != nil {
					return err
				}
				defer func() { _ = c.Close() }()
				var last error
				for range 3 {
					_ = c.SetDeadline(time.Now().Add(time.Second))
					if _, err := c.Write(payload); err != nil {
						last = err
						continue // EMSGSIZE once the path MTU is learnt: retry
					}
					buf := make([]byte, 65535)
					n, err := c.Read(buf)
					if err == nil {
						reply = buf[:n]
						return nil
					}
					last = err
				}
				return fmt.Errorf("%d bytes: %w", size, last)
			})
			from, body, _ := bytes.Cut(reply, []byte("|"))
			if !bytes.Equal(body, payload) || !strings.HasPrefix(string(from), xlatPublic+":") {
				t.Fatalf("%d bytes: reply from %q with %d bytes", size, from, len(body))
			}
		}
	})

	t.Run("ping", func(t *testing.T) {
		inNS(t, b.client, func() error { return pingOnce(serverNAT64()) })
	})

	t.Run("port unreachable comes back translated", func(t *testing.T) {
		inNS(t, b.client, func() error {
			c, err := (&net.Dialer{}).DialContext(context.Background(), "udp6", net.JoinHostPort(serverNAT64(), "9"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			for range 3 {
				_, _ = c.Write([]byte("x"))
				_, err = c.Read(make([]byte, 16))
				if errors.Is(err, unix.ECONNREFUSED) {
					return nil
				}
			}
			return errors.New("no port unreachable: " + errString(err))
		})
	})

	t.Run("fragmentation needed becomes packet too big", func(t *testing.T) {
		nh, err := netlink.NewHandleAt(b.dp.gw.ns)
		must(t, err)
		defer nh.Close()
		gs, err := nh.LinkByName("gs")
		must(t, err)
		must(t, nh.LinkSetMTU(gs, 1300))
		defer func() { _ = nh.LinkSetMTU(gs, 1500) }()
		inNS(t, b.client, func() error {
			c, err := (&net.Dialer{}).DialContext(context.Background(), "udp6", net.JoinHostPort(serverNAT64(), "5354"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			raw, _ := c.(*net.UDPConn).SyscallConn()
			var mtu int
			for range 5 {
				_, _ = c.Write(make([]byte, 1400))
				time.Sleep(200 * time.Millisecond)
				_ = raw.Control(func(fd uintptr) {
					mtu, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU)
				})
				if mtu == 1320 {
					return nil
				}
			}
			return errors.New("path MTU is " + itoa(mtu) + ", want 1320 (1300 + 20)")
		})
	})

	t.Run("time exceeded comes back translated", func(t *testing.T) {
		inNS(t, b.client, func() error {
			typ, err := hopLimitedProbe(serverNAT64(), 2)
			if err != nil {
				return err
			}
			if typ != 3 {
				return errors.New("error queue held ICMPv6 type " + itoa(int(typ)) + ", want 3 (time exceeded)")
			}
			return nil
		})
	})

	// An error from the IPv6 side: the client has gone, its kernel answers
	// the server's datagram with port unreachable, and the server hears of
	// it in ICMPv4.
	t.Run("port unreachable from the IPv6 side reaches the IPv4 server", func(t *testing.T) {
		var fd int
		inNS(t, b.server, func() error {
			var err error
			if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDP); err != nil {
				return err
			}
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
				return err
			}
			return unix.Bind(fd, &unix.SockaddrInet4{Port: 5360, Addr: netip.MustParseAddr(xlatServer).As4()})
		})
		defer func() { _ = unix.Close(fd) }()
		inNS(t, b.client, func() error {
			c, err := (&net.Dialer{}).DialContext(context.Background(), "udp6", net.JoinHostPort(serverNAT64(), "5360"))
			if err != nil {
				return err
			}
			_, err = c.Write([]byte("gone"))
			_ = c.Close()
			return err
		})
		buf := make([]byte, 64)
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
		_, from, err := unix.Recvfrom(fd, buf, 0)
		must(t, err)
		must(t, unix.Sendto(fd, []byte("reply"), 0, from))
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			oob := make([]byte, 512)
			_, oobn, _, _, err := unix.Recvmsg(fd, make([]byte, 64), oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			must(t, err)
			for _, m := range msgs {
				// struct sock_extended_err: errno, origin, type, code
				if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVERR && len(m.Data) >= 8 &&
					m.Data[4] == unix.SO_EE_ORIGIN_ICMP && m.Data[5] == 3 && m.Data[6] == 3 {
					return
				}
			}
		}
		t.Fatal("the IPv4 server never heard the IPv6 client's port unreachable")
	})

	t.Run("anything else on the device is dropped", func(t *testing.T) {
		before, err := b.dp.xlatStats()
		must(t, err)
		gwDo(t, b.dp, func() error {
			// An IPv4 packet routed to the translator for an address that is
			// not Xlat4.
			l, err := netlink.LinkByName(XlatLink)
			if err != nil {
				return err
			}
			_, dst, _ := net.ParseCIDR("203.0.113.9/32")
			if err := netlink.RouteAdd(&netlink.Route{Dst: dst, LinkIndex: l.Attrs().Index}); err != nil {
				return err
			}
			defer func() { _ = netlink.RouteDel(&netlink.Route{Dst: dst, LinkIndex: l.Attrs().Index}) }()
			c, err := (&net.Dialer{}).DialContext(context.Background(), "udp4", "203.0.113.9:53")
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_, err = c.Write([]byte("x"))
			return err
		})
		after, err := b.dp.xlatStats()
		must(t, err)
		if after.Dropped["not_translated"] <= before.Dropped["not_translated"] {
			t.Fatalf("dropped as not translated: %d before, %d after (%v)", before.Dropped["not_translated"], after.Dropped["not_translated"], after.Dropped)
		}
		if after.SixToFour == 0 || after.FourToSix == 0 {
			t.Fatalf("counters %+v: the earlier tests translated nothing", after)
		}
	})
}

func commonPrefix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func errString(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

// pingOnce sends one ICMPv6 echo and waits for its reply.
func pingOnce(dst string) error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	sa := &unix.SockaddrInet6{Addr: netip.MustParseAddr(dst).As16()}
	// Echo request, code 0, checksum (the kernel fills it), id, sequence.
	req := []byte{128, 0, 0, 0, 0x4e, 0x4a, 0, 1, 'p', 'i', 'n', 'g'}
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return errors.New("no echo reply: " + err.Error())
		}
		f, ok := from.(*unix.SockaddrInet6)
		if ok && netip.AddrFrom16(f.Addr).String() == dst && n >= len(req) && buf[0] == 129 && bytes.Equal(buf[8:n], req[8:]) {
			return nil
		}
	}
}

// hopLimitedProbe sends a UDP datagram with a hop limit and returns the type
// of the ICMPv6 error it gets back.
func hopLimitedProbe(dst string, hops int) (uint8, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_UDP)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	for opt, v := range map[int]int{unix.IPV6_UNICAST_HOPS: hops, unix.IPV6_RECVERR: 1} {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, opt, v); err != nil {
			return 0, err
		}
	}
	sa := &unix.SockaddrInet6{Port: 33434, Addr: netip.MustParseAddr(dst).As16()}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := unix.Sendto(fd, []byte("trace"), 0, sa); err != nil {
			return 0, err
		}
		time.Sleep(200 * time.Millisecond)
		oob := make([]byte, 512)
		_, oobn, _, _, err := unix.Recvmsg(fd, make([]byte, 64), oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			continue
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return 0, err
		}
		for _, m := range msgs {
			if m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_RECVERR && len(m.Data) >= 8 {
				// struct sock_extended_err: errno, origin, type, code, ...
				if m.Data[4] == unix.SO_EE_ORIGIN_ICMP6 {
					return m.Data[5], nil
				}
			}
		}
	}
	return 0, errors.New("no ICMPv6 error arrived")
}
