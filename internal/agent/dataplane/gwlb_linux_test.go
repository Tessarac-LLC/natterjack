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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// A Gateway Load Balancer in front of a gateway, end to end, in one
// machine's namespaces:
//
//	client (c) -- fake load balancer (g) -- br0 (w) -- slot (gateway)
//	                                          |
//	                                       internet host (w)
//
// The client's traffic reaches the fake load balancer through a TUN device;
// it wraps each packet in GENEVE with AWS's options, as a load balancer does,
// and sends it to a target address on the slot. It takes back only replies
// that are exactly what AWS's load balancer accepts (the outer addresses,
// ports and header of the flow's latest packet), and drops and reports
// anything else. Nothing else connects the client to the world: a reply the
// gateway sends any other way never reaches it.
const (
	lbIP       = "10.0.9.50" // in the slot's subnet, like a load balancer in the slot subnets
	lbBadIP    = "10.0.9.60" // on the same link, outside the load balancer's subnet
	lbSubnetIP = "10.0.9.48/29"
	targetA    = "10.0.9.30"
	targetB    = "10.0.9.31"
	clientIP   = "10.0.40.5"
	client6IP  = "fd00:40::5"
	lbHealth   = 6088
	mssPort    = 7000
	pushPort   = 7001
	// The client side and the VPC carry jumbo frames; the load balancer
	// sends inner packets of up to 8,500 bytes.
	clientMTU = 8500
	vpcMTU    = 9001
)

// gwlbTuple is an inner 5-tuple as the client sends it.
type gwlbTuple struct {
	src, dst     netip.Addr
	proto        uint8
	sport, dport uint16
}

func (k gwlbTuple) reverse() gwlbTuple {
	return gwlbTuple{src: k.dst, dst: k.src, proto: k.proto, sport: k.dport, dport: k.sport}
}

// innerTuple reads an IP packet's 5-tuple; ports only for TCP and UDP.
func innerTuple(p []byte) (gwlbTuple, int, bool) {
	var k gwlbTuple
	var l4 int
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		k.src, _ = netip.AddrFromSlice(p[12:16])
		k.dst, _ = netip.AddrFromSlice(p[16:20])
		k.proto, l4 = p[9], int(p[0]&0xf)*4
	case len(p) >= 40 && p[0]>>4 == 6:
		k.src, _ = netip.AddrFromSlice(p[8:24])
		k.dst, _ = netip.AddrFromSlice(p[24:40])
		k.proto, l4 = p[6], 40
	default:
		return k, 0, false
	}
	if (k.proto == unix.IPPROTO_TCP || k.proto == unix.IPPROTO_UDP) && len(p) >= l4+4 {
		k.sport = binary.BigEndian.Uint16(p[l4:])
		k.dport = binary.BigEndian.Uint16(p[l4+2:])
	}
	return k, l4, true
}

// lbFlow is what the fake load balancer sent a flow's latest packet with.
type lbFlow struct {
	target netip.Addr
	sport  uint16
	hdr    []byte
}

// fakeLB is the fake Gateway Load Balancer.
type fakeLB struct {
	t   *testing.T
	ns  netns.NsHandle
	mac net.HardwareAddr
	tun *os.File
	raw int // raw IPv4 socket: sends the encapsulated packets
	pkt int // packet socket on eth0: sees the replies whole

	mu       sync.Mutex
	target   netip.Addr // where new flows go
	flows    map[gwlbTuple]*lbFlow
	nextPort uint16
	// good counts replies taken back, by flow; bad says why others were not.
	good    map[gwlbTuple]int
	bad     []string
	synMSS  []uint16 // MSS options of SYN-ACKs taken back
	cookies map[gwlbTuple][]uint32
}

func (f *fakeLB) header(proto uint16, cookie uint32) []byte {
	return geneveHeader(proto, awsOptions(0x0a0b0c0d0e0f1011, 0x2122232425262728, cookie))
}

// encapsulate sends inner to target from the load balancer's address, as
// the load balancer sends a flow's packets.
func (f *fakeLB) encapsulate(inner []byte) {
	k, _, ok := innerTuple(inner)
	if !ok {
		return
	}
	f.mu.Lock()
	fl := f.flows[k]
	if fl == nil {
		proto := uint16(unix.ETH_P_IP)
		if k.src.Is6() {
			proto = unix.ETH_P_IPV6
		}
		cookie := rand.Uint32() //nolint:gosec // a test cookie
		fl = &lbFlow{target: f.target, sport: f.nextPort, hdr: f.header(proto, cookie)}
		f.nextPort++
		f.flows[k] = fl
		f.cookies[k] = append(f.cookies[k], cookie)
	}
	target, sport, hdr := fl.target, fl.sport, slices.Clone(fl.hdr)
	f.mu.Unlock()
	f.send(netip.MustParseAddr(lbIP), target, sport, append(hdr, inner...))
}

// send puts a GENEVE payload in UDP from src:sport to dst:6081.
func (f *fakeLB) send(src, dst netip.Addr, sport uint16, payload []byte) {
	pkt := ipv4(src, dst, unix.IPPROTO_UDP, udpWith(sport, 6081, payload))
	sa := &unix.SockaddrInet4{Addr: dst.As4()}
	if err := unix.Sendto(f.raw, pkt, 0, sa); err != nil {
		f.t.Logf("fake load balancer: send to %s: %v", dst, err)
	}
}

// rotate gives every flow a new cookie and source port, as the load balancer
// does when it makes a flow anew after its idle timeout.
func (f *fakeLB) rotate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, fl := range f.flows {
		cookie := rand.Uint32() //nolint:gosec // a test cookie
		proto := binary.BigEndian.Uint16(fl.hdr[2:])
		fl.hdr = f.header(proto, cookie)
		fl.sport = f.nextPort
		f.nextPort++
		f.cookies[k] = append(f.cookies[k], cookie)
	}
}

// check reports why frame is not a reply the load balancer accepts, or the
// inner packet if it is.
func (f *fakeLB) check(frame []byte) ([]byte, string) {
	if len(frame) < 14+20+8+8 {
		return nil, "short frame"
	}
	ip := frame[14:]
	total := int(binary.BigEndian.Uint16(ip[2:]))
	switch {
	case !bytes.Equal(frame[:6], f.mac):
		return nil, fmt.Sprintf("Ethernet destination %s, not the load balancer's %s", net.HardwareAddr(frame[:6]), f.mac)
	case binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_IP:
		return nil, "not IPv4 outside"
	case ip[0] != 0x45:
		return nil, fmt.Sprintf("version and header length %#x", ip[0])
	case total != len(ip):
		return nil, fmt.Sprintf("IP length %d for %d bytes", total, len(ip))
	case fold16(sum(ip[:20])) != 0:
		return nil, "bad IPv4 header checksum"
	case binary.BigEndian.Uint16(ip[6:]) != 0x4000:
		return nil, fmt.Sprintf("flags and offset %#x, want DF only", binary.BigEndian.Uint16(ip[6:]))
	// The ID is not checked: the program writes 0, but the kernel numbers
	// the packets it cuts a large reply into, and the ID of a packet with
	// DF set means nothing (RFC 6864).
	case ip[8] != 64:
		return nil, fmt.Sprintf("TTL %d", ip[8])
	case binary.BigEndian.Uint16(ip[22:]) != 6081:
		return nil, fmt.Sprintf("destination port %d", binary.BigEndian.Uint16(ip[22:]))
	case binary.BigEndian.Uint16(ip[26:]) != 0:
		return nil, "UDP checksum not 0"
	case int(binary.BigEndian.Uint16(ip[24:])) != total-20:
		return nil, "UDP length"
	}
	gen := ip[28:]
	hlen := 8 + int(gen[0]&0x3f)*4
	if len(gen) < hlen {
		return nil, "short GENEVE header"
	}
	inner := gen[hlen:]
	k, l4, ok := innerTuple(inner)
	if !ok {
		return nil, "inner packet is not IP"
	}
	src, _ := netip.AddrFromSlice(ip[12:16])
	f.mu.Lock()
	defer f.mu.Unlock()
	fl := f.flows[k.reverse()]
	switch {
	case fl == nil:
		return nil, fmt.Sprintf("a reply of no flow: %+v", k)
	case src != fl.target:
		return nil, fmt.Sprintf("from %s, the flow went to %s", src, fl.target)
	case binary.BigEndian.Uint16(ip[20:]) != fl.sport:
		return nil, fmt.Sprintf("source port %d, the flow's is %d", binary.BigEndian.Uint16(ip[20:]), fl.sport)
	case !bytes.Equal(gen[:hlen], fl.hdr):
		return nil, fmt.Sprintf("GENEVE header\n%s, the flow's is\n%s", hex.Dump(gen[:hlen]), hex.Dump(fl.hdr))
	}
	f.good[k.reverse()]++
	if k.proto == unix.IPPROTO_TCP && len(inner) >= l4+20 && inner[l4+13]&0x12 == 0x12 {
		f.synMSS = append(f.synMSS, tcpMSS(inner[l4:]))
	}
	return inner, ""
}

// tcpMSS is a TCP segment's MSS option, or 0.
func tcpMSS(tcp []byte) uint16 {
	end := min(int(tcp[12]>>4)*4, len(tcp))
	for i := 20; i < end; {
		switch tcp[i] {
		case 0:
			return 0
		case 1:
			i++
			continue
		}
		if i+1 >= end || tcp[i+1] < 2 {
			return 0
		}
		if tcp[i] == 2 && i+4 <= end {
			return binary.BigEndian.Uint16(tcp[i+2:])
		}
		i += int(tcp[i+1])
	}
	return 0
}

func (f *fakeLB) badReplies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bad)
}

func (f *fakeLB) replies(k gwlbTuple) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.good[k]
}

// startFakeLB builds the load balancer's namespace on w's bridge and the
// client's behind it, and runs the load balancer until the test ends.
func startFakeLB(t *testing.T, w netns.NsHandle) (*fakeLB, netns.NsHandle) {
	t.Helper()
	g, c := newNS(t), newNS(t)
	f := &fakeLB{
		t: t, ns: g, flows: map[gwlbTuple]*lbFlow{}, good: map[gwlbTuple]int{}, cookies: map[gwlbTuple][]uint32{},
		nextPort: 52000, target: netip.MustParseAddr(targetA),
	}
	inNS(t, w, func() error {
		return netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lb0", MTU: vpcMTU}, PeerName: "eth0", PeerNamespace: netlink.NsFd(g)})
	})
	inNS(t, w, func() error {
		br, err := netlink.LinkByName("br0")
		if err != nil {
			return err
		}
		lb, err := netlink.LinkByName("lb0")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetMaster(lb, br); err != nil {
			return err
		}
		return netlink.LinkSetUp(lb)
	})
	inNS(t, g, func() error {
		return netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "cl0", MTU: clientMTU}, PeerName: "eth0", PeerNamespace: netlink.NsFd(c)})
	})
	inNS(t, g, func() error {
		for k, v := range map[string]string{
			"net/ipv4/ip_forward": "1", "net/ipv4/conf/all/rp_filter": "0", "net/ipv4/conf/default/rp_filter": "0",
			"net/ipv6/conf/all/disable_ipv6": "0", "net/ipv6/conf/default/disable_ipv6": "0", "net/ipv6/conf/all/forwarding": "1",
		} {
			if err := writeSysctl(k, v); err != nil {
				return err
			}
		}
		lo, _ := netlink.LinkByName("lo")
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		f.mac = eth.Attrs().HardwareAddr
		cl, err := netlink.LinkByName("cl0")
		if err != nil {
			return err
		}
		// The client's traffic goes to the TUN device, whatever it is for.
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		ifr, err := unix.NewIfreq("tun0")
		if err != nil {
			return err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			return err
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			return err
		}
		f.tun = os.NewFile(uintptr(fd), "tun0")
		tun, err := netlink.LinkByName("tun0")
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return netlink.LinkSetUp(lo) },
			func() error { return netlink.LinkSetMTU(eth, vpcMTU) },
			func() error { return netlink.AddrAdd(eth, ipnet(lbIP+"/24")) },
			func() error { return netlink.AddrAdd(eth, ipnet(lbBadIP+"/24")) },
			func() error { return netlink.LinkSetUp(eth) },
			func() error { return netlink.AddrAdd(cl, ipnet("10.0.40.1/24")) },
			func() error { a := ipnet("fd00:40::1/64"); a.Flags = unix.IFA_F_NODAD; return netlink.AddrAdd(cl, a) },
			func() error { return netlink.LinkSetUp(cl) },
			func() error { return netlink.LinkSetMTU(tun, clientMTU) },
			func() error { return netlink.LinkSetUp(tun) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
			dst := defaultDst()
			if fam == unix.AF_INET6 {
				dst = defaultDst6()
			}
			if err := netlink.RouteAdd(&netlink.Route{Table: 100, Dst: dst, LinkIndex: tun.Attrs().Index}); err != nil {
				return err
			}
			rule := netlink.NewRule()
			rule.Table, rule.IifName, rule.Priority, rule.Family = 100, "cl0", 100, fam
			if err := netlink.RuleAdd(rule); err != nil {
				return err
			}
		}
		if f.raw, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW); err != nil {
			return err
		}
		if f.pkt, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL))); err != nil {
			return err
		}
		if err := unix.Bind(f.pkt, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: eth.Attrs().Index}); err != nil {
			return err
		}
		tv := unix.Timeval{Usec: 200000}
		if err := unix.SetsockoptTimeval(f.pkt, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return err
		}
		// Replies are taken by the packet socket; this one keeps the stack
		// from answering them with port unreachable.
		_, err = (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", net.JoinHostPort(lbIP, "6081"))
		return err
	})
	inNS(t, c, func() error {
		if err := writeSysctl("net/ipv6/conf/all/disable_ipv6", "0"); err != nil {
			return err
		}
		lo, _ := netlink.LinkByName("lo")
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return netlink.LinkSetUp(lo) },
			func() error { return netlink.AddrAdd(eth, ipnet(clientIP+"/24")) },
			func() error {
				a := ipnet(client6IP + "/64")
				a.Flags = unix.IFA_F_NODAD
				return netlink.AddrAdd(eth, a)
			},
			func() error { return netlink.LinkSetUp(eth) },
			func() error {
				return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst(), Gw: net.ParseIP("10.0.40.1")})
			},
			func() error {
				return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst6(), Gw: net.ParseIP("fd00:40::1")})
			},
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	t.Cleanup(func() {
		cancel()
		_ = f.tun.Close()
		<-done
		<-done
		_ = unix.Close(f.raw)
		_ = unix.Close(f.pkt)
	})
	// Client to target.
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65536)
		for {
			n, err := f.tun.Read(buf)
			if err != nil {
				return
			}
			f.encapsulate(slices.Clone(buf[:n]))
		}
	}()
	// Target to client: only what the load balancer would accept.
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65536)
		for ctx.Err() == nil {
			n, from, err := unix.Recvfrom(f.pkt, buf, 0)
			if err != nil {
				continue
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
				continue
			}
			frame := buf[:n]
			if n < 14+28 || binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_IP || frame[14+9] != unix.IPPROTO_UDP ||
				netip.AddrFrom4([4]byte(frame[14+16:14+20])) != netip.MustParseAddr(lbIP) || binary.BigEndian.Uint16(frame[14+22:]) != 6081 {
				continue
			}
			inner, why := f.check(frame)
			if why != "" {
				f.mu.Lock()
				f.bad = append(f.bad, why)
				f.mu.Unlock()
				continue
			}
			if _, err := f.tun.Write(inner); err != nil {
				t.Logf("fake load balancer: write to the client: %v", err)
			}
		}
	}()
	return f, c
}

// gwlbWorld is the slot's subnet: a bridge whose router address is the
// slot's next hop, the slot plugged in, and an internet host with an echo, a
// checkip and download web service, a service that reports the MSS it
// got, and one that sends when told to. It returns the sources the echo
// service saw and the channel that tells the push service to send.
func gwlbWorld(t *testing.T) (netns.NsHandle, <-chan string, chan<- struct{}) {
	t.Helper()
	w := newNS(t)
	mac, _ := net.ParseMAC(slotMAC)
	must(t, netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "eni-test", HardwareAddr: mac},
		PeerName:  "rtr0", PeerNamespace: netlink.NsFd(w),
	}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("eni-test"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	seen := make(chan string, 64)
	push := make(chan struct{}, 1)
	big := bigBody()
	inNS(t, w, func() error {
		for k, v := range map[string]string{
			"net/ipv6/conf/all/disable_ipv6": "0", "net/ipv6/conf/default/disable_ipv6": "0",
		} {
			if err := writeSysctl(k, v); err != nil {
				return err
			}
		}
		if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", MTU: vpcMTU}}); err != nil {
			return err
		}
		br, _ := netlink.LinkByName("br0")
		rtr, _ := netlink.LinkByName("rtr0")
		lo, _ := netlink.LinkByName("lo")
		ll := ipnet(worldLL + "/64")
		ll.Flags = unix.IFA_F_NODAD
		for _, step := range []func() error{
			func() error { return netlink.LinkSetUp(lo) },
			func() error { return netlink.LinkSetMTU(rtr, vpcMTU) },
			func() error { return netlink.LinkSetMaster(rtr, br) },
			func() error { return netlink.LinkSetUp(rtr) },
			func() error { return netlink.AddrAdd(br, ipnet(routerIP+"/24")) },
			func() error { return netlink.AddrAdd(br, ll) },
			func() error { return netlink.LinkSetUp(br) },
			func() error { return netlink.AddrAdd(lo, ipnet(internet+"/32")) },
			// The internet host hands TCP over in segments larger than an
			// IPv4 length can say (BIG TCP), as a receive offload on the
			// slot can: the reply must still go back whole.
			func() error {
				for _, dev := range []string{"br0", "rtr0"} {
					out, err := exec.CommandContext(context.Background(), "ip", "link", "set", dev, "gso_max_size", "196608", "gso_ipv4_max_size", "196608").CombinedOutput()
					if err != nil {
						// A kernel before IPv4 BIG TCP: replies stay within
						// 64 KiB, and the longer case goes untested here.
						t.Logf("no IPv4 BIG TCP on %s (%v: %s); large replies are tested up to 64 KiB only", dev, err, strings.TrimSpace(string(out)))
						return nil
					}
				}
				return nil
			},
		} {
			if err := step(); err != nil {
				return err
			}
		}
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(internet), Port: echoPort})
		if err != nil {
			return err
		}
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				select {
				case seen <- from.IP.String() + " " + string(buf[:min(n, 64)]):
				default:
				}
				_, _ = c.WriteToUDP([]byte(from.IP.String()), from)
			}
		}()
		web, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(internet, "80"))
		if err != nil {
			return err
		}
		srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/big" {
				_, _ = w.Write(big)
				return
			}
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			_, _ = fmt.Fprintln(w, host)
		})}
		go func() { _ = srv.Serve(web) }()
		t.Cleanup(func() { _ = srv.Close() })
		mss, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(internet, strconv.Itoa(mssPort)))
		if err != nil {
			return err
		}
		go func() {
			for {
				conn, err := mss.Accept()
				if err != nil {
					return
				}
				raw, _ := conn.(*net.TCPConn).SyscallConn()
				var v int
				_ = raw.Control(func(fd uintptr) { v, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) })
				_, _ = fmt.Fprintln(conn, v)
				_ = conn.Close()
			}
		}()
		pl, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(internet, strconv.Itoa(pushPort)))
		if err != nil {
			return err
		}
		go func() {
			for {
				conn, err := pl.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = conn.Close() }()
					if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
						return
					}
					<-push
					_, _ = io.WriteString(conn, "pushed\n")
				}()
			}
		}()
		t.Cleanup(func() { _ = c.Close(); _ = web.Close(); _ = mss.Close(); _ = pl.Close() })
		return nil
	})
	return w, seen, push
}

func bigBody() []byte {
	b := make([]byte, 6<<20)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // test data
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func desiredGWLB(node netip.Addr) *agent.Desired {
	want := desired64(node)
	g := *want.Gateway
	g.Routed = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd00:40::/64")}
	g.LoadBalancer = &agent.LoadBalancer{
		Targets:    []netip.Addr{netip.MustParseAddr(targetA), netip.MustParseAddr(targetB)},
		Sources:    []netip.Prefix{netip.MustParsePrefix(lbSubnetIP)},
		HealthPort: lbHealth,
	}
	want.Gateway = &g
	return want
}

// httpIn sends a GET for path to addr from a socket made in ns: Go's own
// dialer would make it on another thread, in whatever namespace that one
// is in. It returns the status and body, or the error.
func httpIn(t *testing.T, ns netns.NsHandle, addr, path string) (int, string, error) {
	t.Helper()
	var conn net.Conn
	var derr error
	inNS(t, ns, func() error {
		conn, derr = (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", addr)
		return nil
	})
	if derr != nil {
		return 0, "", derr
	}
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// healthCheck asks the health check at addr from ns, and returns the
// status code, or 0 and why there was none.
func healthCheck(t *testing.T, ns netns.NsHandle, addr, path string) (int, string) {
	t.Helper()
	code, _, err := httpIn(t, ns, addr, path)
	if err != nil {
		return 0, err.Error()
	}
	return code, ""
}

// fromClient runs fn in the client's namespace.
func fromClient(t *testing.T, c netns.NsHandle, fn func()) {
	t.Helper()
	inNS(t, c, func() error { fn(); return nil })
}

// tcpReplies counts the TCP replies the load balancer took back from port.
func (f *fakeLB) tcpReplies(port uint16) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, v := range f.good {
		if k.proto == unix.IPPROTO_TCP && k.dport == port {
			n += v
		}
	}
	return n
}

func TestGatewayLoadBalancer(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	hostIPv6(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	w, seen, push := gwlbWorld(t)
	lb, c := startFakeLB(t, w)
	node := nodeAddr(t)
	want := desiredGWLB(node)

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	for i := range 2 { // a second Apply must change nothing
		st, err := dp.Apply(want)
		must(t, err)
		if !st.Serving || st.NAT64Error != "" {
			t.Fatalf("apply %d: not serving: %s %s", i, st.Reason, st.NAT64Error)
		}
	}
	if f := gwlbFilters(t, dp); len(f) != 2 {
		t.Fatalf("attached programs %v, want the ingress and egress ones", f)
	}
	dump := func() string {
		return fmt.Sprintf("gateway namespace:\n%s\nload balancer:\n%s\nbad replies: %q", nsDump(t, dp.gw.ns), nsDump(t, lb.ns), lb.badReplies())
	}
	// The slot is a virtual function on EC2: it computes no checksum and
	// segments no tunnel packet for the kernel, which does both itself.
	gwDo(t, dp, func() error {
		out, err := exec.CommandContext(t.Context(), "ethtool", "-K", EgressLink, "tx", "off", "tx-udp_tnl-segmentation", "off", "tx-udp_tnl-csum-segmentation", "off").CombinedOutput()
		if err != nil {
			return fmt.Errorf("ethtool: %w: %s", err, out)
		}
		return nil
	})
	gwDo(t, dp, func() error {
		slot, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		if slot.Attrs().MTU != gwlbMTU {
			t.Errorf("%s MTU %d, want %d for the load balancer's 8,500-byte packets", EgressLink, slot.Attrs().MTU, gwlbMTU)
		}
		addrs, err := netlink.AddrList(slot, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		var got []string
		for _, a := range addrs {
			got = append(got, a.IPNet.String())
		}
		slices.Sort(got)
		if w := []string{slotIP + "/24", targetA + "/32", targetB + "/32"}; !slices.Equal(got, w) {
			t.Errorf("%s addresses %v, want %v", EgressLink, got, w)
		}
		// Toward the internet the path carries 1500 bytes, whatever the
		// slot's own MTU.
		for _, table := range []int{unix.RT_TABLE_MAIN, cfg.TableBase} {
			routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table, Dst: defaultDst()}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
			if err != nil {
				return err
			}
			if len(routes) != 1 || routes[0].MTU != int(cfg.MSS)+40 {
				t.Errorf("default route of table %d: %+v, want MTU %d", table, routes, cfg.MSS+40)
			}
		}
		return nil
	})

	// UDP: the client's flow leaves from the slot, and the reply comes back
	// through the load balancer exactly as it accepts it.
	echoFrom := func(src netip.AddrPort, dst, payload string) string {
		var got string
		fromClient(t, c, func() {
			d := net.Dialer{Timeout: time.Second, LocalAddr: net.UDPAddrFromAddrPort(src)}
			conn, err := d.DialContext(t.Context(), "udp", dst)
			if err != nil {
				got = "dial: " + err.Error()
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte(payload))
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil {
				got = "no reply: " + err.Error()
				return
			}
			got = string(buf[:n])
		})
		return got
	}
	echoDst := net.JoinHostPort(internet, strconv.Itoa(echoPort))
	udpFlow := gwlbTuple{src: netip.MustParseAddr(clientIP), dst: netip.MustParseAddr(internet), proto: unix.IPPROTO_UDP, sport: 40100, dport: echoPort}
	if got := echoFrom(netip.AddrPortFrom(udpFlow.src, udpFlow.sport), echoDst, "udp"); got != slotIP {
		t.Fatalf("UDP through the load balancer reached the internet from %q, want %s\n%s", got, slotIP, dump())
	}
	if lb.replies(udpFlow) != 1 {
		t.Fatalf("the UDP reply came back %d times through the load balancer, want 1\n%s", lb.replies(udpFlow), dump())
	}

	// A new cookie and source port, as after the load balancer's idle
	// timeout: later replies carry them.
	lb.rotate()
	if got := echoFrom(netip.AddrPortFrom(udpFlow.src, udpFlow.sport), echoDst, "udp again"); got != slotIP {
		t.Fatalf("after a new cookie the flow got %q\n%s", got, dump())
	}
	if lb.replies(udpFlow) != 2 {
		t.Fatalf("after a new cookie, replies taken back: %d, want 2\n%s", lb.replies(udpFlow), dump())
	}

	// TCP: a small request, then a download big enough for the kernel to
	// hand the reply over in large segments.
	var body string
	_, body, err = httpIn(t, c, internet+":80", "/")
	if err != nil || strings.TrimSpace(body) != slotIP {
		t.Fatalf("TCP through the load balancer: %q, %v\n%s", body, err, dump())
	}
	var sum1 [32]byte
	before80 := lb.tcpReplies(80)
	_, body, err = httpIn(t, c, internet+":80", "/big")
	if err != nil {
		t.Fatalf("download through the load balancer: %v\n%s", err, dump())
	}
	if sum1 = sha256.Sum256([]byte(body)); sum1 != sha256.Sum256(bigBody()) {
		t.Fatalf("the download came through the load balancer changed (%d bytes)", len(body))
	}
	// None of it was refused on the way back: the kernel hands the reply
	// over in segments of up to 64 KiB, longer with the outer headers than
	// an IP length can say.
	if gs, err := dp.gwlbStats(); err != nil || gs.Dropped["failed"] != 0 {
		t.Fatalf("replies the programs could not encapsulate: %+v %v", gs, err)
	}
	// Every segment of it came back through the load balancer: at most
	// 1460 bytes each.
	if n := lb.tcpReplies(80) - before80; n < len(body)/int(cfg.MSS) {
		t.Fatalf("the download's %d bytes came back in %d segments through the load balancer", len(body), n)
	}

	// The MSS is clamped both ways: the internet host sees one for 1500-byte
	// packets, and so does the client, though both have jumbo links.
	var mssText string
	fromClient(t, c, func() {
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp4", net.JoinHostPort(internet, strconv.Itoa(mssPort)))
		if err != nil {
			mssText = err.Error()
			return
		}
		defer func() { _ = conn.Close() }()
		mssText, _ = bufio.NewReader(conn).ReadString('\n')
	})
	if n, err := strconv.Atoi(strings.TrimSpace(mssText)); err != nil || n <= 0 || n > int(cfg.MSS) {
		t.Fatalf("the internet host's MSS for a load balancer client: %q, want at most %d", mssText, cfg.MSS)
	}
	lb.mu.Lock()
	synMSS := slices.Clone(lb.synMSS)
	lb.mu.Unlock()
	if len(synMSS) == 0 || slices.Max(synMSS) > cfg.MSS {
		t.Fatalf("MSS of SYN-ACKs to the client %v, want at most %d", synMSS, cfg.MSS)
	}

	// NAT64 through the load balancer: IPv6 inside, IPv4 outside.
	nat64Dst := net.JoinHostPort(synth64(internet), strconv.Itoa(echoPort))
	if got := echoFrom(netip.MustParseAddrPort("["+client6IP+"]:40200"), nat64Dst, "nat64"); got != slotIP {
		t.Fatalf("NAT64 UDP through the load balancer reached the internet from %q, want %s\n%s", got, slotIP, dump())
	}
	_, body, err = httpIn(t, c, "["+synth64(internet)+"]:80", "/")
	if err != nil || strings.TrimSpace(body) != slotIP {
		t.Fatalf("NAT64 TCP through the load balancer: %q, %v\n%s", body, err, dump())
	}

	// A flow sent to the other target is answered from it.
	lb.mu.Lock()
	lb.target = netip.MustParseAddr(targetB)
	lb.mu.Unlock()
	if got := echoFrom(netip.MustParseAddrPort(clientIP+":40300"), echoDst, "target b"); got != slotIP {
		t.Fatalf("a flow to the second target got %q\n%s", got, dump())
	}
	lb.mu.Lock()
	lb.target = netip.MustParseAddr(targetA)
	lb.mu.Unlock()

	if bad := lb.badReplies(); len(bad) > 0 {
		t.Fatalf("replies the load balancer would drop: %q", bad)
	}

	// A client packet too big for the internet path is refused with an
	// ICMP error straight to the client, not through the load balancer,
	// which drops packets of flows it never saw. The packet itself never
	// reaches the internet.
	for len(seen) > 0 {
		<-seen
	}
	icmps := sniff(t, w, "rtr0", func(f []byte) bool {
		return len(f) > 14+20+8 && binary.BigEndian.Uint16(f[12:]) == unix.ETH_P_IP && f[14+9] == unix.IPPROTO_ICMP &&
			f[14+20] == 3 && f[14+20+1] == 4 && netip.AddrFrom4([4]byte(f[14+16:14+20])) == netip.MustParseAddr(clientIP)
	})
	_ = echoFrom(netip.MustParseAddrPort(clientIP+":40400"), echoDst, "jumbo"+strings.Repeat("x", 4000))
	select {
	case got := <-seen:
		t.Fatalf("a 4,000-byte packet reached the internet: %q", got[:min(len(got), 40)])
	default:
	}
	if f := icmps(); len(f) == 0 {
		t.Fatalf("no fragmentation-needed error went to the client\n%s", dump())
	} else if mtu := binary.BigEndian.Uint16(f[0][14+20+6:]); mtu != cfg.MSS+40 {
		t.Fatalf("fragmentation needed with MTU %d, want %d", mtu, cfg.MSS+40)
	}

	// Refused GENEVE: none of it reaches the internet, and each is counted.
	before, err := dp.gwlbStats()
	must(t, err)
	inner := func(tag string) []byte {
		return ipv4(netip.MustParseAddr(clientIP), netip.MustParseAddr(internet), unix.IPPROTO_UDP, udpWith(40500, echoPort, []byte("refused "+tag)))
	}
	good := lb.header(unix.ETH_P_IP, 77)
	ver1 := slices.Clone(good)
	ver1[0] |= 0x40
	for name, s := range map[string]struct {
		src, dst string
		hdr      []byte
	}{
		"a source outside the load balancer's subnet": {lbBadIP, targetA, good},
		"an address that is not a target":             {lbIP, slotIP, good},
		"version 1":                                   {lbIP, targetA, ver1},
		"no endpoint option":                          {lbIP, targetA, geneveHeader(unix.ETH_P_IP, geneveOpt(awsClass, 3, []byte{0, 0, 0, 77}))},
		"no flow cookie":                              {lbIP, targetA, geneveHeader(unix.ETH_P_IP, geneveOpt(awsClass, 1, make([]byte, 8)))},
	} {
		// The raw socket belongs to the load balancer's namespace.
		lb.send(netip.MustParseAddr(s.src), netip.MustParseAddr(s.dst), 53000, append(slices.Clone(s.hdr), inner(name)...))
	}
	time.Sleep(500 * time.Millisecond)
	select {
	case got := <-seen:
		t.Fatalf("refused GENEVE reached the internet: %q\n%s", got, dump())
	default:
	}
	after, err := dp.gwlbStats()
	must(t, err)
	for reason, n := range map[string]uint64{"source": 1, "malformed": 1, "options": 2} {
		if got := after.Dropped[reason] - before.Dropped[reason]; got != n {
			t.Errorf("drops for %s: %d, want %d", reason, got, n)
		}
	}
	if after.Decapsulated != before.Decapsulated {
		t.Errorf("refused GENEVE was decapsulated: %d packets", after.Decapsulated-before.Decapsulated)
	}
	// Well-formed GENEVE whose inner source is outside the VPC can only be
	// forged: it is taken off the load balancer and then refused like any
	// routed flow from there.
	forged := ipv4(netip.MustParseAddr("192.168.77.5"), netip.MustParseAddr(internet), unix.IPPROTO_UDP, udpWith(40700, echoPort, []byte("forged inner source")))
	lb.send(netip.MustParseAddr(lbIP), netip.MustParseAddr(targetA), 53001, append(slices.Clone(good), forged...))
	time.Sleep(500 * time.Millisecond)
	select {
	case got := <-seen:
		t.Fatalf("a forged inner source reached the internet: %q\n%s", got, dump())
	default:
	}
	if gs, err := dp.gwlbStats(); err != nil || gs.Decapsulated != after.Decapsulated+1 {
		t.Errorf("the forged packet was not decapsulated (and refused by the rules) but %+v %v", gs, err)
	}
	st, err := dp.Apply(want)
	must(t, err)
	if st.GWLB.Decapsulated == 0 || st.GWLB.Encapsulated == 0 {
		t.Errorf("status counters %+v", st.GWLB)
	}

	// The health check: 503 until the gateway is healthy, 200 while it is,
	// on every target; nothing on other paths, and nothing for a source
	// outside the VPC.
	for _, target := range []string{targetA, targetB} {
		addr := net.JoinHostPort(target, strconv.Itoa(lbHealth))
		if code, why := healthCheck(t, lb.ns, addr, "/healthz"); code != http.StatusServiceUnavailable {
			t.Fatalf("health of %s before the gateway is healthy: %d %s, want 503\n%s", target, code, why, dump())
		}
		dp.SetHealthy(true)
		if code, why := healthCheck(t, lb.ns, addr, "/healthz"); code != http.StatusOK {
			t.Fatalf("health of %s while healthy: %d %s, want 200", target, code, why)
		}
		if code, _ := healthCheck(t, lb.ns, addr, "/"); code != http.StatusNotFound {
			t.Fatalf("health of %s at /: %d, want 404", target, code)
		}
		dp.SetHealthy(false)
		if code, _ := healthCheck(t, lb.ns, addr, "/healthz"); code != http.StatusServiceUnavailable {
			t.Fatalf("health of %s after it stopped being healthy: %d, want 503", target, code)
		}
	}
	// Hosts in the load balancer's subnet holding connections open cannot
	// keep its checks out: each check takes the place of the oldest of
	// them. Five such hosts, 20 connections each, more than the health
	// check serves at once.
	var idle []net.Conn
	inNS(t, lb.ns, func() error {
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		for i := range 5 {
			src := fmt.Sprintf("10.0.9.%d", 51+i) // inside lbSubnetIP
			if err := netlink.AddrAdd(eth, ipnet(src+"/24")); err != nil {
				return err
			}
			d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
			for j := range 20 {
				conn, err := d.DialContext(t.Context(), "tcp4", net.JoinHostPort(targetA, strconv.Itoa(lbHealth)))
				if err != nil {
					return err
				}
				// Half declare a body they never send, which net/http
				// would wait seconds for.
				if j%2 == 1 {
					_, _ = io.WriteString(conn, "POST /healthz HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
				}
				idle = append(idle, conn)
			}
		}
		return nil
	})
	for range 3 {
		began := time.Now()
		if code, why := healthCheck(t, lb.ns, net.JoinHostPort(targetA, strconv.Itoa(lbHealth)), "/healthz"); code != http.StatusServiceUnavailable {
			t.Errorf("the load balancer's check beside %d idle connections: %d %s, want 503", len(idle), code, why)
		}
		if waited := time.Since(began); waited > 500*time.Millisecond {
			t.Errorf("the load balancer's check waited %s behind idle connections", waited)
		}
	}
	// A connect flood from a VPC host outside the load balancer's subnet,
	// while the load balancer checks: the rules let it connect only a few
	// times a second, and what gets through never takes a check's place.
	if rs := nftDumpIn(t, dp.gw.ns); !strings.Contains(rs, "tcp dport 6088 ip saddr @routed tcp flags syn limit rate 20/second burst 20 packets accept") {
		t.Errorf("no rate limit on the health port for the VPC:\n%s", rs)
	}
	// And one inside the load balancer's subnet, unlimited by the rules:
	// it pushes out its own connections, not the checks.
	stop := make(chan struct{})
	var flood sync.WaitGroup
	var refused, connected atomic.Int64
	for i := range 8 {
		src := lbBadIP
		if i%2 == 1 {
			src = "10.0.9.51"
		}
		flood.Go(func() {
			inNS(t, lb.ns, func() error {
				d := net.Dialer{Timeout: 100 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
				for {
					select {
					case <-stop:
						return nil
					default:
					}
					c, err := d.DialContext(context.Background(), "tcp4", net.JoinHostPort(targetA, strconv.Itoa(lbHealth)))
					if err != nil {
						if src == lbBadIP {
							refused.Add(1)
						}
						continue
					}
					if src == lbBadIP {
						connected.Add(1)
					}
					go func() { time.Sleep(20 * time.Millisecond); _ = c.Close() }()
				}
			})
		})
	}
	for range 20 {
		began := time.Now()
		code, why := healthCheck(t, lb.ns, net.JoinHostPort(targetA, strconv.Itoa(lbHealth)), "/healthz")
		if code != http.StatusServiceUnavailable || time.Since(began) > 500*time.Millisecond {
			t.Errorf("the load balancer's check during a flood from the VPC: %d %s after %s", code, why, time.Since(began))
		}
	}
	close(stop)
	flood.Wait()
	// The rules let only some of the outside host's attempts through: 20 a
	// second and a burst of 20, over the second or two the checks took.
	if refused.Load() == 0 || connected.Load() > 100 {
		t.Errorf("the VPC host's flood: %d connected, %d refused; want most refused", connected.Load(), refused.Load())
	}
	for _, conn := range idle {
		_ = conn.Close()
	}
	dp.SetHealthy(true)
	inNS(t, w, func() error {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(internet)}}
		if conn, err := d.DialContext(t.Context(), "tcp4", net.JoinHostPort(targetA, strconv.Itoa(lbHealth))); err == nil {
			_ = conn.Close()
			t.Errorf("the health check answered a source outside the VPC")
		}
		return nil
	})
	if code, why := healthCheck(t, lb.ns, net.JoinHostPort(slotIP, strconv.Itoa(lbHealth)), "/healthz"); code != 0 {
		t.Errorf("the health check answered on the slot's own address: %d %s", code, why)
	}

	// An established flow keeps its way back while the agent restarts: the
	// next agent takes over the flows the old one recorded. The server
	// sends only after the restart, before the client sends again.
	var pushed string
	pushDone := make(chan struct{})
	var conn net.Conn
	fromClient(t, c, func() {
		conn, err = (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp4", net.JoinHostPort(internet, strconv.Itoa(pushPort)))
	})
	must(t, err)
	_, err = io.WriteString(conn, "go\n")
	must(t, err)
	go func() {
		defer close(pushDone)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		pushed, _ = bufio.NewReader(conn).ReadString('\n')
	}()
	time.Sleep(300 * time.Millisecond) // the client's last ACK is in
	dp.closeGWLB()
	dp2, err := New(cfg, testr.New(t))
	must(t, err)
	st, err = dp2.Apply(want)
	must(t, err)
	if !st.Serving {
		t.Fatalf("restarted agent not serving: %s", st.Reason)
	}
	push <- struct{}{}
	<-pushDone
	_ = conn.Close()
	if pushed != "pushed\n" {
		t.Fatalf("after the agent restarted, the established flow's server push got %q\n%s", pushed, dump())
	}
	dp2.SetHealthy(true)
	if code, why := healthCheck(t, lb.ns, net.JoinHostPort(targetA, strconv.Itoa(lbHealth)), "/healthz"); code != http.StatusOK {
		t.Fatalf("health after the restart: %d %s", code, why)
	}

	// A target the controller moved to another gateway goes: its address,
	// its health check.
	moved := *want
	mg := *want.Gateway
	mlb := *mg.LoadBalancer
	mlb.Targets = []netip.Addr{netip.MustParseAddr(targetA)}
	mg.LoadBalancer = &mlb
	moved.Gateway = &mg
	_, err = dp2.Apply(&moved)
	must(t, err)
	if code, _ := healthCheck(t, lb.ns, net.JoinHostPort(targetB, strconv.Itoa(lbHealth)), "/healthz"); code != 0 {
		t.Errorf("a moved target still answers the health check: %d", code)
	}
	gwDo(t, dp2, func() error {
		slot, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		addrs, err := netlink.AddrList(slot, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		for _, a := range addrs {
			if a.IP.String() == targetB {
				t.Errorf("a moved target's address stayed on %s", EgressLink)
			}
		}
		return nil
	})

	// No target address (its own moved away while it attached): the
	// gateway serves, programs attached, so that the controller brings its
	// address home; nothing answers on the address it gave up.
	none := moved
	ng := mg
	nlb := mlb
	nlb.Targets = nil
	ng.LoadBalancer = &nlb
	none.Gateway = &ng
	st, err = dp2.Apply(&none)
	must(t, err)
	if !st.Serving {
		t.Fatalf("a gateway of a load balancer without a target address does not serve: %s", st.Reason)
	}
	if f := gwlbFilters(t, dp2); len(f) != 2 {
		t.Fatalf("programs %v with no target address, want both attached", f)
	}
	if code, _ := healthCheck(t, lb.ns, net.JoinHostPort(targetA, strconv.Itoa(lbHealth)), "/healthz"); code != 0 {
		t.Errorf("a target address the gateway no longer holds answers the health check: %d", code)
	}

	// No source to take GENEVE from: the same.
	nosrc := moved
	sg := mg
	slb := mlb
	slb.Sources = nil
	sg.LoadBalancer = &slb
	nosrc.Gateway = &sg
	st, err = dp2.Apply(&nosrc)
	must(t, err)
	if st.Serving || len(gwlbFilters(t, dp2)) != 0 {
		t.Fatalf("a gateway of a load balancer without a source serves (%v) or keeps its programs", st.Serving)
	}

	// The pool stops using a load balancer: everything goes.
	direct := *want
	dg := *want.Gateway
	dg.LoadBalancer = nil
	direct.Gateway = &dg
	st, err = dp2.Apply(&direct)
	must(t, err)
	if !st.Serving {
		t.Fatalf("not serving without a load balancer: %s", st.Reason)
	}
	gwDo(t, dp2, func() error {
		slot, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		if slot.Attrs().MTU != 1500 {
			t.Errorf("%s MTU %d after the load balancer went, want its own 1500 back", EgressLink, slot.Attrs().MTU)
		}
		addrs, err := netlink.AddrList(slot, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		if len(addrs) != 1 {
			t.Errorf("%s addresses %v, want the slot's alone", EgressLink, addrs)
		}
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: cfg.TableBase, Dst: defaultDst()}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
		if err != nil {
			return err
		}
		if len(routes) != 1 || routes[0].MTU != 0 {
			t.Errorf("routed flows' default route %+v, want no MTU of its own", routes)
		}
		return nil
	})
	if code, why := healthCheck(t, lb.ns, net.JoinHostPort(targetA, strconv.Itoa(lbHealth)), "/healthz"); code != 0 {
		t.Errorf("the health check still answers without a load balancer: %d %s", code, why)
	}
	if f := gwlbFilters(t, dp2); len(f) != 0 {
		t.Errorf("programs %v stay attached without a load balancer", f)
	}
	if got := echoFrom(netip.MustParseAddrPort(clientIP+":40600"), echoDst, "after"); got == slotIP {
		t.Fatal("GENEVE still served after the load balancer went")
	}
	if strings.Contains(nftDumpIn(t, dp2.gw.ns), "lb_targets") {
		t.Error("the load balancer's rules stayed")
	}

	// The cloud detaches the slot, and the namespace goes.
	inNS(t, dp2.gw.ns, func() error {
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	unassigned := *want
	unassigned.Gateway = nil
	_, err = dp2.Apply(&unassigned)
	must(t, err)
	must(t, dp2.Teardown())
}

// gwlbFilters are the eBPF programs attached to the slot.
func gwlbFilters(t *testing.T, dp *Dataplane) []string {
	t.Helper()
	var names []string
	gwDo(t, dp, func() error {
		slot, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			filters, err := netlink.FilterList(slot, parent)
			if err != nil {
				return err
			}
			for _, f := range filters {
				if bf, ok := f.(*netlink.BpfFilter); ok {
					names = append(names, bf.Name)
				}
			}
		}
		return nil
	})
	return names
}

// nftDumpIn lists the ruleset of ns.
func nftDumpIn(t *testing.T, ns netns.NsHandle) string {
	t.Helper()
	var out []byte
	inNS(t, ns, func() error {
		out, _ = exec.CommandContext(context.Background(), "nft", "list", "ruleset").CombinedOutput()
		return nil
	})
	return string(out)
}

// sniff records the frames on dev in ns that match, until the returned
// function is called, which returns them.
func sniff(t *testing.T, ns netns.NsHandle, dev string, match func([]byte) bool) func() [][]byte {
	t.Helper()
	var fd int
	inNS(t, ns, func() error {
		l, err := netlink.LinkByName(dev)
		if err != nil {
			return err
		}
		if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL))); err != nil {
			return err
		}
		tv := unix.Timeval{Usec: 100000}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return err
		}
		return unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: l.Attrs().Index})
	})
	var (
		mu  sync.Mutex
		got [][]byte
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
					return
				}
				continue
			}
			if match(buf[:n]) {
				mu.Lock()
				got = append(got, slices.Clone(buf[:n]))
				mu.Unlock()
			}
		}
	}()
	return func() [][]byte {
		time.Sleep(300 * time.Millisecond)
		close(stop)
		<-done
		_ = unix.Close(fd)
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}
