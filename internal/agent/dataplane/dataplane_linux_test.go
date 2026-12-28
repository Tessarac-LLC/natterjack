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
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// These tests change the kernel of the machine they run on. They run only
// as root with NATTERJACK_PRIVILEGED_TESTS=1, which CI sets inside a
// throwaway privileged container (make test-privileged).
func privileged(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 || os.Getenv("NATTERJACK_PRIVILEGED_TESTS") != "1" {
		t.Skip("needs root and NATTERJACK_PRIVILEGED_TESTS=1; run make test-privileged")
	}
}

const (
	slotMAC  = "02:00:00:00:09:0a"
	internet = "203.0.113.1"
	podIP    = "10.244.0.5"
	slotIP   = "10.0.9.10"
	routerIP = "10.0.9.1"
	// A node in another subnet, whose router is vpcRouterIP.
	vpcNodeIP   = "10.0.20.5"
	vpcRouterIP = "10.0.20.1"
	echoPort    = 9000
	poolName    = "p"
	firstMark   = 0x00010000
)

// inNS runs fn on a thread inside ns.
func inNS(t *testing.T, ns netns.NsHandle, fn func() error) {
	t.Helper()
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		if err := netns.Set(ns); err != nil {
			ch <- err
			return
		}
		ch <- fn()
	}()
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
}

func newNS(t *testing.T) netns.NsHandle {
	t.Helper()
	var ns netns.NsHandle
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		var err error
		ns, err = netns.New()
		ch <- err
	}()
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	return ns
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ipnet(s string) *netlink.Addr {
	a, err := netlink.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

// world builds the slot's subnet router and an internet host behind it, and
// returns a channel of the source addresses the internet host sees.
func world(t *testing.T) (<-chan string, netns.NsHandle) {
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
	seen := make(chan string, 16)
	ready := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := netns.Set(w); err != nil {
			ready <- err
			return
		}
		lo, _ := netlink.LinkByName("lo")
		rtr, _ := netlink.LinkByName("rtr0")
		for _, step := range []error{
			netlink.LinkSetUp(lo), netlink.LinkSetUp(rtr),
			netlink.AddrAdd(rtr, ipnet(routerIP+"/24")),
			netlink.AddrAdd(lo, ipnet(internet+"/32")),
		} {
			if step != nil {
				ready <- step
				return
			}
		}
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(internet), Port: echoPort})
		if err != nil {
			ready <- err
			return
		}
		// A checkip service: it answers with the caller's address.
		web, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(internet, "80"))
		if err != nil {
			ready <- err
			return
		}
		srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			_, _ = fmt.Fprintln(w, host)
		})}
		go func() { _ = srv.Serve(web) }()
		ready <- nil
		buf := make([]byte, 64)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case seen <- from.IP.String() + " " + string(buf[:n]):
			default: // no one is checking
			}
			_, _ = c.WriteToUDP([]byte(from.IP.String()), from)
		}
	}()
	must(t, <-ready)
	return seen, w
}

// vpcNode builds another node of the VPC behind the world's router, whose
// subnet routes everything to the slot, as a bootstrap route does.
func vpcNode(t *testing.T, w netns.NsHandle) netns.NsHandle {
	t.Helper()
	v := newNS(t)
	inNS(t, w, func() error {
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "vpc0"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(v),
		}); err != nil {
			return err
		}
		vpc, err := netlink.LinkByName("vpc0")
		if err != nil {
			return err
		}
		rtr, err := netlink.LinkByName("rtr0")
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return netlink.AddrAdd(vpc, ipnet(vpcRouterIP+"/24")) },
			func() error { return netlink.LinkSetUp(vpc) },
			func() error {
				return netlink.RouteAdd(&netlink.Route{Table: 100, Dst: defaultDst(), LinkIndex: rtr.Attrs().Index, Gw: net.ParseIP(slotIP)})
			},
			func() error {
				rule := netlink.NewRule()
				rule.Table, rule.IifName, rule.Priority, rule.Family = 100, "vpc0", 100, unix.AF_INET
				rule.Dst = hostPrefix(netip.MustParseAddr(internet)) // not the router's own address
				return netlink.RuleAdd(rule)
			},
			// The internet host lives here too: look up local addresses only
			// after the subnet's route, or its flows never reach the slot.
			func() error {
				rule := netlink.NewRule()
				rule.Table, rule.Priority, rule.Family = unix.RT_TABLE_LOCAL, 200, unix.AF_INET
				return netlink.RuleAdd(rule)
			},
			func() error {
				rule := netlink.NewRule()
				rule.Table, rule.Priority, rule.Family = unix.RT_TABLE_LOCAL, 0, unix.AF_INET
				return netlink.RuleDel(rule)
			},
			// Replies come back from the internet host's address, which this
			// namespace also holds; a real VPC has them apart.
			func() error { return writeSysctl("net/ipv4/conf/rtr0/accept_local", "1") },
			func() error { return writeSysctl("net/ipv4/conf/all/rp_filter", "0") },
			func() error { return writeSysctl("net/ipv4/conf/rtr0/rp_filter", "0") },
			func() error { return writeSysctl("net/ipv4/ip_forward", "1") },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
	inNS(t, v, func() error {
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(eth, ipnet(vpcNodeIP+"/24")); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst(), Gw: net.ParseIP(vpcRouterIP)})
	})
	return v
}

// pod builds a pod network namespace routed through the host.
func pod(t *testing.T) netns.NsHandle {
	t.Helper()
	p := newNS(t)
	must(t, netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "vpod"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(p),
	}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("vpod"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	host, _ := netlink.LinkByName("vpod")
	must(t, netlink.AddrAdd(host, ipnet("10.244.0.1/24")))
	must(t, netlink.LinkSetUp(host))
	inNS(t, p, func() error {
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(eth, ipnet(podIP+"/24")); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst(), Gw: net.ParseIP("10.244.0.1")})
	})
	return p
}

func echo(t *testing.T, seen <-chan string) string {
	t.Helper()
	return echoWith(t, seen, "hi")
}

// echoWith sends payload to the internet host and returns the source address
// it saw, or why there was no reply.
func echoWith(t *testing.T, seen <-chan string, payload string) string {
	t.Helper()
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(t.Context(), "udp4", net.JoinHostPort(internet, strconv.Itoa(echoPort)))
	if err != nil {
		return "dial: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(payload)); err != nil {
		return "write: " + err.Error()
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		return "no reply: " + err.Error()
	}
	if seen != nil {
		<-seen
	}
	return string(buf[:n]) // the internet host replies with the source it saw
}

// probeOnce sends one probe through mark's gateway and reports whether it
// was answered.
func probeOnce(t *testing.T, cfg Config, mark uint32) bool {
	t.Helper()
	return probeWith(t, cfg, mark, "NJP100000001")
}

// probeWith sends msg to the gateway's probe port and reports whether it
// came back unchanged.
func probeWith(t *testing.T, cfg Config, mark uint32, msg string) bool {
	t.Helper()
	c, err := DialProbe(t.Context(), mark, netip.AddrPortFrom(cfg.GatewayAddr(), cfg.ProbePort))
	must(t, err)
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte(msg))
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	b := make([]byte, 32)
	n, err := c.Read(b)
	return err == nil && string(b[:n]) == msg
}

// gwDo runs fn in dp's gateway namespace.
func gwDo(t *testing.T, dp *Dataplane, fn func() error) {
	t.Helper()
	must(t, dp.Gateway().Do(fn))
}

func nodeAddr(t *testing.T) netip.Addr {
	t.Helper()
	l, err := netlink.LinkByName("eth0")
	must(t, err)
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	must(t, err)
	if len(addrs) == 0 {
		t.Fatal("eth0 has no IPv4 address")
	}
	a, _ := netip.AddrFromSlice(addrs[0].IP.To4())
	return a
}

func desired(node netip.Addr) *agent.Desired {
	var ring [agent.Buckets]uint32
	for i := range ring {
		ring[i] = firstMark
	}
	return &agent.Desired{
		NodeIP: node, Nodes: []netip.Addr{node}, Excluded: agent.DefaultExcluded,
		Steers:   []agent.Steer{{Name: "cluster/all", Pool: poolName, Sources: []netip.Addr{netip.MustParseAddr(podIP)}, Node: true}},
		Rings:    map[string][agent.Buckets]uint32{poolName: ring},
		Gateways: map[uint32]netip.Addr{firstMark: node},
		Gateway: &agent.GatewayRole{
			Pool: poolName, MAC: slotMAC, Address: netip.MustParsePrefix(slotIP + "/24"),
			Router: netip.MustParseAddr(routerIP), Public: netip.MustParseAddr("198.51.100.7"),
		},
	}
}

// listenOnce reports the first datagram a UDP socket on port 9100 receives.
func listenOnce(addr string, got chan<- string) error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(addr), Port: 9100})
	if err != nil {
		return err
	}
	go func() {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 8)
		if _, from, err := c.ReadFromUDP(buf); err == nil {
			got <- fmt.Sprintf("%s from %s", addr, from)
		}
	}()
	return nil
}

// nsDump describes a namespace's ruleset, policy routing and flows.
func nsDump(t *testing.T, ns netns.NsHandle) string {
	t.Helper()
	var b strings.Builder
	inNS(t, ns, func() error {
		for _, c := range [][]string{{"nft", "list", "ruleset"}, {"ip", "rule"}, {"ip", "route", "show", "table", "all"}, {"ip", "-6", "rule"}, {"ip", "-6", "route", "show", "table", "all"}, {"ip", "-6", "neigh"}, {"ip", "-6", "addr"}, {"ip", "-s", "link"}, {"cat", "/proc/net/netstat", "/proc/net/snmp", "/proc/net/snmp6"}} {
			out, _ := exec.CommandContext(context.Background(), c[0], c[1:]...).CombinedOutput()
			fmt.Fprintf(&b, "$ %s\n%s", strings.Join(c, " "), out)
		}
		for _, fam := range []netlink.InetFamily{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, fam)
			fmt.Fprintf(&b, "conntrack family %d (%v):\n", fam, err)
			for _, f := range flows {
				fmt.Fprintf(&b, "  %s\n", f)
			}
		}
		return nil
	})
	return b.String()
}

func nftDump() string {
	out, _ := exec.CommandContext(context.Background(), "nft", "list", "ruleset").CombinedOutput()
	return string(out)
}

func TestSingleNodeGateway(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	seen, w := world(t)
	p := pod(t)
	node := nodeAddr(t)
	want := desired(node)

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	for i := range 2 { // a second Apply must change nothing
		st, err := dp.Apply(want)
		must(t, err)
		if !st.Serving {
			t.Fatalf("apply %d: not serving: %s", i, st.Reason)
		}
	}
	if _, err := netlink.LinkByName("eni-test"); err == nil {
		t.Fatal("slot interface is still in the host namespace")
	}
	// Without NAT64, no tunnel device may carry IPv6, the one on the next
	// port included, whether or not this node sends through it.
	if ipv6Available() {
		for _, dev := range []string{TunnelLink, NextTunnelLink} {
			if v, err := readSysctl("net/ipv6/conf/" + dev + "/disable_ipv6"); err != nil || strings.TrimSpace(v) != "1" {
				t.Errorf("IPv6 on %s: disable_ipv6 is %q (%v); want 1 without NAT64", dev, v, err)
			}
		}
	}
	// TCP leaving through either GENEVE device has its MSS clamped to the
	// route, or large segments stall in the tunnel.
	ruleset := nftDump()
	for _, dev := range []string{TunnelLink, NextTunnelLink} {
		if !regexp.MustCompile(`(?s)chain mss \{.*oifname "` + dev + `" tcp flags syn.*maxseg size set rt mtu`).MatchString(ruleset) {
			t.Errorf("no MSS clamp for TCP leaving %s:\n%s", dev, ruleset)
		}
	}

	if got := echo(t, seen); got != slotIP {
		t.Fatalf("node traffic reached the internet from %q, want %s\n%s", got, slotIP, nftDump())
	}
	var fromPod string
	inNS(t, p, func() error { fromPod = echo(t, seen); return nil })
	if fromPod != slotIP {
		t.Fatalf("pod traffic reached the internet from %q, want %s\n%s", fromPod, slotIP, nftDump())
	}

	// The self-test, dialed from the gateway namespace, sees the slot.
	must(t, agent.SelfTest(t.Context(), dp.DialGateway, "http://"+internet+"/", netip.MustParseAddr(slotIP)))

	// Probes through the local gateway are answered, in the kernel.
	if !probeOnce(t, cfg, firstMark) {
		t.Fatalf("the local gateway did not answer a probe\n%s", nftDump())
	}
	for _, bad := range []string{"NJP1short", "XXXX12345678", "NJP1123456789"} {
		if probeWith(t, cfg, firstMark, bad) {
			t.Fatalf("the responder answered %q", bad)
		}
	}
	// With the agent gone, the gateway still answers; a new agent takes
	// over without a gap.
	dp.closeResponder()
	if !probeOnce(t, cfg, firstMark) {
		t.Fatal("probes went unanswered once the agent let go of the responder")
	}
	next, err := New(cfg, testr.New(t))
	must(t, err)
	_, err = next.Apply(want)
	must(t, err)
	next.closeResponder()
	if !probeOnce(t, cfg, firstMark) {
		t.Fatal("probes went unanswered after a new agent took over")
	}
	// Nor while the slot does not serve, nor to a sender that is not a node.
	for name, w := range map[string]func(*agent.Desired){
		"a slot that does not serve":  func(w *agent.Desired) { g := *w.Gateway; g.MAC = "02:00:00:00:99:99"; w.Gateway = &g },
		"a sender that is not a node": func(w *agent.Desired) { w.Nodes = []netip.Addr{netip.MustParseAddr("192.0.2.77")} },
	} {
		other := *want
		w(&other)
		_, err = dp.Apply(&other)
		must(t, err)
		if probeOnce(t, cfg, firstMark) {
			t.Fatalf("the responder answered %s", name)
		}
		_, err = dp.Apply(want)
		must(t, err)
		if !probeOnce(t, cfg, firstMark) {
			t.Fatalf("probes went unanswered after %s was put right", name)
		}
	}
	// A slot that can no longer route out is not vouched for, agent or
	// not; the next Apply puts the route back.
	gwDo(t, dp, func() error { return netlink.RouteDel(&netlink.Route{Dst: defaultDst()}) })
	if probeOnce(t, cfg, firstMark) {
		t.Fatal("a gateway without a route out answered a probe")
	}
	_, err = dp.Apply(want)
	must(t, err)
	if !probeOnce(t, cfg, firstMark) {
		t.Fatal("probes went unanswered after the route came back")
	}

	// A node whose agent is not running reaches the internet through the
	// bootstrap route: its subnet's default route names the slot.
	v := vpcNode(t, w)
	booting := *want
	booting.Nodes = append(slices.Clone(want.Nodes), netip.MustParseAddr(vpcNodeIP))
	role := *want.Gateway
	role.Routed = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	booting.Gateway = &role
	_, err = dp.Apply(&booting)
	must(t, err)
	var routed string
	inNS(t, v, func() error { routed = echo(t, seen); return nil })
	if routed != slotIP {
		t.Fatalf("a node on the bootstrap route reached the internet from %q, want %s\ngateway namespace:\n%s\nworld:\n%s", routed, slotIP, nsDump(t, dp.gw.ns), nsDump(t, w))
	}
	// A source outside the VPC's blocks can only be forged: the slot must
	// not translate it and send it out from its public address, though the
	// destination is on the internet and the source is a private address.
	role.Routed = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")}
	_, err = dp.Apply(&booting)
	must(t, err)
	for len(seen) > 0 {
		<-seen
	}
	// Only the internet host's view counts: a forged packet needs no reply
	// to do harm.
	inNS(t, v, func() error { routed = echoWith(t, nil, "forged"); return nil })
	select {
	case got := <-seen:
		t.Fatalf("a source outside the routed blocks left through the slot: the internet saw %q\ngateway namespace:\n%s", got, nsDump(t, dp.gw.ns))
	default:
	}
	if !strings.HasPrefix(routed, "no reply") {
		t.Fatalf("a source outside the routed blocks got a reply through the slot: %q", routed)
	}
	_, err = dp.Apply(want)
	must(t, err)

	// Nothing on the internet side reaches the node, its pods or the
	// gateway namespace through the slot, even with a route pointing at it,
	// and the probe responder answers nobody there.
	inbound := make(chan string, 4)
	for _, dst := range []string{node.String(), podIP, cfg.GatewayAddr().String(), slotIP} {
		listen := dst
		if dst == slotIP || dst == cfg.GatewayAddr().String() {
			listen = "0.0.0.0" // nothing listens there; any reply would be a leak
		}
		if dst == podIP {
			inNS(t, p, func() error { return listenOnce(listen, inbound) })
		} else if dst == node.String() {
			must(t, listenOnce(listen, inbound))
		}
	}
	inNS(t, w, func() error {
		rtr, err := netlink.LinkByName("rtr0")
		if err != nil {
			return err
		}
		for _, dst := range []string{node.String(), podIP, cfg.GatewayAddr().String()} {
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: rtr.Attrs().Index, Dst: hostPrefix(netip.MustParseAddr(dst)), Gw: net.ParseIP(slotIP)}); err != nil {
				return err
			}
		}
		for _, dst := range []string{node.String(), podIP, cfg.GatewayAddr().String(), slotIP} {
			for _, port := range []int{9100, int(cfg.ProbePort), 22} {
				c, err := (&net.Dialer{}).DialContext(t.Context(), "udp4", net.JoinHostPort(dst, strconv.Itoa(port)))
				if err != nil {
					return err
				}
				_, _ = c.Write([]byte("NJP100000001"))
				_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, err := c.Read(make([]byte, 32))
				_ = c.Close()
				if err == nil {
					return fmt.Errorf("%d bytes came back from %s:%d through the slot", n, dst, port)
				}
			}
		}
		return nil
	})
	select {
	case got := <-inbound:
		t.Fatalf("internet traffic reached %s through the slot\n%s", got, nftDump())
	case <-time.After(time.Second):
	}

	// A restarted agent finds the pinned namespace and keeps serving.
	dp2, err := New(cfg, testr.New(t))
	must(t, err)
	if dp2.Gateway() == nil {
		t.Fatal("restarted agent did not find the gateway namespace")
	}
	st, err := dp2.Apply(want)
	must(t, err)
	if !st.Serving {
		t.Fatalf("restarted agent not serving: %s", st.Reason)
	}
	if got := echo(t, seen); got != slotIP {
		t.Fatalf("after restart node traffic left from %q", got)
	}

	// No live gateway: traffic is no longer steered.
	unsteered := *want
	unsteered.Rings = nil
	unsteered.Gateway = nil
	_, err = dp2.Apply(&unsteered)
	must(t, err)
	if dp2.Gateway() == nil {
		t.Fatal("gateway namespace removed while the slot interface is still inside")
	}
	if got := echo(t, seen); got == slotIP {
		t.Fatal("traffic still steered with no ring")
	}

	// The cloud detaches the slot; the namespace goes on the next Apply.
	inNS(t, dp2.gw.ns, func() error {
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	_, err = dp2.Apply(&unsteered)
	must(t, err)
	if dp2.Gateway() != nil {
		t.Fatal("gateway namespace kept after the slot was detached")
	}
	must(t, dp2.Teardown())
	if _, err := netlink.LinkByName(TunnelLink); err == nil {
		t.Fatal("teardown left the tunnel device")
	}
	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
	must(t, err)
	for _, f := range flows {
		if f.Mark&cfg.MarkMask != 0 {
			t.Fatalf("teardown left a steered flow: %s", f)
		}
	}
}

func TestStaleFlowsAreFlushed(t *testing.T) {
	privileged(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	node := nodeAddr(t)
	other := netip.MustParseAddr("192.0.2.77")
	want := &agent.Desired{NodeIP: node, Nodes: []netip.Addr{node, other}, Gateways: map[uint32]netip.Addr{firstMark: other}}
	_, err = dp.Apply(want)
	must(t, err)

	// A conntrack entry pinned to the gateway's mark.
	flow := &netlink.ConntrackFlow{
		FamilyType: netlink.FAMILY_V4, Forward: netlink.IPTuple{
			SrcIP: net.ParseIP("10.244.0.9").To4(), DstIP: net.ParseIP(internet).To4(), Protocol: 17, SrcPort: 4000, DstPort: 53,
		},
		Reverse: netlink.IPTuple{
			SrcIP: net.ParseIP(internet).To4(), DstIP: net.ParseIP("10.244.0.9").To4(), Protocol: 17, SrcPort: 53, DstPort: 4000,
		},
		Mark: firstMark | 0x1, TimeOut: 60,
	}
	must(t, netlink.ConntrackCreate(netlink.ConntrackTable, netlink.FAMILY_V4, flow))
	count := func() int {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
		must(t, err)
		n := 0
		for _, f := range flows {
			if f.Forward.SrcPort == 4000 && f.Mark&cfg.MarkMask == firstMark {
				n++
			}
		}
		return n
	}
	if count() != 1 {
		t.Fatal("test flow not created")
	}
	want.Failed = []uint32{firstMark}
	_, err = dp.Apply(want)
	must(t, err)
	if n := count(); n != 0 {
		t.Fatalf("%d flows still pinned to the failed gateway", n)
	}
}

// TestTunnel runs in three containers on one network, started by
// hack/test-privileged.sh: a gateway node with the slot, a source node that
// steers through it, and a host outside the cluster that tries to use the
// gateway by sending its own GENEVE packets and, for an encrypted pool, by
// bringing its own WireGuard key.
func TestTunnel(t *testing.T) {
	privileged(t)
	role := os.Getenv("NATTERJACK_TUNNEL_ROLE")
	if role == "" {
		t.Skip("run by hack/test-privileged.sh")
	}
	dir := os.Getenv("NATTERJACK_TUNNEL_DIR")
	gateway := netip.MustParseAddr(os.Getenv("NATTERJACK_TUNNEL_GATEWAY"))
	source := netip.MustParseAddr(os.Getenv("NATTERJACK_TUNNEL_SOURCE"))
	// WireGuardNextPort: the encrypted pool's stage of the move off 51871:
	// the source sends WireGuard to the next port its gateway published.
	wgNext := os.Getenv("NATTERJACK_TUNNEL_TYPE") == "WireGuardNextPort"
	encrypted := os.Getenv("NATTERJACK_TUNNEL_TYPE") == "WireGuard" || wgNext
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	// The staged tunnel port move, second stage: the source and the gateway
	// keep the defaults and each sends to the other's next port, because the
	// other published it. The outsider attacks that port.
	// GeneveNextPortSource switches sending to the next port on at the
	// source alone, as while a values change rolls out: each side then
	// receives on the port the other chose.
	sourceOnly := os.Getenv("NATTERJACK_TUNNEL_TYPE") == "GeneveNextPortSource"
	nextPort := os.Getenv("NATTERJACK_TUNNEL_TYPE") == "GeneveNextPort" || sourceOnly
	if nextPort && role == "outsider" {
		cfg.TunnelPort, cfg.NextTunnelPort = cfg.NextTunnelPort, cfg.TunnelPort
	}
	if wgNext && role == "outsider" {
		cfg.WireGuardPort, cfg.NextWireGuardPort = cfg.NextWireGuardPort, cfg.WireGuardPort
	}
	// Sending to the next port is switched on only in those variants; in the
	// others it stays off, as in this release, though every peer publishes it.
	cfg.SendNextTunnelPort = wgNext || nextPort && (!sourceOnly || role != "gateway")
	// published is what the peer's agent publishes: both tunnel ports, as
	// every node that receives on the next one does, and both WireGuard
	// ports, as a gateway of an encrypted pool does.
	published := func(peer netip.Addr) map[netip.Addr][]uint16 {
		return map[netip.Addr][]uint16{peer: {cfg.TunnelPort, cfg.NextTunnelPort, cfg.WireGuardPort, cfg.NextWireGuardPort}}
	}
	// wantWireGuardPort is where the source sends WireGuard to its gateway.
	wantWireGuardPort := cfg.WireGuardPort
	if wgNext {
		wantWireGuardPort = cfg.NextWireGuardPort
	}
	// sendLink is the GENEVE device the source sends to the gateway through.
	sendLink := TunnelLink
	if nextPort {
		sendLink = NextTunnelLink
	}
	// rxPackets counts what a tunnel device received.
	rxPackets := func(name string) uint64 {
		l, err := netlink.LinkByName(name)
		must(t, err)
		return l.Attrs().Statistics.RxPackets
	}
	// throughNext checks that the tunnel traffic used the port the peer
	// published, and only that one.
	throughNext := func(who string) {
		next, first := rxPackets(NextTunnelLink), rxPackets(TunnelLink)
		switch {
		case sourceOnly && who == "source" && (next != 0 || first == 0):
			t.Errorf("the source received %d packets on the next tunnel port and %d on the first; want all on the first, which the gateway, sending to the next off, chose", next, first)
		case sourceOnly && who == "source":
		case nextPort && (next == 0 || first != 0):
			t.Errorf("the %s received %d packets on the next tunnel port and %d on the first; want all on the next, which its peer was told to use", who, next, first)
		case !nextPort && !encrypted && (next != 0 || first == 0):
			t.Errorf("the %s received %d packets on the next tunnel port and %d on the first; want all on the first: sending to the next is off, though the peer publishes it", who, next, first)
		}
	}
	// Not t.TempDir: the gateway namespace stays pinned at exit, with the
	// slot inside, as it would on a node.
	state, err := os.MkdirTemp("", "natterjack")
	must(t, err)
	cfg.StateDir = state
	node := nodeAddr(t)
	signal := func(name string) { must(t, os.WriteFile(dir+"/"+name, nil, 0o600)) }
	await := func(name string) {
		for range 600 {
			if _, err := os.Stat(dir + "/" + name); err == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", name)
	}
	// Nodes learn each other's WireGuard keys from their pods; here, from
	// files.
	publish := func(role string, dp *Dataplane) {
		if encrypted {
			must(t, os.WriteFile(dir+"/"+role+".key", []byte(dp.WireGuardKey()), 0o600))
		}
	}
	keyOf := func(role string) string {
		await(role + ".key")
		b, err := os.ReadFile(dir + "/" + role + ".key")
		must(t, err)
		return string(b)
	}
	var ring [agent.Buckets]uint32
	for i := range ring {
		ring[i] = firstMark
	}

	switch role {
	case "gateway":
		hostIPv6(t)
		seen, _ := world(t)
		cniMasquerade(t)
		// A pod on the gateway's node: tunneled traffic must never reach it.
		var fromTunnel <-chan string
		inNS(t, pod6(t), func() error {
			var err error
			fromTunnel, err = listenUDP(t, netip.MustParseAddr(pod6IP))
			return err
		})
		// Nor a steered IPv4 pod, whose address the gateway's table throws
		// to the main one (applyRoutes).
		var fromTunnel4 <-chan string
		inNS(t, pod(t), func() error {
			var err error
			fromTunnel4, err = listenUDP(t, netip.MustParseAddr(podIP))
			return err
		})
		dp, err := New(cfg, testr.New(t))
		must(t, err)
		t.Cleanup(func() { _ = dp.Teardown() })
		want := desired64(node)
		want.Nodes = []netip.Addr{gateway, source}
		want.Steers = []agent.Steer{{Name: "cluster/pod", Pool: poolName, Sources: []netip.Addr{netip.MustParseAddr(podIP)}}}
		want.Rings = map[string][agent.Buckets]uint32{poolName: ring}
		want.TunnelPorts = published(source)
		publish("gateway", dp)
		if encrypted {
			want.Gateway.WireGuard = true
			want.Gateway.Peers = map[netip.Addr]string{source: keyOf("source")}
		}
		if wgNext {
			// A flow to the next port from before its redirect: netfilter
			// would never translate it, so the first apply removes it.
			early, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(node.AsSlice()), Port: int(cfg.NextWireGuardPort)})
			must(t, err)
			_, _ = early.Write([]byte("early"))
			_ = early.Close()
			// A flow to the same port on another host is not the redirect's
			// and must survive.
			passing, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(source.AsSlice()), Port: int(cfg.NextWireGuardPort)})
			must(t, err)
			_, _ = passing.Write([]byte("passing"))
			_ = passing.Close()
		}
		st, err := dp.Apply(want)
		must(t, err)
		if wgNext {
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
			must(t, err)
			local := unredirected{port: cfg.NextWireGuardPort, local: map[netip.Addr]bool{node: true}}
			kept := false
			for _, f := range flows {
				if local.MatchConntrackFlow(f) {
					t.Fatalf("a flow to the next WireGuard port from before its redirect survived the apply: %s", f)
				}
				if f.Forward.DstIP.Equal(net.IP(source.AsSlice())) && f.Forward.DstPort == cfg.NextWireGuardPort {
					kept = true
				}
			}
			if !kept {
				t.Fatal("flushing flows to the next WireGuard port also removed one to another host")
			}
			// A restarted agent finds the WireGuard device up, but publishes
			// the next port only once it has applied the redirect itself.
			again, err := New(cfg, testr.New(t))
			must(t, err)
			if got := again.ListenPorts(); slices.Contains(got, cfg.NextWireGuardPort) {
				t.Fatalf("an agent that has not applied yet publishes ports %v, with the next WireGuard port", got)
			}
		}
		if !st.Serving {
			t.Fatalf("not serving: %s", st.Reason)
		}
		// Every node receives on both tunnel ports during the move.
		for name, port := range map[string]uint16{TunnelLink: cfg.TunnelPort, NextTunnelLink: cfg.NextTunnelPort} {
			l, err := netlink.LinkByName(name)
			must(t, err)
			if g, ok := l.(*netlink.Geneve); !ok || g.Dport != port || !g.FlowBased || l.Attrs().OperState == netlink.OperDown {
				t.Fatalf("%s is %+v; want an up, flow-based GENEVE device on port %d", name, l, port)
			}
		}
		wantPorts := []uint16{6081, 6181}
		if encrypted {
			// It takes WireGuard on both its ports.
			wantPorts = []uint16{6081, 6181, 51871, 51881}
		}
		if got := dp.ListenPorts(); !slices.Equal(got, wantPorts) {
			t.Fatalf("the gateway publishes ports %v; want %v", got, wantPorts)
		}
		if encrypted {
			got, err := wireGuardPeerAddrs(WireGuardLink)
			must(t, err)
			wantPeers := []netip.Prefix{netip.PrefixFrom(source, 32), netip.PrefixFrom(cfg.NodeAddr6(source), 128)}
			if !slices.Equal(got, wantPeers) {
				t.Fatalf("%s peers may send from %v; want only the source node's addresses %v", WireGuardLink, got, wantPeers)
			}
		}
		// The state sync port, as a gateway of a pool with stateSync has it
		// open on its node address: only nodes themselves may reach it.
		syncLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", netip.AddrPortFrom(node, cfg.StateSyncPort).String())
		must(t, err)
		t.Cleanup(func() { _ = syncLn.Close() })
		syncConns := make(chan string, 8)
		go func() {
			for {
				c, err := syncLn.Accept()
				if err != nil {
					return
				}
				syncConns <- c.RemoteAddr().String()
				_ = c.Close()
			}
		}()
		signal("gateway-ready")
		if encrypted {
			// Into the source node's WireGuard device, to an address local
			// to the node and then to one it forwards: a gateway may only
			// answer the node's flows, never start one.
			for _, step := range []string{"reverse-local", "reverse-forward"} {
				await(step + "-ready")
				tunnelSend(t, netip.MustParseAddr("2001:db8:1::1"), cfg.NodeAddr6(source), WireGuardLink, netip.Addr{}, step)
				signal(step + "-sent")
			}
		}
		await("source-done")
		throughNext("gateway")
		if encrypted {
			// The source's WireGuard came to the port it was told to use,
			// redirected to the device, and to no other.
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
			must(t, err)
			ports := map[uint16]int{}
			for _, f := range flows {
				if f.Forward.Protocol == unix.IPPROTO_UDP && f.Forward.SrcIP.Equal(net.IP(source.AsSlice())) &&
					(f.Forward.DstPort == cfg.WireGuardPort || f.Forward.DstPort == cfg.NextWireGuardPort) {
					ports[f.Forward.DstPort]++
					if f.Reverse.SrcPort != cfg.WireGuardPort {
						t.Errorf("WireGuard to port %d was answered from port %d; want the device's %d", f.Forward.DstPort, f.Reverse.SrcPort, cfg.WireGuardPort)
					}
				}
			}
			if len(ports) != 1 || ports[wantWireGuardPort] == 0 {
				t.Errorf("the source's WireGuard flows went to ports %v; want only %d", ports, wantWireGuardPort)
			}
		}
		if got, ok := heard(fromTunnel); ok {
			t.Fatalf("tunneled IPv6 reached a pod on the gateway's node: %s", got)
		}
		if got, ok := heard(fromTunnel4); ok {
			t.Fatalf("tunneled IPv4 reached a steered pod on the gateway's node: %s", got)
		}
		await("outsider-done")
		select {
		case from := <-syncConns:
			t.Errorf("a pod behind a node reached the gateway's state sync port as %s", from)
		default:
		}
		// The source node sent a NAT64 packet with an inner source that is
		// no node's NAT64 address: dropped as it came out of the tunnel, so
		// no flow from it was ever confirmed here.
		forged := cfg.NodeAddr6(netip.MustParseAddr("198.51.100.99"))
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V6)
		must(t, err)
		for _, f := range flows {
			if f.Forward.SrcIP.Equal(net.IP(forged.AsSlice())) {
				t.Fatalf("a forged NAT64 source from a cluster node got through the tunnel: %s", f)
			}
		}
		for {
			select {
			case got := <-seen:
				if strings.HasSuffix(got, " outsider") || strings.HasSuffix(got, " outsider6") {
					t.Fatalf("a packet from outside the cluster left through the slot: %s", got)
				}
				if strings.HasSuffix(got, " masqueraded") {
					t.Fatalf("a pod behind a node that gives it the node's address tunneled its own packet out through the slot: %s", got)
				}
				continue
			default:
			}
			break
		}

	case "source":
		hostIPv6(t)
		p := pod(t)
		p6 := pod6(t)
		vpcCNIMarks(t)
		dp, err := New(cfg, testr.New(t))
		must(t, err)
		t.Cleanup(func() { _ = dp.Teardown() })
		want := desired64(node)
		want.Nodes = []netip.Addr{gateway, source}
		want.TunnelPorts = published(gateway)
		want.Gateways = map[uint32]netip.Addr{firstMark: gateway}
		want.Rings = map[string][agent.Buckets]uint32{poolName: ring}
		want.Gateway = nil
		publish("source", dp)
		await("gateway-ready")
		if encrypted {
			want.WireGuard = map[uint32]string{firstMark: keyOf("gateway")}
		}
		_, err = dp.Apply(want)
		must(t, err)
		defer signal("source-done")
		// Deferred, so it runs after every exchange, before source-done.
		defer throughNext("source")
		if os.Getenv("NATTERJACK_TUNNEL_HOLD") != "" {
			defer time.Sleep(30 * time.Second)
		}
		if got := echo(t, nil); got != slotIP {
			t.Errorf("node traffic left from %q, want %s\n%s", got, slotIP, nftDump())
		}
		var fromPod string
		inNS(t, p, func() error { fromPod = echo(t, nil); return nil })
		if fromPod != slotIP {
			t.Errorf("pod traffic left from %q, want %s", fromPod, slotIP)
		}
		// A workload behind this node whose traffic to other nodes the CNI
		// gives the node's address: it may neither tunnel to the gateway
		// itself nor reach the gateway's state sync port.
		masqueradedWorkload(t, cfg, gateway, source)
		if !probeOnce(t, cfg, firstMark) {
			t.Errorf("the gateway did not answer a probe through the tunnel\n%s", nftDump())
		}
		// NAT64 through the tunnel: an IPv6 pod and the node itself.
		var fromPod6 string
		inNS(t, p6, func() error { fromPod6 = echo6(t, nil, synth64(internet), "pod6"); return nil })
		if fromPod6 != slotIP {
			t.Errorf("IPv6 pod traffic through NAT64 left from %q, want %s\n%s", fromPod6, slotIP, nftDump())
		}
		if got := echo6(t, nil, synth64(internet), "node6"); got != slotIP {
			t.Errorf("the node's IPv6 traffic through NAT64 left from %q, want %s", got, slotIP)
		}
		// A cluster node forging its inner NAT64 source: the gateway must
		// refuse it although the tunnel's outer source is a node. Nothing is
		// steered meanwhile, or steering would give the packet this node's
		// own NAT64 address.
		if !encrypted {
			quiet := *want
			quiet.Steers = nil
			_, err = dp.Apply(&quiet)
			must(t, err)
			forged := cfg.NodeAddr6(netip.MustParseAddr("198.51.100.99"))
			dummy, err := netlink.LinkByName("vpcv6")
			must(t, err)
			fa := ipnet(forged.String() + "/128")
			fa.Flags = unix.IFA_F_NODAD
			must(t, netlink.AddrAdd(dummy, fa))
			// Through the device the node uses, so the next tunnel port is
			// attacked in its stage.
			tun, err := netlink.LinkByName(sendLink)
			must(t, err)
			must(t, netlink.RouteAdd(&netlink.Route{Table: 98, Dst: hostPrefix6(netip.MustParseAddr(synth64(internet))), LinkIndex: tun.Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: gateway}}))
			rule := netlink.NewRule()
			rule.Src, rule.Table, rule.Priority, rule.Family = hostPrefix6(forged), 98, 10, unix.AF_INET6
			must(t, netlink.RuleAdd(rule))
			if got := echo6From(t, forged, synth64(internet)); !strings.HasPrefix(got, "no reply") {
				t.Errorf("a forged inner NAT64 source got a reply through the gateway: %q", got)
			}
			_ = netlink.RuleDel(rule)
			_, err = dp.Apply(want)
			must(t, err)
		}
		// From this node's own NAT64 address, which the gateway accepts,
		// to a pod on the gateway's node: the tunnel leads only into the
		// gateway's namespace. Over the pool's tunnel, and, for an
		// encrypted pool, over plain GENEVE too.
		self := cfg.NodeAddr6(source)
		local6(t, "vpcv6", self, func() {
			if encrypted {
				tunnelSend(t, self, netip.MustParseAddr(pod6IP), dp.wireGuardName(firstMark), netip.Addr{}, "wireguard6-pod")
				tunnelSend(t, self, netip.MustParseAddr(pod6IP), TunnelLink, gateway, "geneve6-pod")
			} else {
				tunnelSend(t, self, netip.MustParseAddr(pod6IP), sendLink, gateway, "geneve6-pod")
			}
		})
		// And from this node's address, which the gateway accepts, to a
		// steered IPv4 pod on the gateway's node.
		if encrypted {
			tunnelSend(t, source, netip.MustParseAddr(podIP), dp.wireGuardName(firstMark), netip.Addr{}, "wireguard4-pod")
			tunnelSend(t, source, netip.MustParseAddr(podIP), TunnelLink, gateway, "geneve4-pod")
		} else {
			tunnelSend(t, source, netip.MustParseAddr(podIP), sendLink, gateway, "geneve4-pod")
		}
		if encrypted {
			var got <-chan string
			local6(t, "vpcv6", self, func() {
				var err error
				got, err = listenUDP(t, self)
				must(t, err)
				signal("reverse-local-ready")
				await("reverse-local-sent")
				if from, ok := heard(got); ok {
					t.Errorf("the gateway started a flow to this node through WireGuard: %s", from)
				}
			})
			vpod, err := netlink.LinkByName("vpod6")
			must(t, err)
			via := &netlink.Route{Dst: hostPrefix6(self), LinkIndex: vpod.Attrs().Index, Gw: net.ParseIP(pod6IP)}
			must(t, netlink.RouteAdd(via))
			inNS(t, p6, func() error {
				eth, err := netlink.LinkByName("eth0")
				if err != nil {
					return err
				}
				a := ipnet(self.String() + "/128")
				a.Flags = unix.IFA_F_NODAD
				if err := netlink.AddrAdd(eth, a); err != nil {
					return err
				}
				got, err = listenUDP(t, self)
				return err
			})
			signal("reverse-forward-ready")
			await("reverse-forward-sent")
			if from, ok := heard(got); ok {
				t.Errorf("the gateway started a flow through this node to a pod: %s", from)
			}
			_ = netlink.RouteDel(via)
		}
		if encrypted {
			// The traffic went through WireGuard...
			hs, err := wireGuardHandshake(dp.wireGuardName(firstMark))
			if err != nil || hs.IsZero() {
				t.Errorf("no WireGuard handshake with the gateway (%v)", err)
			}
			// ...to the gateway's port this node was told to use, kept alive
			// there so the gateway never answers from its own port.
			if got, err := wireGuardEndpointPort(dp.wireGuardName(firstMark)); err != nil || got != int(wantWireGuardPort) {
				t.Errorf("WireGuard sends to the gateway on port %d (%v); want %d", got, err, wantWireGuardPort)
			}
			wantKeepalive := time.Duration(0)
			if wgNext {
				wantKeepalive = nextPortKeepalive
			}
			if got, err := wireGuardKeepalive(dp.wireGuardName(firstMark)); err != nil || got != wantKeepalive {
				t.Errorf("WireGuard keepalive to the gateway is %s (%v); want %s", got, err, wantKeepalive)
			}
			// Every reconcile applies the data path again; that must not
			// end the session, or flows wait on a new handshake.
			_, err = dp.Apply(want)
			must(t, err)
			if again, err := wireGuardHandshake(dp.wireGuardName(firstMark)); err != nil || !again.Equal(hs) {
				t.Errorf("applying the same data path again reset the WireGuard session: handshake %s, then %s (%v)", hs, again, err)
			}
			// ...and the gateway refuses the same node over plain GENEVE.
			tun, err := netlink.LinkByName(TunnelLink)
			must(t, err)
			must(t, netlink.RouteReplace(&netlink.Route{
				Table: dp.table(firstMark), Dst: defaultDst(), LinkIndex: tun.Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: gateway},
			}))
			must(t, netlink.RouteReplace(&netlink.Route{
				Table: dp.table(firstMark), Dst: defaultDst6(), LinkIndex: tun.Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: gateway},
			}))
			flushFlows(t)
			if got := echoWith(t, nil, "downgrade"); !strings.HasPrefix(got, "no reply") {
				t.Errorf("a gateway of an encrypted pool took traffic over GENEVE: %q", got)
			}
			if got := echo6(t, nil, synth64(internet), "downgrade6"); !strings.HasPrefix(got, "no reply") {
				t.Errorf("a gateway of an encrypted pool took NAT64 traffic over GENEVE: %q", got)
			}
		}

	case "outsider":
		// Not a cluster node: it builds its own tunnel to the gateway.
		await("gateway-ready")
		defer signal("outsider-done")
		must(t, netlink.LinkAdd(&netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "evil0"}, FlowBased: true, InnerProtoInherit: true, Dport: cfg.TunnelPort}))
		l, err := netlink.LinkByName("evil0")
		must(t, err)
		must(t, netlink.LinkSetUp(l))
		must(t, netlink.RouteAdd(&netlink.Route{
			Dst: hostPrefix(netip.MustParseAddr(internet)), LinkIndex: l.Attrs().Index,
			Encap: &tunnelEncap{ID: VNI, Dst: gateway},
		}))
		if got := echoWith(t, nil, "outsider"); !strings.HasPrefix(got, "no reply") {
			t.Fatalf("a host outside the cluster used the gateway: %q", got)
		}
		// Nor does the gateway answer its probes.
		must(t, netlink.RouteAdd(&netlink.Route{
			Dst: hostPrefix(cfg.GatewayAddr()), LinkIndex: l.Attrs().Index,
			Encap: &tunnelEncap{ID: VNI, Dst: gateway},
		}))
		if probeOnce(t, cfg, 0) {
			t.Fatal("the gateway answered a probe from outside the cluster")
		}
		// NAT64 through its own tunnel, with its own address and with the
		// source node's NAT64 address forged inside.
		hostIPv6(t)
		must(t, netlink.RouteAdd(&netlink.Route{Dst: hostPrefix6(netip.MustParseAddr(synth64(internet))), LinkIndex: l.Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: gateway}}))
		if got := echo6(t, nil, synth64(internet), "outsider6"); !strings.HasPrefix(got, "no reply") {
			t.Fatalf("a host outside the cluster used the gateway's NAT64: %q", got)
		}
		forged := ipnet(cfg.NodeAddr6(source).String() + "/128")
		forged.Flags = unix.IFA_F_NODAD
		must(t, netlink.AddrAdd(l, forged))
		c, err := net.DialUDP("udp6", &net.UDPAddr{IP: net.IP(cfg.NodeAddr6(source).AsSlice())}, &net.UDPAddr{IP: net.ParseIP(synth64(internet)), Port: echoPort})
		must(t, err)
		_, _ = c.Write([]byte("outsider6"))
		_ = c.Close()
		if encrypted {
			outsiderWireGuard(t, cfg, gateway, keyOf("gateway"))
		}
	default:
		t.Fatalf("unknown role %q", role)
	}
}

// masqueradedWorkload plays a pod on this node whose traffic to other
// nodes the CNI translates to the node's address, as kindnet does: it
// builds its own GENEVE tunnel to the gateway, with this node's address
// inside, and tries the gateway's state sync port. The gateway reports
// what got through (payload "masqueraded", and its state sync listener).
func masqueradedWorkload(t *testing.T, cfg Config, gateway, source netip.Addr) {
	t.Helper()
	const hostSide, podSide = "10.245.0.1", "10.245.0.5"
	w := newNS(t)
	must(t, netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "vwl"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(w),
	}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("vwl"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	host, err := netlink.LinkByName("vwl")
	must(t, err)
	must(t, netlink.AddrAdd(host, ipnet(hostSide+"/24")))
	must(t, netlink.LinkSetUp(host))
	// The CNI's translation, for this pod alone, so the node's own traffic
	// in the rest of the test is unchanged.
	cmd := exec.CommandContext(t.Context(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader("table ip workload {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr " + podSide + " masquerade\n\t}\n}\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	// t.Context is done by cleanup time.
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "nft", "delete", "table", "ip", "workload").Run()
	})
	inNS(t, w, func() error {
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(eth, ipnet(podSide+"/24")); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst(), Gw: net.ParseIP(hostSide)}); err != nil {
			return err
		}
		if err := netlink.LinkAdd(&netlink.Geneve{LinkAttrs: netlink.LinkAttrs{Name: "evil0"}, FlowBased: true, InnerProtoInherit: true, Dport: cfg.TunnelPort}); err != nil {
			return err
		}
		evil, err := netlink.LinkByName("evil0")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(evil); err != nil {
			return err
		}
		// The node's own address inside the tunnel, as a node's tunneled
		// flows carry it.
		if err := netlink.AddrAdd(evil, ipnet(source.String()+"/32")); err != nil {
			return err
		}
		// With a TTL, unlike a node's own tunnel routes: the node forwards
		// this pod's packets, and would drop them at a TTL of 0.
		if out, err := exec.CommandContext(t.Context(), "ip", "route", "add", internet+"/32", "src", source.String(), "dev", "evil0",
			"encap", "ip", "id", strconv.Itoa(VNI), "dst", gateway.String(), "ttl", "64").CombinedOutput(); err != nil {
			return fmt.Errorf("ip route: %w: %s", err, out)
		}
		for range 3 {
			c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IP(source.AsSlice())}, &net.UDPAddr{IP: net.ParseIP(internet), Port: echoPort})
			if err != nil {
				return err
			}
			_, _ = c.Write([]byte("masqueraded"))
			_ = c.Close()
			time.Sleep(100 * time.Millisecond)
		}
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(podSide)}}
		if c, err := d.DialContext(t.Context(), "tcp4", netip.AddrPortFrom(gateway, cfg.StateSyncPort).String()); err == nil {
			_ = c.Close()
			t.Errorf("a pod behind this node reached the gateway's state sync port")
		}
		return nil
	})
}

// cniMasquerade translates, as kindnet does and as the AWS VPC CNI does for
// addresses outside the VPC, every flow to a destination not on this host
// to the address of the device it leaves by.
func cniMasquerade(t *testing.T) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`table ip cni {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		fib daddr type != local masquerade
	}
}
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install the CNI's masquerade: %v: %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "nft", "delete", "table", "ip", "cni").Run()
	})
}

// vpcCNIMarks installs what the AWS VPC CNI adds for pods: outbound pod
// connections get connection mark 0x80, restored onto every packet, and a
// policy routing rule at 1024 sends packets marked 0x80 to the main table.
// An agent whose rules sort after that one never steers pod traffic: it
// follows the node's default route instead.
func vpcCNIMarks(t *testing.T) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`table ip vpccni {
	chain mangle {
		type filter hook prerouting priority mangle; policy accept;
		iifname "vpod" ct mark & 0x80 == 0x80 meta mark set meta mark | 0x80
	}
	chain nat {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "vpod" ip daddr != 10.0.0.0/8 ct mark set ct mark | 0x80
		ct mark & 0x80 == 0x80 meta mark set meta mark | 0x80
	}
}
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install the VPC CNI's marks: %v: %s", err, out)
	}
	rule := netlink.NewRule()
	mask := uint32(0x80)
	rule.Priority, rule.Table, rule.Mark, rule.Mask, rule.Family = 1024, unix.RT_TABLE_MAIN, 0x80, &mask, unix.AF_INET
	must(t, netlink.RuleAdd(rule))
	t.Cleanup(func() {
		_ = netlink.RuleDel(rule)
		_ = exec.CommandContext(context.Background(), "nft", "delete", "table", "ip", "vpccni").Run()
	})
}

// wireGuardPeerAddrs are the addresses the peers of a WireGuard device may
// send from.
func wireGuardPeerAddrs(name string) ([]netip.Prefix, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range dev.Peers {
		for _, a := range p.AllowedIPs {
			ip, _ := netip.AddrFromSlice(a.IP)
			ones, _ := a.Mask.Size()
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
		}
	}
	return out, nil
}

// wireGuardHandshake is when a device's only peer last completed a
// handshake.
// wireGuardEndpointPort is the port the one peer of device name is sent to.
func wireGuardEndpointPort(name string) (int, error) {
	c, err := wgctrl.New()
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return 0, err
	}
	if len(dev.Peers) != 1 || dev.Peers[0].Endpoint == nil {
		return 0, fmt.Errorf("%s has %d peers, or no endpoint", name, len(dev.Peers))
	}
	return dev.Peers[0].Endpoint.Port, nil
}

// wireGuardKeepalive is the persistent keepalive of device name's one peer.
func wireGuardKeepalive(name string) (time.Duration, error) {
	c, err := wgctrl.New()
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return 0, err
	}
	if len(dev.Peers) != 1 {
		return 0, fmt.Errorf("%s has %d peers", name, len(dev.Peers))
	}
	return dev.Peers[0].PersistentKeepaliveInterval, nil
}

func wireGuardHandshake(name string) (time.Time, error) {
	c, err := wgctrl.New()
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return time.Time{}, err
	}
	if len(dev.Peers) != 1 {
		return time.Time{}, fmt.Errorf("%s has %d peers", name, len(dev.Peers))
	}
	return dev.Peers[0].LastHandshakeTime, nil
}

// flushFlows forgets the node's flows, so the next packet is routed afresh.
func flushFlows(t *testing.T) {
	t.Helper()
	if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, anyMark{^uint32(0)}); err != nil {
		t.Fatal(err)
	}
}

// outsiderWireGuard brings its own key to an encrypted gateway: it knows the
// gateway's public key, as anyone who can read pods does, but is not a peer.
func outsiderWireGuard(t *testing.T, cfg Config, gateway netip.Addr, gatewayKey string) {
	t.Helper()
	must(t, netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "evilwg"}}))
	l, err := netlink.LinkByName("evilwg")
	must(t, err)
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	key, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	pub, err := wgtypes.ParseKey(gatewayKey)
	must(t, err)
	c, err := wgctrl.New()
	must(t, err)
	defer func() { _ = c.Close() }()
	must(t, c.ConfigureDevice("evilwg", wgtypes.Config{PrivateKey: &key, Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, Endpoint: &net.UDPAddr{IP: net.IP(gateway.AsSlice()), Port: int(cfg.WireGuardPort)},
		AllowedIPs: []net.IPNet{*defaultDst()},
	}}}))
	must(t, netlink.AddrAdd(l, ipnet(nodeAddr(t).String()+"/32")))
	must(t, netlink.LinkSetUp(l))
	must(t, netlink.RouteReplace(&netlink.Route{Dst: hostPrefix(netip.MustParseAddr(internet)), LinkIndex: l.Attrs().Index}))
	if got := echoWith(t, nil, "outsider"); !strings.HasPrefix(got, "no reply") {
		t.Fatalf("a host outside the cluster used the gateway over WireGuard: %q", got)
	}
	if hs, err := wireGuardHandshake("evilwg"); err != nil || !hs.IsZero() {
		t.Fatalf("the gateway completed a WireGuard handshake with a key it does not know (%v, %v)", hs, err)
	}
}

// tunnelSend sends one datagram from src, a local address, to dst through
// link, as a peer node would; encap is the GENEVE destination, if any.
func tunnelSend(t *testing.T, src, dst netip.Addr, link string, encap netip.Addr, payload string) {
	t.Helper()
	l, err := netlink.LinkByName(link)
	must(t, err)
	prefix, family, network := hostPrefix6, unix.AF_INET6, "udp6"
	if dst.Is4() {
		prefix, family, network = hostPrefix, unix.AF_INET, "udp4"
	}
	route := &netlink.Route{Table: 97, Dst: prefix(dst), LinkIndex: l.Attrs().Index}
	if encap.IsValid() {
		route.Encap = &tunnelEncap{ID: VNI, Dst: encap}
	}
	must(t, netlink.RouteAdd(route))
	rule := netlink.NewRule()
	rule.Src, rule.Table, rule.Priority, rule.Family = prefix(src), 97, 9, family
	must(t, netlink.RuleAdd(rule))
	defer func() {
		_ = netlink.RuleDel(rule)
		_ = netlink.RouteDel(route)
	}()
	c, err := net.DialUDP(network, &net.UDPAddr{IP: net.IP(src.AsSlice())}, &net.UDPAddr{IP: net.IP(dst.AsSlice()), Port: echoPort})
	must(t, err)
	_, _ = c.Write([]byte(payload))
	_ = c.Close()
}

// local6 holds addr on the device dev while fn runs.
func local6(t *testing.T, dev string, addr netip.Addr, fn func()) {
	t.Helper()
	l, err := netlink.LinkByName(dev)
	must(t, err)
	a := ipnet(addr.String() + "/128")
	a.Flags = unix.IFA_F_NODAD
	must(t, netlink.AddrAdd(l, a))
	defer func() { _ = netlink.AddrDel(l, a) }()
	fn()
}

// listenUDP reports the source and payload of every datagram to addr on
// echoPort, in the network namespace it is called in.
func listenUDP(t *testing.T, addr netip.Addr) (<-chan string, error) {
	t.Helper()
	network := "udp6"
	if addr.Is4() {
		network = "udp4"
	}
	c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.IP(addr.AsSlice()), Port: echoPort})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close() })
	got := make(chan string, 8)
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			got <- from.IP.String() + " " + string(buf[:n])
		}
	}()
	return got, nil
}

// heard reports a datagram a listener received, waiting a moment for one
// still in flight.
func heard(got <-chan string) (string, bool) {
	select {
	case s := <-got:
		return s, true
	case <-time.After(time.Second):
		return "", false
	}
}

// An agent that may not mount on the host (an unprivileged container): it
// serves from the namespace the init container pinned with Prepare, empties
// it when its node stops serving, and serves from it again later.
func TestPreparedGatewayNamespace(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	cfg.StateDir, cfg.HostMounts, cfg.Mode = t.TempDir(), false, ModeNFTables
	seen, _ := world(t)
	node := nodeAddr(t)
	want := desired(node)
	t.Cleanup(func() {
		if g, _ := pinnedGatewayNS(cfg.StateDir); g != nil {
			_ = g.remove()
		}
	})

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	if _, err := dp.Apply(want); err == nil || !strings.Contains(err.Error(), "init container") {
		t.Fatalf("serving with no pinned namespace: %v; want an error naming the init container", err)
	}

	must(t, Prepare(cfg))
	g, err := pinnedGatewayNS(cfg.StateDir)
	must(t, err)
	if g == nil {
		t.Fatal("Prepare pinned no gateway namespace")
	}
	var before unix.Stat_t
	must(t, unix.Fstat(g.Fd(), &before))
	_ = g.Close()
	must(t, Prepare(cfg)) // again: the same namespace stays
	g, err = pinnedGatewayNS(cfg.StateDir)
	must(t, err)
	var after unix.Stat_t
	must(t, unix.Fstat(g.Fd(), &after))
	_ = g.Close()
	if before.Ino != after.Ino {
		t.Fatal("a second Prepare replaced the pinned namespace")
	}

	dp, err = New(cfg, testr.New(t))
	must(t, err)
	if dp.Gateway() != nil {
		t.Fatal("a namespace only Prepare pinned counts as serving")
	}
	serve := func(round string) {
		t.Helper()
		st, err := dp.Apply(want)
		must(t, err)
		if !st.Serving {
			t.Fatalf("%s: not serving: %s", round, st.Reason)
		}
		if got := echo(t, seen); got != slotIP {
			t.Fatalf("%s: node traffic left from %q, want %s", round, got, slotIP)
		}
	}
	serve("first")

	// The slot is detached: the node stops serving, and the namespace is
	// emptied but stays pinned.
	g, err = pinnedGatewayNS(cfg.StateDir)
	must(t, err)
	host, err := netns.Get()
	must(t, err)
	nh, err := netlink.NewHandleAt(g.ns)
	must(t, err)
	slot, err := nh.LinkByName(EgressLink)
	must(t, err)
	must(t, nh.LinkSetNsFd(slot, int(host)))
	nh.Close()
	_ = host.Close()
	stopped := *want
	stopped.Gateway = nil
	_, err = dp.Apply(&stopped)
	must(t, err)
	if dp.Gateway() != nil {
		t.Fatal("still serving with the slot detached")
	}
	nh, err = netlink.NewHandleAt(g.ns)
	must(t, err)
	links, err := nh.LinkList()
	must(t, err)
	for _, l := range links {
		// The loopback and the kernel's fallback tunnel devices (tunl0,
		// gre0, ...) are in every namespace; they have no Ethernet address.
		mac := l.Attrs().HardwareAddr
		if l.Attrs().Flags&net.FlagLoopback == 0 && len(mac) == 6 && !bytes.Equal(mac, make([]byte, 6)) {
			t.Errorf("the emptied namespace still holds %s (%s)", l.Attrs().Name, l.Type())
		}
		if l.Attrs().Name == VethGateway || l.Attrs().Name == XlatLink {
			t.Errorf("the emptied namespace still holds %s", l.Attrs().Name)
		}
	}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := nh.RuleList(family)
		must(t, err)
		for _, r := range rules {
			if p := r.Priority; p != 0 && p != 32766 && p != 32767 {
				t.Errorf("the emptied namespace still has rule %s", r)
			}
		}
	}
	nh.Close()
	c, err := nftables.New(nftables.WithNetNSFd(g.Fd()))
	must(t, err)
	if tables, err := c.ListTables(); err != nil || len(tables) != 0 {
		t.Errorf("the emptied namespace still has nftables tables %v (%v)", tables, err)
	}
	_ = g.Close()
	if ok, err := pinned(nsPath(cfg.StateDir)); err != nil || !ok {
		t.Fatalf("the namespace was unpinned (%v): an unprivileged agent cannot pin it again", err)
	}

	// A restarted agent sees an emptied namespace as not serving, and the
	// node serves again from it.
	dp, err = New(cfg, testr.New(t))
	must(t, err)
	if dp.Gateway() != nil {
		t.Fatal("an emptied namespace counts as serving")
	}
	serve("again")
}
