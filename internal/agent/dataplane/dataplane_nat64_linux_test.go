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
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

const (
	pod6IP      = "fd00:44::5"
	pod6GW      = "fd00:44::1"
	vpcNode6IP  = "fd00:20::5"
	worldLL     = "fe80::a"
	slotLL      = "fe80::ff:fe00:90a" // EUI-64 of slotMAC
	privateNode = "10.0.20.5"
)

var wkp = netip.MustParsePrefix("64:ff9b::/96")

// synth64 is an IPv4 address's NAT64 address in the well-known prefix.
func synth64(v4 string) string { return embed(wkp, netip.MustParseAddr(v4)).String() }

// pod6 builds an IPv6-only pod network namespace routed through the host.
func pod6(t *testing.T) netns.NsHandle {
	t.Helper()
	p := newNS(t)
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "vpod6"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(p)}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("vpod6"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	host, _ := netlink.LinkByName("vpod6")
	must(t, writeSysctl("net/ipv6/conf/vpod6/disable_ipv6", "0"))
	a := ipnet(pod6GW + "/64")
	a.Flags = unix.IFA_F_NODAD
	must(t, netlink.AddrAdd(host, a))
	must(t, netlink.LinkSetUp(host))
	inNS(t, p, func() error {
		if err := writeSysctl("net/ipv6/conf/all/disable_ipv6", "0"); err != nil {
			return err
		}
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		a := ipnet(pod6IP + "/64")
		a.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(eth, a); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst6(), Gw: net.ParseIP(pod6GW)})
	})
	return p
}

// hostIPv6 gives the host IPv6 forwarding and a default IPv6 route, as an
// IPv6 cluster's node has, through a device that leads nowhere.
func hostIPv6(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"net/ipv6/conf/all/disable_ipv6":     "0",
		"net/ipv6/conf/default/disable_ipv6": "0",
		"net/ipv6/conf/all/forwarding":       "1",
	} {
		must(t, writeSysctl(k, v))
	}
	must(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "vpcv6"}}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("vpcv6"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	l, _ := netlink.LinkByName("vpcv6")
	a := ipnet("2001:db8:1::1/64")
	a.Flags = unix.IFA_F_NODAD
	must(t, netlink.AddrAdd(l, a))
	must(t, netlink.LinkSetUp(l))
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: defaultDst6(), Gw: net.ParseIP("2001:db8:1::2")}))
}

// worldIPv6 makes the world's router route IPv6 too: the VPC's IPv6 node
// sends the NAT64 prefix to the slot, as a route table naming the slot ENI
// does, and the router answers on worldLL, as the AWS VPC router answers on
// fe80:ec2::1.
func worldIPv6(t *testing.T, w netns.NsHandle) netns.NsHandle {
	t.Helper()
	v := newNS(t)
	inNS(t, w, func() error {
		for k, val := range map[string]string{
			"net/ipv6/conf/all/disable_ipv6": "0", "net/ipv6/conf/default/disable_ipv6": "0", "net/ipv6/conf/all/forwarding": "1",
		} {
			if err := writeSysctl(k, val); err != nil {
				return err
			}
		}
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "vpc6"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(v)}); err != nil {
			return err
		}
		rtr, err := netlink.LinkByName("rtr0")
		if err != nil {
			return err
		}
		vpc, err := netlink.LinkByName("vpc6")
		if err != nil {
			return err
		}
		for _, step := range []func() error{
			func() error { return writeSysctl("net/ipv6/conf/rtr0/disable_ipv6", "0") },
			func() error {
				a := ipnet(worldLL + "/64")
				a.Flags = unix.IFA_F_NODAD
				return netlink.AddrAdd(rtr, a)
			},
			func() error {
				a := ipnet("fd00:20::1/64")
				a.Flags = unix.IFA_F_NODAD
				return netlink.AddrAdd(vpc, a)
			},
			func() error { return netlink.LinkSetUp(vpc) },
			func() error {
				_, dst, _ := net.ParseCIDR(wkp.String())
				return netlink.RouteAdd(&netlink.Route{Dst: dst, LinkIndex: rtr.Attrs().Index, Gw: net.ParseIP(slotLL)})
			},
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
	inNS(t, v, func() error {
		if err := writeSysctl("net/ipv6/conf/all/disable_ipv6", "0"); err != nil {
			return err
		}
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		a := ipnet(vpcNode6IP + "/64")
		a.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(eth, a); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst6(), Gw: net.ParseIP("fd00:20::1")})
	})
	return v
}

// echo6 sends payload to dst over IPv6 and returns what the internet host
// replied (the source address it saw), or why there was no reply.
func echo6(t *testing.T, seen <-chan string, dst, payload string) string {
	t.Helper()
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "udp6", net.JoinHostPort(dst, strconv.Itoa(echoPort)))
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
	return string(buf[:n])
}

func desired64(node netip.Addr) *agent.Desired {
	want := desired(node)
	want.NAT64 = map[string]netip.Prefix{poolName: wkp}
	want.Steers[0].Sources6 = []netip.Addr{netip.MustParseAddr(pod6IP)}
	g := *want.Gateway
	g.NAT64 = wkp
	g.Router6 = netip.MustParseAddr(worldLL)
	want.Gateway = &g
	return want
}

func TestSingleNodeNAT64(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	hostIPv6(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	seen, w := world(t)
	p := pod6(t)
	node := nodeAddr(t)
	want := desired64(node)

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	for i := range 2 {
		st, err := dp.Apply(want)
		must(t, err)
		if !st.Serving {
			t.Fatalf("apply %d: not serving: %s", i, st.Reason)
		}
	}
	// NAT64 TCP leaving through either GENEVE device has its MSS clamped to
	// the route.
	ruleset := nftDump()
	// The IPv6 table alone: from its header to the next table.
	start := strings.Index(ruleset, "table ip6 ")
	if start < 0 {
		t.Fatalf("no IPv6 table with NAT64 on:\n%s", ruleset)
	}
	ip6 := ruleset[start:]
	if i := strings.Index(ip6[1:], "\ntable "); i >= 0 {
		ip6 = ip6[:i+1]
	}
	for _, dev := range []string{TunnelLink, NextTunnelLink} {
		if !regexp.MustCompile(`(?s)chain mss \{[^}]*oifname "` + dev + `" tcp flags syn[^}]*maxseg size set rt mtu`).MatchString(ip6) {
			t.Errorf("no IPv6 MSS clamp for TCP leaving %s:\n%s", dev, ip6)
		}
	}

	// The slot's link-local address is usable at once: nothing waits on
	// duplicate address detection after a slot moves.
	gwDo(t, dp, func() error {
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_V6)
		if err != nil {
			return err
		}
		ll := 0
		for _, a := range addrs {
			if a.IP.IsLinkLocalUnicast() {
				ll++
				if a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
					t.Errorf("the slot's link-local address %s is tentative or failed detection (flags %#x)", a.IP, a.Flags)
				}
			}
		}
		if ll == 0 {
			t.Error("the slot has no link-local address to reach its router with")
		}
		return nil
	})
	target := synth64(internet)
	var fromPod string
	inNS(t, p, func() error { fromPod = echo6(t, seen, target, "hi"); return nil })
	if fromPod != slotIP {
		t.Fatalf("an IPv6 pod reached the internet through NAT64 from %q, want %s\nhost:\n%s\ngateway namespace:\n%s", fromPod, slotIP, nftDump(), nsDump(t, dp.gw.ns))
	}
	if got := echo6(t, seen, target, "hi"); got != slotIP {
		t.Fatalf("the node's own IPv6 traffic reached the internet from %q, want %s", got, slotIP)
	}
	// IPv4 egress is untouched by NAT64 being on.
	if got := echo(t, seen); got != slotIP {
		t.Fatalf("IPv4 node traffic reached the internet from %q, want %s", got, slotIP)
	}

	// The NAT64 self-test, from the gateway namespace through the
	// translator, sees the slot.
	must(t, agent.SelfTest(t.Context(), agent.NAT64Dialer(dp.DialGateway, wkp), "http://"+internet+"/", netip.MustParseAddr(slotIP)))
	st, err := dp.Apply(want)
	must(t, err)
	if st.NAT64.SixToFour == 0 || st.NAT64.FourToSix == 0 {
		t.Fatalf("translator counters %+v after traffic both ways", st.NAT64)
	}

	// RFC 6052: a NAT64 address embedding a private address is never
	// steered, and never translated even when it reaches the gateway. Each
	// layer is checked where it acts, since the next would hide its absence.
	privateSeen := worldListen(t, w, routerIP)
	flushFlows6(t)
	inNS(t, p, func() error { _ = echo6(t, nil, synth64(routerIP), "private"); return nil })
	if steeredTo(t, cfg, synth64(routerIP)) {
		t.Fatal("a flow to a NAT64 address of a private address was steered")
	}
	// A policy's own IPv6 exclusion keeps its flows home too.
	excl := *want
	excl.Steers = []agent.Steer{want.Steers[0]}
	excl.Steers[0].Excluded = []netip.Prefix{netip.MustParsePrefix(synth64(internet) + "/128")}
	_, err = dp.Apply(&excl)
	must(t, err)
	flushFlows6(t) // only the next flow counts
	inNS(t, p, func() error { _ = echo6(t, nil, target, "excluded"); return nil })
	if steeredTo(t, cfg, target) {
		t.Fatal("a policy's IPv6 exclusion did not keep its flow from being steered")
	}
	_, err = dp.Apply(want)
	must(t, err)
	flushFlows6(t)
	// The gateway's own IPv4 check: a NAT64 packet that reached the
	// translator for a private address (from inside the namespace, past the
	// IPv6 checks) is not sent out.
	gwDo(t, dp, func() error {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "udp6", net.JoinHostPort(synth64(routerIP), strconv.Itoa(echoPort)))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_, err = c.Write([]byte("private"))
		return err
	})
	select {
	case got := <-privateSeen:
		t.Fatalf("a NAT64 packet for a private address left the slot: the router saw %q", got)
	case <-time.After(500 * time.Millisecond):
	}
	// A packet handed to the gateway namespace with a source that is no
	// node's NAT64 address is not translated. Nothing is steered meanwhile:
	// steering would give the packet the node's own NAT64 address.
	unsteered := *want
	unsteered.Steers = nil
	_, err = dp.Apply(&unsteered)
	must(t, err)
	before, err := dp.xlatStats()
	must(t, err)
	forged := netip.MustParseAddr("2001:db8:1::99")
	l, err := netlink.LinkByName("vpcv6")
	must(t, err)
	fa := ipnet(forged.String() + "/128")
	fa.Flags = unix.IFA_F_NODAD
	must(t, netlink.AddrAdd(l, fa))
	veth, err := netlink.LinkByName(VethHost)
	must(t, err)
	inject := &netlink.Route{Dst: hostPrefix6(netip.MustParseAddr(target)), LinkIndex: veth.Attrs().Index, Gw: net.IP(gatewayLL.AsSlice()), Table: 99}
	must(t, netlink.RouteAdd(inject))
	rule := netlink.NewRule()
	rule.Src, rule.Table, rule.Priority, rule.Family = hostPrefix6(forged), 99, 10, unix.AF_INET6
	must(t, netlink.RuleAdd(rule))
	c, err := (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IP(forged.AsSlice())}}).DialContext(t.Context(), "udp6", net.JoinHostPort(target, strconv.Itoa(echoPort)))
	must(t, err)
	_, _ = c.Write([]byte("forged6"))
	_ = c.Close()
	time.Sleep(300 * time.Millisecond)
	_ = netlink.RuleDel(rule)
	_ = netlink.RouteDel(inject)
	after, err := dp.xlatStats()
	must(t, err)
	if after.SixToFour != before.SixToFour {
		t.Fatalf("the gateway translated a packet from %s, which is no node's NAT64 address", forged)
	}
	_, err = dp.Apply(want)
	must(t, err)
	for len(seen) > 0 {
		if got := <-seen; strings.HasSuffix(got, " forged6") {
			t.Fatalf("a packet from a non-node source left the slot: %q", got)
		}
	}

	// The gateway namespace takes nothing from outside over IPv6.
	gwDo(t, dp, func() error {
		for _, k := range []string{"all/accept_ra", "default/accept_ra", "all/autoconf", EgressLink + "/accept_ra", EgressLink + "/autoconf", "all/accept_redirects"} {
			v, err := readSysctl("net/ipv6/conf/" + k)
			if err != nil {
				return err
			}
			if v != "0" {
				t.Errorf("gateway namespace net.ipv6.conf.%s = %s, want 0", k, v)
			}
		}
		return nil
	})

	// A node on the IPv6 route to the slot reaches the internet through it
	// before any agent steers it; a source outside the routed blocks does not.
	v := worldIPv6(t, w)
	routed := *want
	role := *want.Gateway
	role.Routed = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd00:20::/64")}
	routed.Gateway = &role
	_, err = dp.Apply(&routed)
	must(t, err)
	// A router advertisement on the slot's link (the VPC's router, or
	// anything that can send on it) configures nothing in the gateway
	// namespace: no address, no route.
	sendRA(t, w, "2001:db8:77::")
	time.Sleep(500 * time.Millisecond)
	gwDo(t, dp, func() error {
		addrs, err := netlink.AddrList(nil, netlink.FAMILY_V6)
		if err != nil {
			return err
		}
		for _, a := range addrs {
			if strings.HasPrefix(a.IP.String(), "2001:db8:77:") {
				t.Errorf("a router advertisement gave the gateway namespace the address %s", a.IP)
			}
		}
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Protocol == unix.RTPROT_RA || dstString(r.Dst) == "default" || strings.HasPrefix(dstString(r.Dst), "2001:db8:77:") {
				t.Errorf("a router advertisement gave the gateway namespace the route %s via %s", dstString(r.Dst), r.Gw)
			}
		}
		return nil
	})
	var got string
	inNS(t, v, func() error { got = echo6(t, seen, target, "routed"); return nil })
	if got != slotIP {
		t.Fatalf("a node on the IPv6 route to the slot reached the internet from %q, want %s\ngateway namespace:\n%s\nworld:\n%s", got, slotIP, nsDump(t, dp.gw.ns), nsDump(t, w))
	}
	// Routed to a NAT64 address of a private address: never translated.
	xBefore, err := dp.xlatStats()
	must(t, err)
	inNS(t, v, func() error { _ = echo6(t, nil, synth64(routerIP), "routed-private"); return nil })
	xAfter, err := dp.xlatStats()
	must(t, err)
	if xAfter.SixToFour != xBefore.SixToFour {
		t.Fatal("the gateway translated a routed flow to a NAT64 address of a private address")
	}
	role.Routed = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd00:99::/64")}
	_, err = dp.Apply(&routed)
	must(t, err)
	for len(seen) > 0 {
		<-seen
	}
	inNS(t, v, func() error { got = echo6(t, nil, target, "forged"); return nil })
	select {
	case leaked := <-seen:
		t.Fatalf("an IPv6 source outside the routed blocks left through the slot: the internet saw %q", leaked)
	default:
	}

	// Turning NAT64 off takes IPv6 out of the gateway namespace and the
	// host's ip6 table away.
	off := *want
	off.NAT64 = nil
	off.Steers = []agent.Steer{want.Steers[0]}
	g := *want.Gateway
	g.NAT64 = netip.Prefix{}
	off.Gateway = &g
	_, err = dp.Apply(&off)
	must(t, err)
	gwDo(t, dp, func() error {
		if v, _ := readSysctl("net/ipv6/conf/all/disable_ipv6"); v != "1" {
			t.Errorf("IPv6 is still on in the gateway namespace of a pool without NAT64")
		}
		if _, err := netlink.LinkByName(XlatLink); err == nil {
			t.Errorf("%s is still there", XlatLink)
		}
		return nil
	})
	if strings.Contains(nftDump(), "table ip6 "+TableName) {
		t.Errorf("the host's ip6 table is still there without NAT64")
	}
	if rules, _ := netlink.RuleList(netlink.FAMILY_V6); len(ownRules(cfg, rules)) != 0 {
		t.Errorf("IPv6 rules left: %v", ownRules(cfg, rules))
	}
	if got := echo(t, seen); got != slotIP {
		t.Fatalf("IPv4 node traffic after NAT64 went off reached the internet from %q", got)
	}
	if v, _ := readSysctl("net/ipv6/conf/" + TunnelLink + "/disable_ipv6"); v != "1" {
		t.Errorf("%s still carries IPv6 without NAT64", TunnelLink)
	}

	// NAT64 that cannot work here is reported and turned off on this node;
	// IPv4 egress goes on: a pool prefix over the agent's own addresses, and
	// a host without IPv6 forwarding.
	for name, broken := range map[string]func() (*agent.Desired, func()){
		"a prefix over the agent's node prefix": func() (*agent.Desired, func()) {
			bad := *want
			bad.NAT64 = map[string]netip.Prefix{poolName: cfg.NodePrefix6}
			g := *want.Gateway
			g.NAT64 = cfg.NodePrefix6
			bad.Gateway = &g
			return &bad, func() {}
		},
		"IPv6 forwarding off": func() (*agent.Desired, func()) {
			must(t, writeSysctl("net/ipv6/conf/all/forwarding", "0"))
			return want, func() { must(t, writeSysctl("net/ipv6/conf/all/forwarding", "1")) }
		},
	} {
		w, undo := broken()
		st, err := dp.Apply(w)
		undo()
		if err != nil {
			t.Fatalf("%s: Apply failed outright, taking IPv4 down with NAT64: %v", name, err)
		}
		if !st.Serving || st.NAT64Error == "" {
			t.Fatalf("%s: serving %v, NAT64 error %q; want serving with NAT64 reported off", name, st.Serving, st.NAT64Error)
		}
		if got := echo(t, seen); got != slotIP {
			t.Fatalf("%s: IPv4 node traffic reached the internet from %q", name, got)
		}
		gwDo(t, dp, func() error {
			if _, err := netlink.LinkByName(XlatLink); err == nil {
				t.Errorf("%s: %s is still there", name, XlatLink)
			}
			return nil
		})
		st, err = dp.Apply(want)
		must(t, err)
		if st.NAT64Error != "" {
			t.Fatalf("NAT64 still off once %s was put right: %s", name, st.NAT64Error)
		}
	}
	inNS(t, p, func() error { fromPod = echo6(t, seen, target, "back"); return nil })
	if fromPod != slotIP {
		t.Fatalf("NAT64 did not come back: %q", fromPod)
	}

	// Teardown leaves nothing behind in either family once the cloud has
	// detached the slot.
	_, err = dp.Apply(want)
	must(t, err)
	gwDo(t, dp, func() error {
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	must(t, dp.Teardown())
	if dp.Gateway() != nil {
		t.Fatal("teardown kept the gateway namespace after the slot was detached")
	}
	if flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V6); err == nil {
		for _, f := range flows {
			if f.Mark&cfg.MarkMask != 0 {
				t.Fatalf("teardown left a steered NAT64 flow: %s", f)
			}
		}
	}
	if out := nftDump(); strings.Contains(out, TableName) {
		t.Fatalf("tables left after teardown:\n%s", out)
	}
	if rules, _ := netlink.RuleList(netlink.FAMILY_V6); len(ownRules(cfg, rules)) != 0 {
		t.Fatalf("IPv6 rules left after teardown: %v", ownRules(cfg, rules))
	}
}

func ownRules(cfg Config, rules []netlink.Rule) []netlink.Rule {
	var out []netlink.Rule
	for _, r := range rules {
		if r.Priority >= cfg.RulePriority && r.Priority <= cfg.RulePriority+2 {
			out = append(out, r)
		}
	}
	return out
}

// TestGatewayConntrackTimeouts checks a gateway's conntrack timeouts: the
// kernel's defaults unless set, whatever the host has (kube-proxy shortens
// the host's TCP timeout to a day), the configured ones when set, and the
// defaults again when the setting goes.
func TestGatewayConntrackTimeouts(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	const tcp = "net/netfilter/nf_conntrack_tcp_timeout_established"
	hostWas, err := readSysctl(tcp)
	must(t, err)
	must(t, writeSysctl(tcp, "86400"))
	t.Cleanup(func() { _ = writeSysctl(tcp, hostWas) })
	defaults, err := conntrackDefaults()
	must(t, err)
	if defaults["nf_conntrack_tcp_timeout_established"] == "86400" || defaults["nf_conntrack_tcp_timeout_established"] == "" {
		t.Fatalf("defaults read %v; want the kernel's, not the host's 86400", defaults)
	}

	_, _ = world(t)
	node := nodeAddr(t)
	// One state directory: each step is the agent restarting with new
	// settings, on the same gateway namespace.
	state := t.TempDir()
	var last *Dataplane
	t.Cleanup(func() {
		if last != nil {
			gwDo(t, last, func() error {
				if l, err := netlink.LinkByName(EgressLink); err == nil {
					return netlink.LinkDel(l)
				}
				return nil
			})
			_ = last.Teardown()
		}
	})
	gatewayTimeout := func(cfg Config) string {
		t.Helper()
		cfg.StateDir = state
		dp, err := New(cfg, testr.New(t))
		must(t, err)
		last = dp
		st, err := dp.Apply(desired(node))
		must(t, err)
		if !st.Serving {
			t.Fatalf("not serving: %s", st.Reason)
		}
		var v string
		gwDo(t, dp, func() error { v, err = readSysctl(tcp); return err })
		return v
	}
	cfg := DefaultConfig()
	if got := gatewayTimeout(cfg); got != defaults["nf_conntrack_tcp_timeout_established"] {
		t.Fatalf("gateway TCP timeout %s with none set, want the kernel's %s (the host has 86400)", got, defaults["nf_conntrack_tcp_timeout_established"])
	}
	cfg.Conntrack.TCPEstablished = 2 * time.Hour
	if got := gatewayTimeout(cfg); got != "7200" {
		t.Fatalf("gateway TCP timeout %s, want the configured 7200", got)
	}
	cfg.Conntrack.TCPEstablished = 0
	if got := gatewayTimeout(cfg); got != defaults["nf_conntrack_tcp_timeout_established"] {
		t.Fatalf("gateway TCP timeout %s after the setting went, want the kernel's %s back", got, defaults["nf_conntrack_tcp_timeout_established"])
	}
}

// worldListen reports, from the world's router, the source of every
// datagram that reaches addr on echoPort.
func worldListen(t *testing.T, w netns.NsHandle, addr string) <-chan string {
	t.Helper()
	got := make(chan string, 8)
	var c *net.UDPConn
	inNS(t, w, func() error {
		var err error
		c, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(addr), Port: echoPort})
		return err
	})
	t.Cleanup(func() { _ = c.Close() })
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
	return got
}

// steeredTo reports whether any flow to dst carries a steering mark.
func steeredTo(t *testing.T, cfg Config, dst string) bool {
	t.Helper()
	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V6)
	must(t, err)
	for _, f := range flows {
		if f.Forward.DstIP.Equal(net.ParseIP(dst)) && f.Mark&cfg.MarkMask != 0 {
			return true
		}
	}
	return false
}

// flushFlows6 drops the host's IPv6 flows, so the next packet of each is
// steered afresh.
func flushFlows6(t *testing.T) {
	t.Helper()
	must(t, netlink.ConntrackTableFlush(netlink.ConntrackTable))
}

// sendRA sends a router advertisement for prefix/64, with a default route,
// from the world's router onto the slot's link.
func sendRA(t *testing.T, w netns.NsHandle, prefix string) {
	t.Helper()
	inNS(t, w, func() error {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		rtr, err := netlink.LinkByName("rtr0")
		if err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, rtr.Attrs().Index); err != nil {
			return err
		}
		// Type 134, code 0, checksum (the kernel's), hop limit 64, no flags,
		// router lifetime 1800 s, reachable and retransmit times 0; then a
		// prefix information option: on-link and autonomous, lifetimes of
		// an hour.
		ra := []byte{
			134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
			3, 4, 64, 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0,
		}
		p := netip.MustParseAddr(prefix).As16()
		ra = append(ra, p[:]...)
		all := &unix.SockaddrInet6{Addr: netip.MustParseAddr("ff02::1").As16(), ZoneId: uint32(rtr.Attrs().Index)} //nolint:gosec // interface indexes are positive
		return unix.Sendto(fd, ra, 0, all)
	})
}

// echo6From is echo6 from a given local address.
func echo6From(t *testing.T, src netip.Addr, dst string) string {
	t.Helper()
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.UDPAddr{IP: net.IP(src.AsSlice())}}
	c, err := d.DialContext(t.Context(), "udp6", net.JoinHostPort(dst, strconv.Itoa(echoPort)))
	if err != nil {
		return "dial: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("forged6")); err != nil {
		return "write: " + err.Error()
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		return "no reply: " + err.Error()
	}
	return string(buf[:n])
}
