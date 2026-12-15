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
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// The fixed link-local addresses of the veth between the host and the
// gateway namespace, for NAT64 flows crossing it.
var (
	hostLL    = netip.MustParseAddr("fe80::1")
	gatewayLL = netip.MustParseAddr("fe80::2")
)

// ipv6Available reports whether the kernel has IPv6 at all.
func ipv6Available() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return !errors.Is(err, fs.ErrNotExist)
}

// checkNAT64 reports why NAT64 cannot work on this node as want asks:
// a pool prefix that collides with the agent's own NAT64 addresses, or a
// host that would drop the flows.
func (d *Dataplane) checkNAT64(want *agent.Desired) error {
	pools := make([]string, 0, len(want.NAT64))
	for pool := range want.NAT64 {
		pools = append(pools, pool)
	}
	slices.Sort(pools)
	for _, pool := range pools {
		if err := d.cfg.NAT64Conflict(want.NAT64[pool]); err != nil {
			return fmt.Errorf("EgressPool %s: %w", pool, err)
		}
	}
	return checkHost6(want)
}

// withoutNAT64 takes NAT64 out of want: no pool translates on this node.
func withoutNAT64(want *agent.Desired) {
	want.NAT64 = nil
	if want.Gateway != nil {
		g := *want.Gateway
		g.NAT64 = netip.Prefix{}
		want.Gateway = &g
	}
}

// checkHost6 refuses NAT64 on a host that would drop it: IPv6 flows are
// forwarded between the pods, the tunnel and the gateway namespace, which
// the kernel does only with IPv6 forwarding on (IPv6 clusters have it on).
func checkHost6(want *agent.Desired) error {
	steers6 := false
	for _, st := range want.Steers {
		if _, ok := want.NAT64[st.Pool]; ok && len(st.Sources6) > 0 {
			steers6 = true
		}
	}
	if !steers6 && (want.Gateway == nil || !want.Gateway.NAT64.IsValid()) {
		return nil
	}
	if !ipv6Available() {
		return errors.New("a pool translates NAT64, but this kernel has no IPv6")
	}
	if v, err := readSysctl("net/ipv6/conf/all/forwarding"); err != nil || v != "1" {
		return errors.New("net.ipv6.conf.all.forwarding must be 1 for NAT64; IPv6 clusters set it on every node")
	}
	return nil
}

// nat64 reports whether this node takes part in NAT64: some pool translates.
func nat64(want *agent.Desired) bool { return len(want.NAT64) > 0 }

// gatewayNAT64 is the serving gateway's NAT64 prefix, or invalid.
func gatewayNAT64(want *agent.Desired, serving bool) netip.Prefix {
	if !serving || want.Gateway == nil {
		return netip.Prefix{}
	}
	return want.Gateway.NAT64
}

// tunnelDevs names the node's tunnel devices.
func tunnelDevs(tun tunnels) []string {
	devs := []string{tun.geneve.Attrs().Name}
	// nj1 whether or not it sends: it receives, and without NAT64 IPv6 must be
	// off on it too.
	if tun.nextDev != nil {
		devs = append(devs, tun.nextDev.Attrs().Name)
	}
	for _, l := range tun.wireGuard {
		devs = append(devs, l.Attrs().Name)
	}
	if tun.gateway != nil {
		devs = append(devs, tun.gateway.Attrs().Name)
	}
	return devs
}

func defaultDst6() *net.IPNet { return &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)} }

func hostPrefix6(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(128, 128)}
}

// enableIPv6 lets an interface of the agent's carry IPv6, with nothing
// configured on it from outside: no router advertisements, no
// autoconfiguration, no redirects.
func enableIPv6(dev string) error {
	for k, v := range map[string]string{
		"disable_ipv6":     "0",
		"accept_ra":        "0",
		"autoconf":         "0",
		"accept_redirects": "0",
	} {
		if err := writeSysctl("net/ipv6/conf/"+dev+"/"+k, v); err != nil {
			return err
		}
	}
	return nil
}

// applyRoutes6 is applyRoutes for NAT64 flows: one IPv6 table per gateway
// mark, the fwmark rules that select them and, on a gateway that
// translates, the tunnel to namespace tables. Without NAT64 it removes them.
func (d *Dataplane) applyRoutes6(want *agent.Desired, tun tunnels, serving bool) error {
	if !nat64(want) {
		if !ipv6Available() {
			return nil
		}
		// Without NAT64 nothing IPv6 belongs in the tunnels: a node must not
		// be able to send IPv6 through another and out of its interfaces.
		for _, dev := range tunnelDevs(tun) {
			if err := writeSysctl("net/ipv6/conf/"+dev+"/disable_ipv6", "1"); err != nil {
				return err
			}
		}
		if err := d.pruneRoutes(netlink.FAMILY_V6, nil); err != nil {
			return err
		}
		return d.syncRules(netlink.FAMILY_V6, nil)
	}
	if !ipv6Available() {
		return errors.New("a pool translates NAT64, but this kernel has no IPv6")
	}
	devs := tunnelDevs(tun)
	prefix := gatewayNAT64(want, serving)
	veth := 0
	if serving {
		l, err := netlink.LinkByName(VethHost)
		if err != nil {
			return fmt.Errorf("find %s: %w", VethHost, err)
		}
		veth = l.Attrs().Index
	}
	for _, dev := range devs {
		if err := enableIPv6(dev); err != nil {
			return err
		}
	}

	routes := map[int][]netlink.Route{}
	var rules []netlink.Rule
	gw := net.IP(gatewayLL.AsSlice())
	follow := newFollowRoutes(want)
	for m := range want.Gateways {
		t := d.table(m)
		to, ip, ok := follow.target(want, m)
		r := netlink.Route{}
		if ok {
			r = netlink.Route{Table: t, Dst: defaultDst6(), LinkIndex: d.geneveTo(tun, want, ip).Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: ip}}
		}
		if _, encrypted := want.WireGuard[to]; ok && encrypted && ip != want.NodeIP {
			r = netlink.Route{}
			if l, ok := tun.wireGuard[to]; ok {
				r = netlink.Route{Table: t, Dst: defaultDst6(), LinkIndex: l.Attrs().Index}
			}
		}
		if ok && ip == want.NodeIP {
			// This node's own gateway: straight into its namespace, when it
			// serves and translates.
			r = netlink.Route{}
			if prefix.IsValid() {
				r = netlink.Route{Table: t, Dst: defaultDst6(), LinkIndex: veth, Gw: gw}
			}
		}
		switch {
		case r.Table != 0:
			routes[t] = append(routes[t], r)
		case follow.armed[m]:
			// As for IPv4 (applyRoutes): an armed mark never falls through.
			routes[t] = append(routes[t], netlink.Route{Table: t, Dst: defaultDst6(), Type: unix.RTN_BLACKHOLE})
		}
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Mark, rule.Family = d.cfg.RulePriority+2, t, m, unix.AF_INET6
		mask := d.cfg.MarkMask
		rule.Mask = &mask
		rules = append(rules, *rule)
	}
	if prefix.IsValid() {
		// Only the NAT64 prefix goes into the namespace; nothing else that
		// arrives through the tunnel has a route there.
		routes[d.tgw()] = []netlink.Route{{Table: d.tgw(), Dst: ipNet(prefix), LinkIndex: veth, Gw: gw}}
		in := d.cfg.GeneveLinks()
		if want.Gateway.WireGuard {
			in = []string{WireGuardLink}
		}
		for _, n := range want.Nodes {
			if n == want.NodeIP {
				continue
			}
			r := netlink.Route{Table: d.tret(), Dst: hostPrefix6(d.cfg.NodeAddr6(n)), LinkIndex: d.geneveTo(tun, want, n).Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: n}}
			if want.Gateway.WireGuard {
				if _, ok := want.Gateway.Peers[n]; !ok || tun.gateway == nil {
					continue
				}
				r = netlink.Route{Table: d.tret(), Dst: hostPrefix6(d.cfg.NodeAddr6(n)), LinkIndex: tun.gateway.Attrs().Index}
			}
			routes[d.tret()] = append(routes[d.tret()], r)
		}
		for _, iif := range append(in, VethHost) {
			rule := netlink.NewRule()
			rule.Priority, rule.IifName, rule.Family = d.cfg.RulePriority, iif, unix.AF_INET6
			rule.Table = d.tgw()
			if iif == VethHost {
				rule.Priority, rule.Table = d.cfg.RulePriority+1, d.tret()
			}
			rules = append(rules, *rule)
		}
	}
	for _, rs := range routes {
		for i := range rs {
			if err := netlink.RouteReplace(&rs[i]); err != nil {
				return fmt.Errorf("IPv6 route %s table %d: %w", dstString(rs[i].Dst), rs[i].Table, err)
			}
		}
	}
	if err := d.pruneRoutes(netlink.FAMILY_V6, routes); err != nil {
		return err
	}
	return d.syncRules(netlink.FAMILY_V6, rules)
}

// vethIPv6 gives the veth's two ends their fixed link-local addresses when
// the gateway translates, and takes IPv6 off them when it does not.
func (d *Dataplane) vethIPv6(nh *netlink.Handle, on bool) error {
	host, err := netlink.LinkByName(VethHost)
	if err != nil {
		return fmt.Errorf("find %s: %w", VethHost, err)
	}
	peer, err := nh.LinkByName(VethGateway)
	if err != nil {
		return fmt.Errorf("find %s: %w", VethGateway, err)
	}
	if !on {
		if !ipv6Available() {
			return nil
		}
		if err := writeSysctl("net/ipv6/conf/"+VethHost+"/disable_ipv6", "1"); err != nil {
			return err
		}
		return d.gw.Do(func() error { return writeSysctl("net/ipv6/conf/"+VethGateway+"/disable_ipv6", "1") })
	}
	if err := enableIPv6(VethHost); err != nil {
		return err
	}
	if err := d.gw.Do(func() error { return enableIPv6(VethGateway) }); err != nil {
		return err
	}
	for _, s := range []struct {
		h    *netlink.Handle
		l    netlink.Link
		addr netip.Addr
	}{{&netlink.Handle{}, host, hostLL}, {nh, peer, gatewayLL}} {
		a := &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(s.addr.AsSlice()), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}
		if err := s.h.AddrReplace(s.l, a); err != nil {
			return fmt.Errorf("address %s on %s: %w", s.addr, s.l.Attrs().Name, err)
		}
	}
	return nil
}
