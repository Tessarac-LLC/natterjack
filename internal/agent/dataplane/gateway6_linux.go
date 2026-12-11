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
	"net"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// conntrackSysctls are the gateway namespace's timeouts, per setting.
var conntrackSysctls = []struct {
	name string
	get  func(ConntrackTimeouts) time.Duration
}{
	{"nf_conntrack_tcp_timeout_established", func(c ConntrackTimeouts) time.Duration { return c.TCPEstablished }},
	{"nf_conntrack_udp_timeout", func(c ConntrackTimeouts) time.Duration { return c.UDP }},
	{"nf_conntrack_udp_timeout_stream", func(c ConntrackTimeouts) time.Duration { return c.UDPStream }},
	{"nf_conntrack_icmp_timeout", func(c ConntrackTimeouts) time.Duration { return c.ICMP }},
	{"nf_conntrack_icmpv6_timeout", func(c ConntrackTimeouts) time.Duration { return c.ICMP }},
}

// conntrackValues are the values to write in the gateway namespace: the
// configured ones, and the kernel's defaults where none is configured. A
// namespace starts with the kernel's defaults, not the host's: kube-proxy,
// for one, shortens the host's TCP timeout to a day, which must not reach a
// gateway that never had it. Going back to 0 restores the default.
func (d *Dataplane) conntrackValues() (map[string]string, error) {
	if len(d.ctDefaults) < len(conntrackSysctls) {
		// Read again until every default is known: a setting is missing
		// while its conntrack module is not loaded yet, and without its
		// default a timeout set earlier could not go back to it.
		defaults, err := conntrackDefaults()
		if err != nil {
			return nil, err
		}
		if len(defaults) < len(conntrackSysctls) {
			d.log.Info("some kernel conntrack defaults are not readable yet; a timeout set back to 0 keeps its old value until they are", "read", len(defaults), "of", len(conntrackSysctls))
		}
		d.ctDefaults = defaults
	}
	out := map[string]string{}
	for _, s := range conntrackSysctls {
		if v := s.get(d.cfg.Conntrack); v > 0 {
			out[s.name] = strconv.FormatInt(int64(v/time.Second), 10)
		} else if v, ok := d.ctDefaults[s.name]; ok {
			out[s.name] = v
		}
	}
	return out, nil
}

// conntrackDefaults reads the kernel's default timeouts from a namespace made
// for the purpose and thrown away.
func conntrackDefaults() (map[string]string, error) {
	type result struct {
		v   map[string]string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		host, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("open host namespace: %w", err)}
			return
		}
		defer func() { _ = host.Close() }()
		ns, err := netns.New()
		if err != nil {
			ch <- result{err: fmt.Errorf("create a namespace to read conntrack defaults: %w", err)}
			return // the thread may be in an unknown namespace: let it die
		}
		defer func() { _ = ns.Close() }()
		out := map[string]string{}
		for _, s := range conntrackSysctls {
			if v, err := readSysctl("net/netfilter/" + s.name); err == nil {
				out[s.name] = v
			}
		}
		if err := netns.Set(host); err != nil {
			ch <- result{err: fmt.Errorf("return to host namespace: %w", err)}
			return
		}
		runtime.UnlockOSThread()
		ch <- result{v: out}
	}()
	r := <-ch
	return r.v, r.err
}

// gatewaySysctls sets the gateway namespace's kernel: IPv4 forwarding with
// strict reverse path filtering and no redirects or source routing, IPv6
// only when the gateway translates NAT64 and then with nothing accepted from
// outside (router advertisements, autoconfiguration, redirects), and the
// connection tracking timeouts. ct comes from conntrackValues.
func gatewaySysctls(translates bool, ct map[string]string) error {
	want := map[string]string{
		"net/ipv4/ip_forward":                   "1",
		"net/ipv4/conf/all/rp_filter":           "1",
		"net/ipv4/conf/default/rp_filter":       "1",
		"net/ipv4/conf/all/accept_redirects":    "0",
		"net/ipv4/conf/all/send_redirects":      "0",
		"net/ipv4/conf/all/accept_source_route": "0",
	}
	if ipv6Available() {
		on := "1"
		if translates {
			on = "0"
			for _, dev := range []string{"all", "default"} {
				for k, v := range map[string]string{
					"forwarding": "1", "accept_ra": "0", "autoconf": "0", "accept_redirects": "0", "accept_source_route": "-1",
				} {
					want["net/ipv6/conf/"+dev+"/"+k] = v
				}
			}
		}
		// default first: devices created later inherit it.
		if err := writeSysctl("net/ipv6/conf/default/disable_ipv6", on); err != nil {
			return err
		}
		want["net/ipv6/conf/all/disable_ipv6"] = on
	}
	for k, v := range want {
		if err := writeSysctl(k, v); err != nil {
			return err
		}
	}
	var errs []error
	for name, v := range ct {
		if err := writeSysctl("net/netfilter/"+name, v); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// slotIPv6 sets up IPv6 on the slot interface before it comes up, or keeps
// it off. There is no duplicate address detection on it: its link-local
// address comes from a MAC the cloud assigned to it alone, and a slot that
// has just moved must reach its router at once, or routed NAT64 replies
// wait on detection. Run in the gateway namespace.
func slotIPv6(on bool) error {
	if !ipv6Available() {
		return nil
	}
	if !on {
		return writeSysctl("net/ipv6/conf/"+EgressLink+"/disable_ipv6", "1")
	}
	if err := writeSysctl("net/ipv6/conf/"+EgressLink+"/accept_dad", "0"); err != nil {
		return err
	}
	return enableIPv6(EgressLink)
}

// configureSlot6 gives a translating gateway its IPv6 routes: back to the
// nodes' NAT64 addresses through the veth, and, for flows a route table sent
// to the slot, out of the slot to the subnet's IPv6 router. A gateway that
// does not translate has IPv6 off and only its rules to remove.
func (d *Dataplane) configureSlot6(nh *netlink.Handle, slot netlink.Link, g *agent.GatewayRole) error {
	if !ipv6Available() {
		if g.NAT64.IsValid() {
			return errors.New("the pool translates NAT64, but this kernel has no IPv6")
		}
		return nil
	}
	var wantRules []netlink.Rule
	var want6 []netlink.Route
	if g.NAT64.IsValid() {
		if err := d.gw.Do(func() error { return slotIPv6(true) }); err != nil {
			return err
		}
		peer, err := nh.LinkByName(VethGateway)
		if err != nil {
			return fmt.Errorf("find %s: %w", VethGateway, err)
		}
		want6 = append(want6, netlink.Route{Dst: ipNet(d.cfg.NodePrefix6), LinkIndex: peer.Attrs().Index, Gw: net.IP(hostLL.AsSlice())})
		if g.Router6.IsValid() {
			// Routed flows carry the routed mark, which picks this table both
			// ways: requests into the translator, replies back out of the
			// slot to the subnet's router.
			xlat, err := nh.LinkByName(XlatLink)
			if err != nil {
				return fmt.Errorf("find %s: %w", XlatLink, err)
			}
			want6 = append(want6,
				netlink.Route{Table: d.cfg.TableBase, Dst: ipNet(g.NAT64), LinkIndex: xlat.Attrs().Index, Src: net.IP(d.cfg.Xlat6.AsSlice())},
				netlink.Route{Table: d.cfg.TableBase, Dst: defaultDst6(), LinkIndex: slot.Attrs().Index, Gw: net.IP(g.Router6.AsSlice())})
			mask := uint32(routedMark)
			rule := netlink.NewRule()
			rule.Priority, rule.Table, rule.Mark, rule.Mask, rule.Family = d.cfg.RulePriority, d.cfg.TableBase, routedMark, &mask, unix.AF_INET6
			wantRules = append(wantRules, *rule)
		}
	}
	for i := range want6 {
		if err := nh.RouteReplace(&want6[i]); err != nil {
			return fmt.Errorf("gateway IPv6 route %s: %w", dstString(want6[i].Dst), err)
		}
	}
	routes, err := nh.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list gateway IPv6 routes: %w", err)
	}
	for i := range routes {
		r := &routes[i]
		if r.Protocol == unix.RTPROT_KERNEL || (r.Gw == nil && r.Table != d.cfg.TableBase) {
			continue // connected routes, and the translator's own
		}
		keep := slices.ContainsFunc(want6, func(w netlink.Route) bool {
			sameTable := w.Table == r.Table || (w.Table == 0 && r.Table == unix.RT_TABLE_MAIN)
			return sameTable && dstString(w.Dst) == dstString(r.Dst)
		})
		if !keep {
			if err := nh.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("remove stale gateway IPv6 route %s: %w", dstString(r.Dst), err)
			}
		}
	}
	have, err := nh.RuleList(netlink.FAMILY_V6)
	if err != nil {
		return fmt.Errorf("list gateway IPv6 rules: %w", err)
	}
	for i := range have {
		r := &have[i]
		if r.Table != d.cfg.TableBase {
			continue
		}
		if slices.ContainsFunc(wantRules, func(w netlink.Rule) bool { return ruleKey(&w) == ruleKey(r) }) {
			wantRules = slices.DeleteFunc(wantRules, func(w netlink.Rule) bool { return ruleKey(&w) == ruleKey(r) })
			continue
		}
		if err := nh.RuleDel(r); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("remove gateway IPv6 rule: %w", err)
		}
	}
	for i := range wantRules {
		if err := nh.RuleAdd(&wantRules[i]); err != nil {
			return fmt.Errorf("gateway IPv6 rule for routed flows: %w", err)
		}
	}
	return nil
}
