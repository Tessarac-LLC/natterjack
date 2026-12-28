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
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/go-logr/logr"
	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// Dataplane owns the agent's kernel objects on one node.
type Dataplane struct {
	cfg   Config
	log   logr.Logger
	shift int
	key   wgtypes.Key

	mu       sync.Mutex
	gw       *GatewayNS
	lastMark map[uint32]netip.Addr
	failed   map[uint32]bool

	// The last read of the host's rules for the agent's mark bits.
	marksChecked time.Time
	marksErr     error
	// The probe responder this process attached.
	respond *ebpf.Collection
	// The NAT64 translator this process attached, and what it was loaded
	// for.
	xlat       *ebpf.Collection
	xlatParams xlatParams
	// The Gateway Load Balancer programs this process attached, the health
	// check servers, and what they answer.
	gwlb    *ebpf.Collection
	health  map[netip.AddrPort]*healthServer
	healthy atomic.Bool
	// lbSources are the load balancer's subnets, for the health check.
	lbSources atomic.Pointer[[]netip.Prefix]
	// ctDefaults are the kernel's conntrack timeouts, read once.
	ctDefaults map[string]string
	// gatewayFlowsSwept is set once flows into the gateway namespace that
	// another source NAT rewrote were flushed in the current serving spell.
	gatewayFlowsSwept bool
	// wgRedirected is the next WireGuard port this process's last applied
	// ruleset redirects to the WireGuard device, or 0. Only that port is
	// published: a node that sends there before the redirect exists would
	// pin an untranslated flow (see flushUnredirected).
	wgRedirected atomic.Uint32
}

// New checks the configuration; nothing is changed until Apply.
func New(cfg Config, log logr.Logger) (*Dataplane, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	key, err := loadKey(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	sysctlDir = cfg.SysctlDir
	gw, err := openGatewayNS(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	return &Dataplane{
		cfg: cfg, log: log, shift: bits.TrailingZeros32(cfg.MarkMask), gw: gw, key: key,
		failed: map[uint32]bool{},
	}, nil
}

// Config returns the configuration.
func (d *Dataplane) Config() Config { return d.cfg }

// Gateway is the gateway namespace, or nil when this node serves no slot.
func (d *Dataplane) Gateway() *GatewayNS {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.gw
}

func (d *Dataplane) table(mark uint32) int {
	return d.cfg.TableBase + 16 + int(mark>>d.shift)
}

func (d *Dataplane) tgw() int  { return d.cfg.TableBase }
func (d *Dataplane) tret() int { return d.cfg.TableBase + 1 }

func (d *Dataplane) ownsTable(t int) bool {
	return t >= d.cfg.TableBase && t <= d.cfg.TableBase+16+int(d.cfg.MarkMask>>d.shift)
}

// Apply makes the node match want. It is idempotent and safe to call on
// every change; each step replaces what is there.
func (d *Dataplane) Apply(want *agent.Desired) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// The slot guard first, in a transaction of its own, so nothing that
	// fails later in the pass leaves a slot unguarded in this namespace:
	// every slot of every pool, and the one this gateway was given.
	if err := applySlotGuard(d.log, want); err != nil {
		return Status{}, err
	}
	if !want.NodeIP.IsValid() {
		return Status{}, errors.New("node has no IPv4 address")
	}
	if err := d.checkHost(); err != nil {
		return Status{}, err
	}
	// NAT64 that cannot work here is turned off for this node and reported;
	// everything else, IPv4 egress first, is applied as usual.
	w := *want
	want = &w
	nat64Err := d.checkNAT64(want)
	if nat64Err != nil {
		withoutNAT64(want)
	}
	underlay, err := linkWithAddr(want.NodeIP)
	if err != nil {
		return Status{}, err
	}
	tunnelMTU, err := d.cfg.tunnelMTU(underlay.Attrs().MTU)
	if err != nil {
		return Status{}, err
	}
	tunnel, err := d.ensureTunnel(TunnelLink, d.cfg.TunnelPort, tunnelMTU)
	if err != nil {
		return Status{}, err
	}
	// Best effort: a node that cannot open the next port keeps working on
	// TunnelPort, does not publish the next one, and sends on TunnelPort.
	if err := d.ensureNextTunnel(tunnelMTU); err != nil {
		d.log.Error(err, "receive the tunnel on its next port; staying on the tunnel port only", "port", d.cfg.NextTunnelPort)
	}

	var st Status
	serving := false
	if want.Gateway != nil {
		st, err = d.applyGateway(want, underlay.Attrs().MTU)
		if err != nil {
			return st, err
		}
		serving = st.Serving
	} else if err := d.removeGateway(); err != nil {
		return Status{}, err
	}

	wg, wgGateway, err := d.applyWireGuard(want, underlay.Attrs().MTU)
	if err != nil {
		return st, err
	}
	tun := tunnels{geneve: tunnel, next: d.nextTunnel(), wireGuard: wg, gateway: wgGateway}
	// The device on the next port whatever its state, so IPv6 is switched off
	// on it with the others when no pool translates.
	if l, err := netlink.LinkByName(NextTunnelLink); err == nil {
		tun.nextDev = l
	}
	if err := d.applyRoutes(want, tun, serving); err != nil {
		return st, err
	}
	if err := d.applyRoutes6(want, tun, serving); err != nil {
		return st, err
	}
	gatewayTunnel := ""
	if serving {
		gatewayTunnel = TunnelLink
		if want.Gateway.WireGuard {
			gatewayTunnel = WireGuardLink
		}
	}
	// The next WireGuard port follows the WireGuard device, which an
	// encrypted pool's gateway keeps whether or not its slot serves.
	var wgNext uint16
	if want.Gateway != nil && want.Gateway.WireGuard {
		wgNext = d.cfg.NextWireGuardPort
	}
	c, err := applyTables(d.log, func() (*nftables.Conn, error) { return nftables.New() }, func(c *nftables.Conn, whole bool) error {
		if err := hostRuleset(c, want, d.cfg.MarkMask, d.cfg, gatewayTunnel, wgNext, whole); err != nil {
			return err
		}
		switch {
		case nat64(want):
			gatewayTunnel6 := gatewayTunnel
			if !gatewayNAT64(want, serving).IsValid() {
				gatewayTunnel6 = ""
			}
			return hostRuleset6(c, want, d.cfg, gatewayTunnel6, whole)
		case ipv6Available():
			deleteTable6(c)
		}
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("apply host nftables: %w", err)
	}
	switch {
	case wgNext == 0:
		d.wgRedirected.Store(0)
	case d.wgRedirected.Load() != uint32(wgNext):
		// Published only once flows from before the redirect are gone; a
		// failed flush is retried on the next apply.
		if err := d.flushUnredirected(wgNext); err != nil {
			d.log.Error(err, "flush flows to the next WireGuard port from before its redirect; not publishing it yet", "port", wgNext)
		} else {
			d.wgRedirected.Store(uint32(wgNext))
		}
	}
	d.sweepGatewayFlows(serving)
	if st.Serving {
		if x, err := d.xlatStats(); err != nil {
			d.log.Error(err, "read the NAT64 translator's counters")
		} else {
			st.NAT64 = x
		}
		if g, err := d.gwlbStats(); err != nil {
			d.log.Error(err, "read the load balancer counters")
		} else {
			st.GWLB = g
		}
	}
	if nat64Err != nil && st.NAT64Error == "" {
		st.NAT64Error = nat64Err.Error()
	}
	// nftables is ready to steer before the fast path hands it packets.
	if st.Mode = d.mode(); st.Mode == ModeEBPF {
		ups, err := uplinks(underlay, nat64(want))
		if err != nil {
			return st, err
		}
		if st.Diverted, err = d.applyEBPF(want, ups); err != nil {
			return st, err
		}
	} else if err := d.removeEBPF(); err != nil {
		return st, err
	}
	if err := d.flushStale(want); err != nil {
		return st, err
	}
	if err := SaveMarks(d.cfg.StateDir, want.Gateways); err != nil {
		return st, err
	}
	return st, d.checkMarks(c)
}

// applyTables builds tables with build on a connection from open and
// applies them in one transaction, in place (refreshTable). Should the
// kernel refuse that, for a table an earlier release left whose sets or
// chains differ in kind, it builds them again and replaces them whole. It
// returns the connection, for the checks that read it.
func applyTables(log logr.Logger, open func() (*nftables.Conn, error), build func(c *nftables.Conn, whole bool) error) (*nftables.Conn, error) {
	var first error
	for _, whole := range []bool{false, true} {
		c, err := open()
		if err != nil {
			return nil, fmt.Errorf("nftables: %w", err)
		}
		if err := build(c, whole); err != nil {
			return nil, err
		}
		err = c.Flush()
		if err == nil {
			return c, nil
		}
		if whole {
			return nil, errors.Join(first, err)
		}
		first = err
		tableFallbacks.Add(1)
		log.Error(err, "the kernel refused to update the agent's tables in place; replacing them whole")
	}
	return nil, first
}

// NodeIPv4 finds the node's IPv4 address on the host: internal itself when
// it is IPv4, otherwise the primary IPv4 address of the interface that holds
// it (on AWS, the primary ENI's private IPv4 address, which the cloud assigns
// to every instance in a dual-stack subnet).
func (*Dataplane) NodeIPv4(internal netip.Addr) (netip.Addr, error) {
	if internal.Is4() {
		return internal, nil
	}
	l, err := linkWithAddr(internal)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("list addresses of %s: %w", l.Attrs().Name, err)
	}
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || a.Flags&unix.IFA_F_SECONDARY != 0 || a.Scope != unix.RT_SCOPE_UNIVERSE {
			continue
		}
		if ip = ip.Unmap(); ip.IsGlobalUnicast() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s, which holds the node address %s, has no IPv4 address", l.Attrs().Name, internal)
}

// checkHost refuses hosts where replies from the tunnel would be dropped by
// strict reverse path filtering on every interface.
func (d *Dataplane) checkHost() error {
	v, err := readSysctl("net/ipv4/conf/all/rp_filter")
	if err != nil {
		return err
	}
	if v == "1" {
		return errors.New("net.ipv4.conf.all.rp_filter is 1 (strict); set it to 0 or 2, as EKS AMIs do")
	}
	if v, err := readSysctl("net/ipv4/ip_forward"); err != nil || v != "1" {
		return errors.New("net.ipv4.ip_forward must be 1 on a Kubernetes node")
	}
	return nil
}

func linkWithAddr(ip netip.Addr) (netlink.Link, error) {
	family := netlink.FAMILY_V4
	if ip.Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := netlink.AddrList(nil, family)
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	for _, a := range addrs {
		if got, ok := netip.AddrFromSlice(a.IP); ok && got.Unmap() == ip {
			l, err := netlink.LinkByIndex(a.LinkIndex)
			if err != nil {
				return nil, fmt.Errorf("link of %s: %w", ip, err)
			}
			return l, nil
		}
	}
	return nil, fmt.Errorf("no interface has the node address %s", ip)
}

// ensureNextTunnel keeps the device on the next tunnel port, or
// removes it when there is none.
func (d *Dataplane) ensureNextTunnel(mtu int) error {
	if d.cfg.NextTunnelPort == 0 {
		if l, err := netlink.LinkByName(NextTunnelLink); err == nil {
			if err := netlink.LinkDel(l); err != nil {
				return fmt.Errorf("remove %s: %w", NextTunnelLink, err)
			}
		}
		return nil
	}
	_, err := d.ensureTunnel(NextTunnelLink, d.cfg.NextTunnelPort, mtu)
	return err
}

// ListenPorts are the tunnel ports the node receives on now: each GENEVE
// device that exists, is up and listens where the configuration says, and,
// on a gateway of an encrypted pool, its WireGuard port and the next one
// redirected to it. The agent publishes them; a peer sends to a port only
// once it is published.
func (d *Dataplane) ListenPorts() []uint16 {
	ports := d.wireGuardListenPorts()
	for name, port := range map[string]uint16{TunnelLink: d.cfg.TunnelPort, NextTunnelLink: d.cfg.NextTunnelPort} {
		if port == 0 {
			continue
		}
		l, err := netlink.LinkByName(name)
		if err != nil {
			continue
		}
		if g, ok := l.(*netlink.Geneve); ok && g.Dport == port && l.Attrs().Flags&net.FlagUp != 0 {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return ports
}

func (d *Dataplane) ensureTunnel(name string, port uint16, mtu int) (netlink.Link, error) {
	want := &netlink.Geneve{
		LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu},
		// Routes, not ARP, pick the far end: the device carries IP packets
		// (Linux 5.18 and later) with per-route tunnel metadata.
		FlowBased: true, InnerProtoInherit: true, Dport: port,
	}
	l, err := netlink.LinkByName(name)
	switch {
	case isNotFound(err):
		l = nil
	case err != nil:
		return nil, fmt.Errorf("find %s: %w", name, err)
	default:
		if g, ok := l.(*netlink.Geneve); !ok || !g.FlowBased || !g.InnerProtoInherit || g.Dport != port {
			if err := netlink.LinkDel(l); err != nil {
				return nil, fmt.Errorf("replace %s: %w", name, err)
			}
			l = nil
		}
	}
	if l == nil {
		if err := netlink.LinkAdd(want); err != nil {
			return nil, fmt.Errorf("create %s: %w", name, err)
		}
		if l, err = netlink.LinkByName(name); err != nil {
			return nil, fmt.Errorf("find %s: %w", name, err)
		}
		// Kernels before 5.18 drop the attribute and make an Ethernet device.
		if g, ok := l.(*netlink.Geneve); !ok || !g.InnerProtoInherit {
			_ = netlink.LinkDel(l)
			return nil, fmt.Errorf("create %s: this kernel's GENEVE devices cannot carry IP packets; the agent needs Linux 5.18 or later", name)
		}
	}
	// The kernel caps a collect-metadata GENEVE device at the IPv6 overhead;
	// an underlay with 64 KiB frames, such as a loopback, exceeds it.
	mtu = min(mtu, geneveMaxMTU)
	if l.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(l, mtu); err != nil {
			return nil, fmt.Errorf("set %s MTU %d: %w", name, mtu, err)
		}
	}
	addr := &netlink.Addr{IPNet: hostPrefix(d.cfg.TunnelAddr()), Scope: unix.RT_SCOPE_HOST}
	if err := netlink.AddrReplace(l, addr); err != nil {
		return nil, fmt.Errorf("address %s on %s: %w", addr.IPNet, name, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return nil, fmt.Errorf("set %s up: %w", name, err)
	}
	if err := writeSysctl("net/ipv4/conf/"+name+"/rp_filter", "2"); err != nil {
		return nil, err
	}
	return l, nil
}

func isNotFound(err error) bool {
	var nf netlink.LinkNotFoundError
	return errors.As(err, &nf)
}

// tunnels are the devices traffic to and from gateways uses.
type tunnels struct {
	// geneve is nj0.
	geneve netlink.Link
	// next is nj1, on the next tunnel port; nil when it could not be opened.
	next netlink.Link
	// nextDev is nj1 if it exists at all, up or not.
	nextDev netlink.Link
	// wireGuard are this node's devices to encrypted gateways, by mark.
	wireGuard map[uint32]netlink.Link
	// gateway is njwg when this node serves an encrypted pool.
	gateway netlink.Link
}

// nextTunnel is the device on the next tunnel port when it is up and
// listening where the configuration says, or nil.
func (d *Dataplane) nextTunnel() netlink.Link {
	if d.cfg.NextTunnelPort == 0 {
		return nil
	}
	l, err := netlink.LinkByName(NextTunnelLink)
	if err != nil {
		return nil
	}
	if g, ok := l.(*netlink.Geneve); !ok || g.Dport != d.cfg.NextTunnelPort || l.Attrs().Flags&net.FlagUp == 0 {
		return nil
	}
	return l
}

// geneveTo is the GENEVE device that sends to the node at ip: the one on the
// next tunnel port when the node receives there and this node can send from
// it, else the one on the tunnel port.
func (d *Dataplane) geneveTo(tun tunnels, want *agent.Desired, ip netip.Addr) netlink.Link {
	if tun.next != nil && d.cfg.sendsNext(want.TunnelPorts[ip]) {
		return tun.next
	}
	return tun.geneve
}

// applyRoutes programs one table per gateway mark, the fwmark rules that
// select them and, on a serving gateway, the tunnel to namespace tables.
func (d *Dataplane) applyRoutes(want *agent.Desired, tun tunnels, serving bool) error {
	routes := map[int][]netlink.Route{}
	var rules []netlink.Rule
	gwAddr := net.IP(d.cfg.GatewayAddr().AsSlice())
	veth := 0
	if serving {
		l, err := netlink.LinkByName(VethHost)
		if err != nil {
			return fmt.Errorf("find %s: %w", VethHost, err)
		}
		veth = l.Attrs().Index
	}
	follow := newFollowRoutes(want)
	for m := range want.Gateways {
		t := d.table(m)
		to, ip, ok := follow.target(want, m)
		r := netlink.Route{}
		if ok {
			r = netlink.Route{Table: t, Dst: defaultDst(), LinkIndex: d.geneveTo(tun, want, ip).Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: ip}}
		}
		if _, encrypted := want.WireGuard[to]; ok && encrypted && ip != want.NodeIP {
			// An encrypted gateway is reached only through its WireGuard
			// device; until the device exists (no key yet) the table stays
			// empty, never falling back to GENEVE.
			r = netlink.Route{}
			if l, ok := tun.wireGuard[to]; ok {
				r = netlink.Route{Table: t, Dst: defaultDst(), LinkIndex: l.Attrs().Index}
			}
		}
		if ok && ip == want.NodeIP {
			if !serving {
				// This node's own gateway is not up: leave the table empty so
				// the fwmark rule falls through rather than loop the tunnel.
				r = netlink.Route{}
			} else {
				r = netlink.Route{Table: t, Dst: defaultDst(), LinkIndex: veth, Gw: gwAddr}
			}
		}
		switch {
		case r.Table != 0:
			// The tunnel looks up its outer packet with the inner packet's
			// mark: send it past this table, or it loops back into the tunnel.
			routes[t] = append(routes[t], r, netlink.Route{Table: t, Dst: hostPrefix(ip), Type: unix.RTN_THROW})
		case follow.armed[m]:
			// An armed mark's flows wait for their egress address: never
			// through the node's own routes, which would send them out
			// untranslated, and the server would reset them.
			routes[t] = append(routes[t], netlink.Route{Table: t, Dst: defaultDst(), Type: unix.RTN_BLACKHOLE})
		}
		if follow.armed[m] && !follow.ghost[m] {
			// Its probes still go to its own gateway, whatever its flows
			// do: probes carry the mark too, and redirected they would be
			// answered by the holder, and the lost gateway seen up.
			routes[t] = append(routes[t], d.probeRoute(want, tun, serving, veth, gwAddr, m)...)
		}
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Mark = d.cfg.RulePriority+2, t, m
		mask := d.cfg.MarkMask
		rule.Mask = &mask
		rule.Family = unix.AF_INET
		rules = append(rules, *rule)
	}
	if serving {
		routes[d.tgw()] = []netlink.Route{{Table: d.tgw(), Dst: defaultDst(), LinkIndex: veth, Gw: gwAddr}}
		// This node's own steered pods are never in the namespace: the
		// kernel checks the source of a packet one of them sends into the
		// tunnel (its flows another gateway carries) by a lookup as if from
		// the tunnel device, which the rule below takes to this table. The
		// namespace there, not the pod's link, and the loose reverse path
		// filter drops the packet when that link has no address (Calico's).
		// Thrown, the lookup goes on to the main table and the pod. A packet
		// out of the tunnel to one of them goes there too, and the forward
		// hook drops it (hostRuleset).
		for _, src := range steeredSources(want) {
			routes[d.tgw()] = append(routes[d.tgw()], netlink.Route{Table: d.tgw(), Dst: hostPrefix(src), Type: unix.RTN_THROW})
		}
		in := d.cfg.GeneveLinks()
		for _, n := range want.Nodes {
			if n == want.NodeIP {
				continue
			}
			r := netlink.Route{Table: d.tret(), Dst: hostPrefix(n), LinkIndex: d.geneveTo(tun, want, n).Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: n}}
			if want.Gateway.WireGuard {
				// WireGuard picks the node's peer by its address. A node
				// without a key has no peer and gets no route.
				if _, ok := want.Gateway.Peers[n]; !ok || tun.gateway == nil {
					continue
				}
				r = netlink.Route{Table: d.tret(), Dst: hostPrefix(n), LinkIndex: tun.gateway.Attrs().Index}
			}
			routes[d.tret()] = append(routes[d.tret()], r)
		}
		if want.Gateway.WireGuard {
			in = []string{WireGuardLink}
		}
		for _, iif := range in {
			// Replies to this node's own steered flows come back through the
			// tunnel too, from the gateway that carries them: a standby's
			// pods' flows, or this gateway's pods' flows another gateway
			// took. The host's prerouting hook gives each the mark of its
			// flow's gateway (hostRuleset); the main table routes them to
			// their pods. New flows from other nodes carry no mark and go
			// on into the namespace.
			for m := range want.Gateways {
				reply := netlink.NewRule()
				reply.Priority, reply.IifName, reply.Family, reply.Table, reply.Mark = d.cfg.RulePriority, iif, unix.AF_INET, unix.RT_TABLE_MAIN, m
				mask := d.cfg.MarkMask
				reply.Mask = &mask
				rules = append(rules, *reply)
			}
		}
		for _, iif := range append(in, VethHost) {
			rule := netlink.NewRule()
			rule.Priority, rule.IifName, rule.Family = d.cfg.RulePriority+1, iif, unix.AF_INET
			rule.Table = d.tgw()
			if iif == VethHost {
				rule.Table = d.tret()
			}
			rules = append(rules, *rule)
		}
	}
	for _, rs := range routes {
		for i := range rs {
			if err := netlink.RouteReplace(&rs[i]); err != nil {
				return fmt.Errorf("route %s table %d: %w", rs[i].Dst, rs[i].Table, err)
			}
		}
	}
	if err := d.pruneRoutes(netlink.FAMILY_V4, routes); err != nil {
		return err
	}
	return d.syncRules(netlink.FAMILY_V4, rules)
}

// steeredSources are the IPv4 addresses of this node's steered pods, each
// once.
func steeredSources(want *agent.Desired) []netip.Addr {
	var out []netip.Addr
	for _, st := range want.Steers {
		out = append(out, st.Sources...)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

func defaultDst() *net.IPNet { return &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)} }

func hostPrefix(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(32, 32)}
}

func (d *Dataplane) pruneRoutes(family int, want map[int][]netlink.Route) error {
	have, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	for i := range have {
		r := &have[i]
		if !d.ownsTable(r.Table) {
			continue
		}
		keep := slices.ContainsFunc(want[r.Table], func(w netlink.Route) bool {
			return dstString(w.Dst) == dstString(r.Dst)
		})
		if !keep {
			if err := netlink.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("remove route %s table %d: %w", dstString(r.Dst), r.Table, err)
			}
		}
	}
	return nil
}

// dstString names a route's destination; the kernel reports a default route
// without one.
func dstString(n *net.IPNet) string {
	if n == nil {
		return "default"
	}
	if ones, _ := n.Mask.Size(); ones == 0 {
		return "default"
	}
	return n.String()
}

func ruleKey(r *netlink.Rule) string {
	mask := uint32(0)
	if r.Mask != nil {
		mask = *r.Mask
	}
	return fmt.Sprintf("%d/%d/%x/%x/%s/%d", r.Priority, r.Table, r.Mark, mask, r.IifName, r.SuppressPrefixlen)
}

// ownsRuleTable reports whether r routes to a table the agent owns, or is
// one of the agent's own rules to the main table (ownsRule): the mark
// checks (checkMarks) leave both out.
func (d *Dataplane) ownsRuleTable(r *netlink.Rule) bool { return d.ownsTable(r.Table) || d.ownsRule(r) }

// ownsRule reports whether r is one of the agent's rules: in its priority
// range, to a table it owns, or a lookup of the main table for tunnel
// replies by their gateway's mark (applyRoutes).
func (d *Dataplane) ownsRule(r *netlink.Rule) bool {
	if r.Priority < d.cfg.RulePriority || r.Priority > d.cfg.RulePriority+2 {
		return false
	}
	if d.ownsTable(r.Table) {
		return true
	}
	return r.Table == unix.RT_TABLE_MAIN && r.Priority == d.cfg.RulePriority && r.Mask != nil && *r.Mask == d.cfg.MarkMask &&
		slices.Contains([]string{TunnelLink, NextTunnelLink, WireGuardLink}, r.IifName)
}

func (d *Dataplane) syncRules(family int, want []netlink.Rule) error {
	have, err := netlink.RuleList(family)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	present := map[string]bool{}
	for i := range have {
		r := &have[i]
		if !d.ownsRule(r) {
			continue
		}
		k := ruleKey(r)
		if slices.ContainsFunc(want, func(w netlink.Rule) bool { return ruleKey(&w) == k }) && !present[k] {
			present[k] = true
			continue
		}
		if err := netlink.RuleDel(r); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("remove rule %s: %w", k, err)
		}
	}
	for i := range want {
		if present[ruleKey(&want[i])] {
			continue
		}
		if err := netlink.RuleAdd(&want[i]); err != nil {
			return fmt.Errorf("add rule %s: %w", ruleKey(&want[i]), err)
		}
	}
	return nil
}

// sweepGatewayFlows flushes, once each time the gateway starts serving and
// after the host's rules are in place, the flows into the gateway namespace
// another source NAT rewrote to the host end of the link. Packets that came
// before those rules (a node that just booted, an agent that just started)
// meet the CNI's masquerade of addresses off the pod network, and the
// namespace answers only nodes: a probe flow, refreshed every few hundred
// milliseconds, would keep its translation and go unanswered for good, and
// the gateway would stay down in its peers' eyes.
func (d *Dataplane) sweepGatewayFlows(serving bool) {
	if !serving {
		d.gatewayFlowsSwept = false
		return
	}
	if d.gatewayFlowsSwept {
		return
	}
	n, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, translatedToHost{net.IP(d.cfg.HostAddr().AsSlice())})
	if err != nil {
		d.log.Error(err, "flush flows into the gateway namespace that another source NAT rewrote; retrying on the next apply")
		return
	}
	d.gatewayFlowsSwept = true
	if n > 0 {
		d.log.Info("flushed flows into the gateway namespace that another source NAT rewrote", "flows", n)
	}
}

// translatedToHost matches flows whose replies go to the host end of the
// gateway link though they did not come from it: translated on their way in.
type translatedToHost struct{ host net.IP }

func (f translatedToHost) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return flow.Reverse.DstIP.Equal(f.host) && !flow.Forward.SrcIP.Equal(f.host)
}

// markFilter matches conntrack entries carrying one of the marks.
type markFilter struct {
	mask  uint32
	marks map[uint32]bool
}

func (f markFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return f.marks[flow.Mark&f.mask]
}

// unredirected matches UDP flows to port on one of this host's addresses
// that netfilter did not redirect: flows that began before the redirect
// existed. NAT applies only to a flow's first packet, and WireGuard's
// handshake retries keep such a flow alive, so it would never reach the
// device. Flows to that port on other hosts, passing through, are not the
// redirect's and are left alone.
type unredirected struct {
	port  uint16
	local map[netip.Addr]bool
}

func (f unredirected) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	dst, ok := netip.AddrFromSlice(flow.Forward.DstIP)
	return ok && f.local[dst.Unmap()] && flow.Forward.Protocol == unix.IPPROTO_UDP &&
		flow.Forward.DstPort == f.port && flow.Reverse.SrcPort == f.port
}

// flushUnredirected removes flows to the next WireGuard port on this host
// that began before its redirect, so their next packet is redirected.
func (d *Dataplane) flushUnredirected(port uint16) error {
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list this host's addresses: %w", err)
	}
	f := unredirected{port: port, local: map[netip.Addr]bool{}}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			f.local[ip.Unmap()] = true
		}
	}
	n, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, f)
	if err != nil {
		return fmt.Errorf("flush conntrack: %w", err)
	}
	if n > 0 {
		d.log.Info("flushed flows to the next WireGuard port from before its redirect", "flows", n, "port", port)
	}
	return nil
}

// anyMark matches conntrack entries carrying any of the agent's mark bits.
type anyMark struct{ mask uint32 }

func (f anyMark) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool { return flow.Mark&f.mask != 0 }

// flushStale removes conntrack entries pinned to a gateway that is gone or
// newly down, so the next packet of each flow is steered afresh instead of
// leaving through the node's own route or into a dead tunnel; a TCP
// connection's is answered with a reset instead (recordResets). An armed
// mark (agent.Follow) keeps its flows. A flush that fails is an error, and
// nothing is recorded as done: the next apply flushes the same marks again
// (and the agent keeps what it decided of lost gateways only once an apply
// succeeds, so an expired one's flush is not lost either).
func (d *Dataplane) flushStale(want *agent.Desired) error {
	stale := map[uint32]bool{}
	for m, ip := range d.lastMark {
		if want.Gateways[m] != ip {
			stale[m] = true
		}
	}
	failed := map[uint32]bool{}
	armed := newFollowRoutes(want).armed
	for _, m := range want.Failed {
		if armed[m] {
			// Its flows wait for, or follow, its egress address: never
			// flushed while armed, and flushed once failed and not.
			continue
		}
		failed[m] = true
		if !d.failed[m] {
			stale[m] = true
		}
	}
	if len(stale) > 0 {
		families := []netlink.InetFamily{unix.AF_INET}
		if ipv6Available() {
			families = append(families, unix.AF_INET6)
		}
		for _, f := range families {
			// The TCP connections flushed are reset at their next packet
			// (recordResets); IPv6 ones are NAT64, whose table exists only
			// while a pool translates. Recorded once deleted: a packet in
			// between, steered afresh and still unanswered, is reset at
			// the next.
			var tcp []resetTuple
			n, err := deleteFlows(netlink.ConntrackTable, f, recordingFilter{filter: markFilter{mask: d.cfg.MarkMask, marks: stale}, tcp: &tcp})
			if f == unix.AF_INET || nat64(want) {
				d.recordResets(f, tcp)
			}
			if err != nil {
				return fmt.Errorf("flush the flows of stale or failed gateways (family %d): %w", f, err)
			}
			d.log.Info("flushed flows of stale gateways", "flows", n, "marks", len(stale), "family", f)
		}
	}
	d.lastMark, d.failed = want.Gateways, failed
	return nil
}

// deleteFlows deletes conntrack entries; a variable so tests can fail it.
var deleteFlows = netlink.ConntrackDeleteFilters

// probeRoute is the route of armed mark m's table for its probes (to the
// gateway address), to m's own gateway whatever its flows' route: GENEVE,
// its WireGuard device, or this node's own namespace; a blackhole when
// there is none, which fails the probes, as a dead tunnel would.
func (d *Dataplane) probeRoute(want *agent.Desired, tun tunnels, serving bool, veth int, gwAddr net.IP, m uint32) []netlink.Route {
	t, ip := d.table(m), want.Gateways[m]
	dst := hostPrefix(d.cfg.GatewayAddr())
	_, encrypted := want.WireGuard[m]
	switch {
	case ip == want.NodeIP && serving:
		return []netlink.Route{{Table: t, Dst: dst, LinkIndex: veth, Gw: gwAddr}}
	case ip == want.NodeIP:
	case encrypted:
		if l, ok := tun.wireGuard[m]; ok {
			return []netlink.Route{{Table: t, Dst: dst, LinkIndex: l.Attrs().Index}}
		}
	default:
		return []netlink.Route{
			{Table: t, Dst: dst, LinkIndex: d.geneveTo(tun, want, ip).Attrs().Index, Encap: &tunnelEncap{ID: VNI, Dst: ip}},
			{Table: t, Dst: hostPrefix(ip), Type: unix.RTN_THROW},
		}
	}
	return []netlink.Route{{Table: t, Dst: dst, Type: unix.RTN_BLACKHOLE}}
}

// followRoutes says where each mark's table sends its packets when state
// sync gateways are followed (agent.Follow).
type followRoutes struct {
	armed, ghost map[uint32]bool
}

func newFollowRoutes(want *agent.Desired) followRoutes {
	f := followRoutes{armed: map[uint32]bool{}, ghost: map[uint32]bool{}}
	for _, m := range want.Armed {
		f.armed[m] = true
	}
	for _, m := range want.Ghosts {
		f.ghost[m] = true
	}
	return f
}

// target is the mark whose gateway mark m's packets go to, and that
// gateway's node address: m's own, or for a redirected mark the holder of
// its egress address. ok is false for an armed mark with no holder: its
// packets go nowhere until one holds its address, not even to its own
// gateway, which may be up again and not have committed the flows yet.
func (f followRoutes) target(want *agent.Desired, m uint32) (to uint32, ip netip.Addr, ok bool) {
	if !f.armed[m] {
		return m, want.Gateways[m], true
	}
	if r, redirected := want.Redirects[m]; redirected {
		if a, known := want.Gateways[r]; known {
			return r, a, true
		}
	}
	return m, netip.Addr{}, false
}

// SetMarks seeds the previous mark table after a restart, so gateways that
// vanished while the agent was down still have their flows flushed.
func (d *Dataplane) SetMarks(m map[uint32]netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastMark = m
}

// applyGateway builds the gateway namespace around the slot interface.
func (d *Dataplane) applyGateway(want *agent.Desired, underlayMTU int) (Status, error) {
	if d.gw == nil {
		gw, err := pinnedGatewayNS(d.cfg.StateDir)
		switch {
		case err != nil:
			return Status{}, err
		case gw == nil && d.cfg.HostMounts:
			if gw, err = createGatewayNS(d.cfg.StateDir); err != nil {
				return Status{}, err
			}
		case gw == nil:
			return Status{}, fmt.Errorf("no gateway namespace is pinned at %s: the agent pod's init container pins it (natterjack-agent --prepare)", nsPath(d.cfg.StateDir))
		}
		d.gw = gw
	}
	nh, err := netlink.NewHandleAt(d.gw.ns)
	if err != nil {
		return Status{}, fmt.Errorf("netlink in gateway namespace: %w", err)
	}
	defer nh.Close()

	// The translator first. If it cannot be set up (a kernel whose verifier
	// refuses it, say), the rest of the gateway is still set up without it
	// and the reason reported, but its NAT64 self-test fails and keeps it out
	// of its pool's rings: source nodes steer NAT64 flows to every gateway
	// of the pool, and this one would drop them.
	translates := want.Gateway.NAT64.IsValid()
	var nat64Err string
	if translates {
		if err := d.applyXlat(nh, want.Gateway.NAT64); err != nil {
			d.log.Error(err, "NAT64 is off on this gateway")
			nat64Err = err.Error()
			translates = false
			g := *want.Gateway
			g.NAT64 = netip.Prefix{}
			want.Gateway = &g
		}
	}
	if !translates {
		if err := d.removeXlat(nh); err != nil {
			return Status{}, err
		}
	}
	ct, err := d.conntrackValues()
	if err != nil {
		return Status{}, err
	}
	if err := d.gw.Do(func() error { return gatewaySysctls(translates, ct) }); err != nil {
		return Status{}, err
	}
	if err := d.ensureVeth(nh, underlayMTU); err != nil {
		return Status{}, err
	}
	if lo, err := nh.LinkByName("lo"); err == nil {
		_ = nh.LinkSetUp(lo)
	}
	if err := d.vethIPv6(nh, translates); err != nil {
		return Status{}, err
	}
	st, err := d.applySlot(nh, want)
	st.NAT64Error = nat64Err
	if err != nil {
		// Stop answering probes: what serves is unknown.
		_ = d.applyResponder(nh, want.Nodes, false)
		return st, err
	}
	return st, d.applyResponder(nh, want.Nodes, st.Serving)
}

// applySlot puts the slot interface to work in the gateway namespace.
func (d *Dataplane) applySlot(nh *netlink.Handle, want *agent.Desired) (Status, error) {
	slot, st, err := d.claimSlot(nh, want.Gateway.MAC)
	if err != nil || slot == nil {
		// No slot, no load balancer traffic: its programs went with it.
		d.closeGWLB()
		return st, err
	}
	if err := d.configureSlot(nh, slot, want); err != nil {
		return Status{}, err
	}
	inGateway := func() (*nftables.Conn, error) { return nftables.New(nftables.WithNetNSFd(d.gw.Fd())) }
	if _, err := applyTables(d.log, inGateway, func(c *nftables.Conn, whole bool) error {
		if err := gatewayRuleset(c, want, d.cfg, whole); err != nil {
			return err
		}
		if want.Gateway.NAT64.IsValid() {
			return gatewayRuleset6(c, want, d.cfg, whole)
		}
		deleteTable6(c)
		return nil
	}); err != nil {
		return Status{}, fmt.Errorf("apply gateway nftables: %w", err)
	}
	// A gateway of a load balancer's pool serves only once the load
	// balancer can reach it and check it; it does not while either fails.
	if lb := want.Gateway.LoadBalancer; lb != nil {
		if err := d.applyGWLB(nh, slot, lb); err != nil {
			d.log.Error(err, "the gateway does not serve the load balancer")
			return Status{Reason: "Gateway Load Balancer: " + err.Error()}, nil
		}
	} else if err := d.removeGWLB(nh, slot); err != nil {
		return Status{}, err
	}
	return Status{Serving: true}, nil
}

func (d *Dataplane) ensureVeth(nh *netlink.Handle, mtu int) error {
	host, err := netlink.LinkByName(VethHost)
	if err != nil && !isNotFound(err) {
		return fmt.Errorf("find %s: %w", VethHost, err)
	}
	if _, perr := nh.LinkByName(VethGateway); host == nil || perr != nil {
		if host != nil {
			_ = netlink.LinkDel(host)
		}
		v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: VethHost, MTU: mtu}, PeerName: VethGateway, PeerNamespace: netlink.NsFd(d.gw.Fd())}
		if err := netlink.LinkAdd(v); err != nil {
			return fmt.Errorf("create %s: %w", VethHost, err)
		}
		if host, err = netlink.LinkByName(VethHost); err != nil {
			return fmt.Errorf("find %s: %w", VethHost, err)
		}
	}
	peer, err := nh.LinkByName(VethGateway)
	if err != nil {
		return fmt.Errorf("find %s: %w", VethGateway, err)
	}
	for _, s := range []struct {
		h    *netlink.Handle
		l    netlink.Link
		addr netip.Addr
	}{{nil, host, d.cfg.HostAddr()}, {nh, peer, d.cfg.GatewayAddr()}} {
		h := s.h
		if h == nil {
			h = &netlink.Handle{}
		}
		if s.l.Attrs().MTU != mtu {
			if err := h.LinkSetMTU(s.l, mtu); err != nil {
				return fmt.Errorf("set %s MTU: %w", s.l.Attrs().Name, err)
			}
		}
		a := &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(s.addr.AsSlice()), Mask: net.CIDRMask(d.cfg.Link.Bits(), 32)}}
		if err := h.AddrReplace(s.l, a); err != nil {
			return fmt.Errorf("address %s on %s: %w", a, s.l.Attrs().Name, err)
		}
		if err := h.LinkSetUp(s.l); err != nil {
			return fmt.Errorf("set %s up: %w", s.l.Attrs().Name, err)
		}
	}
	return writeSysctl("net/ipv4/conf/"+VethHost+"/rp_filter", "2")
}

// claimSlot moves the slot interface into the gateway namespace. The cloud
// attaches it to the host, where nothing may use it.
func (d *Dataplane) claimSlot(nh *netlink.Handle, mac string) (netlink.Link, Status, error) {
	if l, err := nh.LinkByName(EgressLink); err == nil {
		if strings.EqualFold(l.Attrs().HardwareAddr.String(), mac) {
			return l, Status{}, nil
		}
		return nil, Status{Reason: fmt.Sprintf("%s in the gateway namespace has MAC %s, want %s", EgressLink, l.Attrs().HardwareAddr, mac)}, nil
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, Status{}, fmt.Errorf("list links: %w", err)
	}
	for _, l := range links {
		// The MAC is the slot's identity; the cloud assigns it uniquely.
		if !strings.EqualFold(l.Attrs().HardwareAddr.String(), mac) {
			continue
		}
		if err := netlink.LinkSetDown(l); err != nil {
			return nil, Status{}, fmt.Errorf("set slot interface down: %w", err)
		}
		if err := netlink.LinkSetNsFd(l, d.gw.Fd()); err != nil {
			return nil, Status{}, fmt.Errorf("move slot interface into the gateway namespace: %w", err)
		}
		moved, err := nh.LinkByIndex(l.Attrs().Index)
		if err != nil {
			moved, err = findByMAC(nh, mac)
			if err != nil {
				return nil, Status{}, err
			}
		}
		if err := nh.LinkSetName(moved, EgressLink); err != nil {
			return nil, Status{}, fmt.Errorf("rename slot interface: %w", err)
		}
		d.log.Info("slot interface moved into the gateway namespace", "mac", mac, "was", l.Attrs().Name)
		l, err := nh.LinkByName(EgressLink)
		if err != nil {
			return nil, Status{}, fmt.Errorf("find %s: %w", EgressLink, err)
		}
		return l, Status{}, nil
	}
	return nil, Status{Reason: fmt.Sprintf("slot interface %s is not attached to this node yet", mac)}, nil
}

func findByMAC(nh *netlink.Handle, mac string) (netlink.Link, error) {
	links, err := nh.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list gateway links: %w", err)
	}
	for _, l := range links {
		if strings.EqualFold(l.Attrs().HardwareAddr.String(), mac) {
			return l, nil
		}
	}
	return nil, fmt.Errorf("slot interface %s vanished during the move", mac)
}

func (d *Dataplane) configureSlot(nh *netlink.Handle, slot netlink.Link, want *agent.Desired) error {
	g := want.Gateway
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(g.Address.Addr().AsSlice()), Mask: net.CIDRMask(g.Address.Bits(), 32)}}
	if err := nh.AddrReplace(slot, addr); err != nil {
		return fmt.Errorf("address %s on %s: %w", addr, EgressLink, err)
	}
	// A load balancer's targets and the egress addresses held, one host
	// each: no route of their own.
	keep := []net.IP{addr.IP}
	if lb := g.LoadBalancer; lb != nil {
		for _, t := range lb.Targets {
			ta := &netlink.Addr{IPNet: hostPrefix(t)}
			if err := nh.AddrReplace(slot, ta); err != nil {
				return fmt.Errorf("target address %s on %s: %w", t, EgressLink, err)
			}
			keep = append(keep, ta.IP)
		}
	}
	for _, e := range g.Held {
		ea := &netlink.Addr{IPNet: hostPrefix(e)}
		if err := nh.AddrReplace(slot, ea); err != nil {
			return fmt.Errorf("egress address %s on %s: %w", e, EgressLink, err)
		}
		keep = append(keep, ea.IP)
	}
	have, err := nh.AddrList(slot, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list %s addresses: %w", EgressLink, err)
	}
	for i := range have {
		if !slices.ContainsFunc(keep, have[i].IP.Equal) {
			if err := nh.AddrDel(slot, &have[i]); err != nil {
				return fmt.Errorf("remove stale address from %s: %w", EgressLink, err)
			}
		}
	}
	if err := d.gw.Do(func() error { return slotIPv6(g.NAT64.IsValid()) }); err != nil {
		return err
	}
	if err := nh.LinkSetUp(slot); err != nil {
		return fmt.Errorf("set %s up: %w", EgressLink, err)
	}
	if err := d.gw.Do(func() error {
		if err := writeSysctl("net/ipv4/conf/"+EgressLink+"/rp_filter", "1"); err != nil {
			return err
		}
		// The reverse-path check honors routedMark (see gatewayRuleset).
		return writeSysctl("net/ipv4/conf/"+EgressLink+"/src_valid_mark", "1")
	}); err != nil {
		return err
	}
	if err := d.routeRoutedFlows(nh, slot, g.Router, d.internetMTU(g)); err != nil {
		return err
	}
	if err := d.configureSlot6(nh, slot, g); err != nil {
		return err
	}

	peer, err := nh.LinkByName(VethGateway)
	if err != nil {
		return fmt.Errorf("find %s: %w", VethGateway, err)
	}
	host := net.IP(d.cfg.HostAddr().AsSlice())
	want4 := []netlink.Route{{Dst: defaultDst(), LinkIndex: slot.Attrs().Index, Gw: net.IP(g.Router.AsSlice()), MTU: d.internetMTU(g)}}
	for _, n := range want.Nodes {
		want4 = append(want4, netlink.Route{Dst: hostPrefix(n), LinkIndex: peer.Attrs().Index, Gw: host})
	}
	for i := range want4 {
		if err := nh.RouteReplace(&want4[i]); err != nil {
			return fmt.Errorf("gateway route %s: %w", want4[i].Dst, err)
		}
	}
	routes, err := nh.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list gateway routes: %w", err)
	}
	for i := range routes {
		r := &routes[i]
		if r.Gw == nil || r.Protocol == unix.RTPROT_KERNEL {
			continue // connected routes belong to the addresses
		}
		if !slices.ContainsFunc(want4, func(w netlink.Route) bool { return dstString(w.Dst) == dstString(r.Dst) }) {
			if err := nh.RouteDel(r); err != nil {
				return fmt.Errorf("remove stale gateway route %s: %w", dstString(r.Dst), err)
			}
		}
	}
	return nil
}

// internetMTU is the MTU of the routes to the internet: with a load
// balancer, the slot interface carries jumbo frames from it, but the
// internet carries 1500 bytes. A packet too big for it is fragmented, or
// refused with an ICMP error, here rather than lost beyond the VPC. Without
// a load balancer the interface's own MTU (0) stays in force.
func (d *Dataplane) internetMTU(g *agent.GatewayRole) int {
	if g.LoadBalancer == nil {
		return 0
	}
	return int(d.cfg.MSS) + 40
}

// routeRoutedFlows sends flows carrying routedMark, those a VPC route table
// sent to the slot, back out the slot in both directions. The table and rule
// live in the gateway namespace, so they take the agent's first table and
// rule priority without meeting the host's.
func (d *Dataplane) routeRoutedFlows(nh *netlink.Handle, slot netlink.Link, router netip.Addr, mtu int) error {
	r := netlink.Route{Table: d.cfg.TableBase, Dst: defaultDst(), LinkIndex: slot.Attrs().Index, Gw: net.IP(router.AsSlice()), MTU: mtu}
	if err := nh.RouteReplace(&r); err != nil {
		return fmt.Errorf("gateway route for routed flows: %w", err)
	}
	have, err := nh.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list gateway rules: %w", err)
	}
	mask := uint32(routedMark)
	want := netlink.NewRule()
	want.Priority, want.Table, want.Mark, want.Mask, want.Family = d.cfg.RulePriority, d.cfg.TableBase, routedMark, &mask, unix.AF_INET
	if slices.ContainsFunc(have, func(r netlink.Rule) bool { return ruleKey(&r) == ruleKey(want) }) {
		return nil
	}
	if err := nh.RuleAdd(want); err != nil {
		return fmt.Errorf("gateway rule for routed flows: %w", err)
	}
	return nil
}

// removeGateway undoes the gateway role. The namespace stays while the slot
// interface is still inside it: removing it would hand the interface back to
// the host. The controller detaches the interface first.
func (d *Dataplane) removeGateway() error {
	// The probe responder goes with the link.
	if l, err := netlink.LinkByName(VethHost); err == nil {
		if err := netlink.LinkDel(l); err != nil {
			return fmt.Errorf("remove %s: %w", VethHost, err)
		}
	}
	d.closeResponder()
	d.closeXlat()
	d.closeGWLB()
	if d.gw == nil {
		return nil
	}
	nh, err := netlink.NewHandleAt(d.gw.ns)
	if err != nil {
		return fmt.Errorf("netlink in gateway namespace: %w", err)
	}
	defer nh.Close()
	// The load balancer's programs stop at once; the slot waits for the
	// cloud to detach it.
	if slot, err := nh.LinkByName(EgressLink); err == nil {
		if err := d.removeGWLB(nh, slot); err != nil {
			return err
		}
	}
	links, err := nh.LinkList()
	if err != nil {
		return fmt.Errorf("list gateway links: %w", err)
	}
	for _, l := range links {
		// Only an Ethernet device with a real address can be the slot; the
		// kernel's fallback tunnel devices (tunl0, gre0, ...) have none.
		// The translator device is the agent's own.
		if mac := l.Attrs().HardwareAddr; l.Attrs().Name != VethGateway && l.Attrs().Name != XlatLink && len(mac) == 6 && !bytes.Equal(mac, make([]byte, 6)) {
			d.log.Info("gateway namespace still holds the slot interface; waiting for it to be detached", "link", l.Attrs().Name)
			return nil
		}
	}
	// An agent that cannot mount on the host leaves the namespace pinned,
	// empty, for the next time this node serves.
	release := d.gw.remove
	if !d.cfg.HostMounts {
		release = func() error {
			err := d.gw.reset()
			return errors.Join(err, d.gw.Close())
		}
	}
	if err := release(); err != nil {
		return err
	}
	d.gw = nil
	return nil
}

// Teardown removes every kernel object the agent owns except a gateway
// namespace that still holds a slot interface. It is for uninstall.
func (d *Dataplane) Teardown() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// The fast path goes first: it hands packets to the rules removed next.
	errs := []error{d.removeEBPF()}
	errs = append(errs, d.removeGateway(), d.syncRules(netlink.FAMILY_V4, nil), d.pruneRoutes(netlink.FAMILY_V4, nil))
	if ipv6Available() {
		errs = append(errs, d.syncRules(netlink.FAMILY_V6, nil), d.pruneRoutes(netlink.FAMILY_V6, nil))
	}
	if c, err := nftables.New(); err == nil {
		c.DelTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: TableName})
		if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("remove nftables table: %w", err))
		}
		deleteSlotGuard(c)
		if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) && !isNoTable(err) {
			errs = append(errs, fmt.Errorf("remove the slot guard table: %w", err))
		}
		if ipv6Available() {
			deleteTable6(c)
			if err := c.Flush(); err != nil && !isNoTable(err) {
				errs = append(errs, fmt.Errorf("remove ip6 nftables table: %w", err))
			}
		}
	}
	for _, name := range []string{TunnelLink, NextTunnelLink} {
		if l, err := netlink.LinkByName(name); err == nil {
			if err := netlink.LinkDel(l); err != nil {
				errs = append(errs, fmt.Errorf("remove %s: %w", name, err))
			}
		}
	}
	errs = append(errs, d.removeWireGuard(nil))
	if err := os.Remove(d.cfg.StateDir + "/" + keyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove WireGuard key: %w", err))
	}
	errs = append(errs, SaveRole(d.cfg.StateDir, ""))
	if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, anyMark{d.cfg.MarkMask}); err != nil {
		errs = append(errs, fmt.Errorf("flush steered flows: %w", err))
	}
	if ipv6Available() {
		if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET6, anyMark{d.cfg.MarkMask}); err != nil {
			errs = append(errs, fmt.Errorf("flush steered NAT64 flows: %w", err))
		}
	}
	if err := os.Remove(d.cfg.StateDir + "/" + marksFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove mark table: %w", err))
	}
	return errors.Join(errs...)
}
