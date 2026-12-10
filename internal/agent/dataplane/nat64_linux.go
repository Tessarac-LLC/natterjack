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
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// nat64Object is bpf/nat64.c, built by `make bpf`.
//
//go:embed bpf/nat64_bpfel.o
var nat64Object []byte

// The addresses NAT64 uses inside the gateway namespace. None of them is
// ever seen outside it: flows are translated to Xlat6 on the way into the
// translator and from Xlat4 to the slot's address on the way out, and back
// for replies.
var (
	// Xlat6 is the address NAT66 gives every flow bound for the NAT64
	// prefix, and the source of the gateway's own NAT64 self-test.
	Xlat6 = netip.MustParseAddr("fd6e:6a36:3400::2")
	// Xlat4 is Xlat6's IPv4 form (RFC 7335 reserves 192.0.0.0/29 for
	// translators' own addresses). It routes to the translator device.
	Xlat4 = netip.MustParseAddr("192.0.0.2")
	// xlatDevAddr is the translator device's own IPv4 address: reverse
	// path filtering drops packets arriving on an interface without one.
	xlatDevAddr = netip.MustParseAddr("192.0.0.1")
	// NodePrefix6 holds the address each source node translates its NAT64
	// flows to before they enter the tunnel: the node's IPv4 address in the
	// last 32 bits. Gateways return replies to it through the tunnel, as
	// they do to the node's IPv4 address.
	NodePrefix6 = netip.MustParsePrefix("fd6e:6a36:3400:1::/96")
)

// WellKnownPrefix is the NAT64 prefix of RFC 6052, the one DNS64 resolvers
// (the AWS Route 53 Resolver among them) synthesize addresses in.
var WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// NodeAddr6 is the address a node with IPv4 address n gives its NAT64 flows.
func NodeAddr6(n netip.Addr) netip.Addr {
	return embed(NodePrefix6, n)
}

// embed puts an IPv4 address in the last 32 bits of a /96 prefix.
func embed(p netip.Prefix, a netip.Addr) netip.Addr {
	b := p.Addr().As16()
	v := a.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b)
}

// Embedded is the IPv4 address in the last 32 bits of an IPv6 address.
func Embedded(a netip.Addr) netip.Addr {
	b := a.As16()
	return netip.AddrFrom4([4]byte(b[12:]))
}

// ValidNAT64Prefix reports why p cannot be a NAT64 prefix: the translator
// embeds IPv4 addresses in the last 32 bits, so only a /96 works.
func ValidNAT64Prefix(p netip.Prefix) error {
	if !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p.Masked() != p {
		return fmt.Errorf("NAT64 prefix %s must be an IPv6 /96 network", p)
	}
	for _, own := range []netip.Prefix{NodePrefix6, netip.PrefixFrom(Xlat6, 128)} {
		if p.Overlaps(own) {
			return fmt.Errorf("NAT64 prefix %s overlaps %s, which the gateway uses itself", p, own)
		}
	}
	return nil
}

// xlatParams are what the translator program is loaded with.
type xlatParams struct {
	ifindex int
	mac     string
	prefix  netip.Prefix
}

// applyXlat sets up the translator device in the gateway namespace for
// prefix: its addresses, its routes and the translator on its egress.
func (d *Dataplane) applyXlat(nh *netlink.Handle, prefix netip.Prefix) error {
	if err := ValidNAT64Prefix(prefix); err != nil {
		return err
	}
	l, err := nh.LinkByName(XlatLink)
	if err != nil && !isNotFound(err) {
		return fmt.Errorf("find %s: %w", XlatLink, err)
	}
	if l != nil {
		if _, ok := l.(*netlink.Dummy); !ok {
			if err := nh.LinkDel(l); err != nil {
				return fmt.Errorf("replace %s: %w", XlatLink, err)
			}
			l = nil
		}
	}
	if l == nil {
		// A dummy device takes no packets of its own: everything it sends
		// is the translator's, which hands it back in through its ingress.
		if err := nh.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: XlatLink, MTU: geneveMaxMTU}}); err != nil {
			return fmt.Errorf("create %s: %w", XlatLink, err)
		}
		if l, err = nh.LinkByName(XlatLink); err != nil {
			return fmt.Errorf("find %s: %w", XlatLink, err)
		}
	}
	if err := d.gw.Do(func() error {
		for k, v := range map[string]string{
			"net/ipv6/conf/" + XlatLink + "/disable_ipv6": "0",
			"net/ipv6/conf/" + XlatLink + "/accept_dad":   "0",
			"net/ipv4/conf/" + XlatLink + "/rp_filter":    "1",
		} {
			if err := writeSysctl(k, v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, a := range []netip.Prefix{netip.PrefixFrom(xlatDevAddr, 32), netip.PrefixFrom(Xlat6, 128)} {
		addr := &netlink.Addr{IPNet: ipNet(a), Flags: unix.IFA_F_NODAD}
		if err := nh.AddrReplace(l, addr); err != nil {
			return fmt.Errorf("address %s on %s: %w", a, XlatLink, err)
		}
	}
	if err := nh.LinkSetUp(l); err != nil {
		return fmt.Errorf("set %s up: %w", XlatLink, err)
	}
	for _, r := range []netlink.Route{
		{Dst: ipNet(netip.PrefixFrom(Xlat4, 32)), LinkIndex: l.Attrs().Index, Scope: unix.RT_SCOPE_LINK},
		{Dst: ipNet(prefix), LinkIndex: l.Attrs().Index, Scope: unix.RT_SCOPE_LINK},
	} {
		if err := nh.RouteReplace(&r); err != nil {
			return fmt.Errorf("translator route %s: %w", r.Dst, err)
		}
	}
	// A prefix the pool no longer uses must stop routing to the translator.
	routes, err := nh.RouteList(l, netlink.FAMILY_V6)
	if err != nil {
		return fmt.Errorf("list %s routes: %w", XlatLink, err)
	}
	for i := range routes {
		r := &routes[i]
		if r.Dst == nil || r.Protocol == unix.RTPROT_KERNEL || r.Dst.String() == ipNet(prefix).String() {
			continue
		}
		if r.Dst.IP.IsLinkLocalUnicast() || r.Dst.IP.IsMulticast() || netip.MustParsePrefix(r.Dst.String()).Addr() == Xlat6 {
			continue
		}
		if err := nh.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove stale translator route %s: %w", r.Dst, err)
		}
	}
	return d.attachXlat(nh, l, xlatParams{ifindex: l.Attrs().Index, mac: l.Attrs().HardwareAddr.String(), prefix: prefix})
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// attachXlat loads the translator for this device and prefix, unless the
// one this process loaded already matches, and puts it on the device's
// egress. Replacing the filter swaps the program in one step, and the kernel
// keeps it attached while the agent restarts.
func (d *Dataplane) attachXlat(nh *netlink.Handle, l netlink.Link, want xlatParams) error {
	if d.xlat == nil || d.xlatParams != want {
		coll, err := loadXlat(l, want)
		if err != nil {
			return err
		}
		d.closeXlat()
		d.xlat, d.xlatParams = coll, want
	}
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: l.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	}
	if err := nh.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact to %s: %w", XlatLink, err)
	}
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: l.Attrs().Index, Parent: netlink.HANDLE_MIN_EGRESS,
			Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Fd: d.xlat.Programs["nj_xlat"].FD(), Name: "nj_xlat", DirectAction: true,
	}
	if err := nh.FilterReplace(filter); err != nil {
		return fmt.Errorf("attach the NAT64 translator to %s: %w", XlatLink, err)
	}
	return nil
}

func loadXlat(l netlink.Link, p xlatParams) (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(nat64Object))
	if err != nil {
		return nil, fmt.Errorf("read the NAT64 translator: %w", err)
	}
	mac := l.Attrs().HardwareAddr
	if len(mac) != 6 {
		return nil, fmt.Errorf("%s has no Ethernet address", XlatLink)
	}
	p16 := p.prefix.Addr().As16()
	for name, v := range map[string]any{
		"xlat_ifindex": uint32(l.Attrs().Index), //nolint:gosec // interface indexes are positive int32s
		"xlat_mac":     [6]byte(mac),
		"prefix6":      [12]byte(p16[:12]),
		"xlat6":        Xlat6.As16(),
		"xlat4":        Xlat4.As4(),
	} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load the NAT64 translator: %w\n%+v", err, ve)
		}
		return nil, fmt.Errorf("load the NAT64 translator: %w", err)
	}
	return coll, nil
}

// XlatStats are the translator's packet counters, summed over CPUs.
type XlatStats struct{ SixToFour, FourToSix, Dropped uint64 }

// xlatStats reads the counters of the translator this process loaded.
func (d *Dataplane) xlatStats() (XlatStats, error) {
	if d.xlat == nil {
		return XlatStats{}, nil
	}
	var out [3]uint64
	for i := range out {
		var per []uint64
		if err := d.xlat.Maps["nj_xlat_stats"].Lookup(uint32(i), &per); err != nil { //nolint:gosec // i < 3
			return XlatStats{}, fmt.Errorf("read the NAT64 translator's counters: %w", err)
		}
		for _, v := range per {
			out[i] += v
		}
	}
	return XlatStats{SixToFour: out[0], FourToSix: out[1], Dropped: out[2]}, nil
}

// removeXlat takes the translator device away; its program and routes go
// with it.
func (d *Dataplane) removeXlat(nh *netlink.Handle) error {
	d.closeXlat()
	l, err := nh.LinkByName(XlatLink)
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find %s: %w", XlatLink, err)
	}
	if err := nh.LinkDel(l); err != nil {
		return fmt.Errorf("remove %s: %w", XlatLink, err)
	}
	return nil
}

func (d *Dataplane) closeXlat() {
	if d.xlat != nil {
		d.xlat.Close()
		d.xlat = nil
	}
}
