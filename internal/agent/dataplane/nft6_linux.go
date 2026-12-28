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
	"math/big"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// The IPv6 twin of each table, for NAT64 flows. The ip and ip6 tables share
// a name: nftables keeps them apart by family.

// replaceTable6 starts a transaction that replaces the ip6 table in place
// (refreshTable).
func replaceTable6(c *nftables.Conn, mask uint32, whole bool) *ruleset {
	return refreshTable(c, nftables.TableFamilyIPv6, TableName, mask, whole)
}

// deleteTable6 removes the ip6 table, if it is there.
func deleteTable6(c *nftables.Conn) {
	t := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: TableName}
	c.AddTable(t)
	c.DelTable(t)
}

func (r *ruleset) addrSet6(name string, addrs []netip.Addr) (*nftables.Set, error) {
	s := &nftables.Set{Table: r.t, Name: name, KeyType: nftables.TypeIP6Addr}
	var el []nftables.SetElement
	for _, a := range addrs {
		if a.Is6() && !a.Is4In6() {
			b := a.As16()
			el = append(el, nftables.SetElement{Key: b[:]})
		}
	}
	if err := r.addSet(s, el); err != nil {
		return nil, fmt.Errorf("set %s: %w", name, err)
	}
	return s, nil
}

func (r *ruleset) prefixSet6(name string, prefixes []netip.Prefix) (*nftables.Set, error) {
	s := &nftables.Set{Table: r.t, Name: name, KeyType: nftables.TypeIP6Addr, Interval: true}
	if err := r.addSet(s, intervals6(prefixes)); err != nil {
		return nil, fmt.Errorf("set %s: %w", name, err)
	}
	return s, nil
}

// intervals6 is intervals for IPv6 prefixes.
func intervals6(prefixes []netip.Prefix) []nftables.SetElement {
	type rng struct{ lo, hi *big.Int }
	one := big.NewInt(1)
	maxAddr := new(big.Int).Sub(new(big.Int).Lsh(one, 128), one)
	var rs []rng
	for _, p := range prefixes {
		if !p.Addr().Is6() || p.Addr().Is4In6() {
			continue
		}
		p = p.Masked()
		b := p.Addr().As16()
		lo := new(big.Int).SetBytes(b[:])
		size := new(big.Int).Lsh(one, uint(128-p.Bits())) //nolint:gosec // 0 <= bits <= 128
		rs = append(rs, rng{lo, new(big.Int).Sub(new(big.Int).Add(lo, size), one)})
	}
	slices.SortFunc(rs, func(a, b rng) int { return a.lo.Cmp(b.lo) })
	var merged []rng
	for _, r := range rs {
		if n := len(merged); n > 0 && r.lo.Cmp(new(big.Int).Add(merged[n-1].hi, one)) <= 0 {
			if r.hi.Cmp(merged[n-1].hi) > 0 {
				merged[n-1].hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	key := func(v *big.Int) []byte {
		b := make([]byte, 16)
		return v.FillBytes(b)
	}
	var el []nftables.SetElement
	if len(merged) > 0 && merged[0].lo.Sign() != 0 {
		el = append(el, nftables.SetElement{Key: key(big.NewInt(0)), IntervalEnd: true})
	}
	for _, r := range merged {
		el = append(el, nftables.SetElement{Key: key(r.lo)})
		if r.hi.Cmp(maxAddr) != 0 {
			el = append(el, nftables.SetElement{Key: key(new(big.Int).Add(r.hi, one)), IntervalEnd: true})
		}
	}
	return el
}

func addr6(src bool) expr.Any {
	off := uint32(24)
	if src {
		off = 8
	}
	return &expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: 16}
}

func addr6In(src bool, s *nftables.Set, in bool) []expr.Any {
	return []expr.Any{addr6(src), &expr.Lookup{SourceRegister: reg1, SetName: s.Name, SetID: s.ID, Invert: !in}}
}

func addr6Is(src bool, a netip.Addr, eq bool) []expr.Any {
	b := a.As16()
	op := expr.CmpOpEq
	if !eq {
		op = expr.CmpOpNeq
	}
	return []expr.Any{addr6(src), &expr.Cmp{Op: op, Register: reg1, Data: b[:]}}
}

// dstInPrefix96 matches a destination in a /96: its first 12 bytes.
func dstInPrefix96(p netip.Prefix) []expr.Any {
	b := p.Addr().As16()
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 12},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: b[:12]},
	}
}

func snat6(to netip.Addr) []expr.Any {
	b := to.As16()
	return []expr.Any{
		&expr.Immediate{Register: reg1, Data: b[:]},
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV6, RegAddrMin: reg1, Random: true},
	}
}

func keepSource6() []expr.Any {
	return []expr.Any{
		addr6(true),
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV6, RegAddrMin: reg1},
	}
}

// flowHash6 is flowHash over the IPv6 addresses and the ports.
func flowHash6(ring *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 8, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
		&expr.Payload{DestRegister: 12, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
		&expr.Payload{DestRegister: 16, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		&expr.Payload{DestRegister: 17, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Hash{SourceRegister: reg1, DestRegister: reg1, Length: 40, Modulus: agent.Buckets, Type: expr.HashTypeJenkins},
		&expr.Lookup{SourceRegister: reg1, SetName: ring.Name, SetID: ring.ID, IsDestRegSet: true, DestRegister: regVerdict},
	}
}

// ndOnLink accepts neighbor discovery that can only come from the link
// itself: solicitations and advertisements with a hop limit of 255.
func ndOnLink(iif string) [][]expr.Any {
	var out [][]expr.Any
	for _, typ := range []byte{135, 136} {
		out = append(out, append(append(ifIs(true, iif, true), l4(unix.IPPROTO_ICMPV6)...),
			&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{typ}},
			&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: 7, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{255}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		))
	}
	return out
}

// embedExcluded is every excluded destination as NAT64 addresses: IPv4
// prefixes embedded in each NAT64 prefix (RFC 6052 section 3.1: a
// translator never translates to a non-global address), and the IPv6 ones
// as they are.
func embedExcluded(excluded []netip.Prefix, prefixes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range excluded {
		if e.Addr().Is6() && !e.Addr().Is4In6() {
			out = append(out, e.Masked())
			continue
		}
		if !e.Addr().Is4() {
			continue
		}
		for _, p := range prefixes {
			out = append(out, netip.PrefixFrom(embed(p, e.Masked().Addr()), 96+e.Bits()))
		}
	}
	return out
}

func nat64PrefixList(m map[string]netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range m {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// hostRuleset6 is the host's ip6 table: steering of NAT64 flows, their
// translation to the node's NAT64 address and MSS clamp at the tunnel, and
// the checks on what comes out of the tunnel.
func hostRuleset6(c *nftables.Conn, d *agent.Desired, cfg Config, gatewayTunnel string, whole bool) error {
	mask := cfg.MarkMask
	r := replaceTable6(c, mask, whole)
	var nodes6 []netip.Addr
	for _, n := range d.Nodes {
		nodes6 = append(nodes6, cfg.NodeAddr6(n))
	}
	nodes, err := r.addrSet6("nodes", nodes6)
	if err != nil {
		return err
	}
	prefixes := nat64PrefixList(d.NAT64)
	excluded, err := r.prefixSet6("excluded", embedExcluded(d.Excluded, prefixes))
	if err != nil {
		return err
	}

	marks := map[uint32]string{}
	for m := range d.Gateways {
		pick, set := fmt.Sprintf("pick_%08x", m), fmt.Sprintf("set_%08x", m)
		r.rule(r.regularChain(pick), setMarkBits(true, mask, m))
		r.rule(r.regularChain(set), setMarkBits(false, mask, m))
		marks[m] = set
	}
	markMap, err := r.verdictMap("marks", marks)
	if err != nil {
		return err
	}

	// Pools that translate and are steered here.
	pools := map[string]string{}
	for _, st := range d.Steers {
		if _, ok := d.NAT64[st.Pool]; ok {
			pools[st.Pool] = ""
		}
	}
	poolNames := make([]string, 0, len(pools))
	for p := range pools {
		poolNames = append(poolNames, p)
	}
	slices.Sort(poolNames)
	for i, p := range poolNames {
		name := fmt.Sprintf("pool_%d", i)
		pools[p] = name
		ch := r.regularChain(name)
		ring, ok := d.Rings[p]
		if !ok {
			continue
		}
		elems := map[uint32]string{}
		for b, m := range ring {
			elems[uint32(b)] = fmt.Sprintf("pick_%08x", m)
		}
		rm, err := r.verdictMap(fmt.Sprintf("ring_%d", i), elems)
		if err != nil {
			return err
		}
		r.rule(ch, markBits(true, mask, expr.CmpOpEq), flowHash6(rm))
		r.rule(ch, markLookup(markMap, mask))
	}

	steer := r.regularChain("steer")
	output := r.base("output", nftables.ChainTypeRoute, nftables.ChainHookOutput, prioMangle, nil)
	for _, ch := range []*nftables.Chain{steer, output} {
		r.rule(ch, ctReply(), verdict(expr.VerdictReturn))
		r.rule(ch, markBits(false, mask, expr.CmpOpNeq), verdict(expr.VerdictReturn))
		r.rule(ch, addr6In(false, excluded, true), verdict(expr.VerdictReturn))
	}
	for i, st := range d.Steers {
		prefix, ok := d.NAT64[st.Pool]
		if !ok {
			continue
		}
		var notExcluded []expr.Any
		if ex := embedExcluded(st.Excluded, []netip.Prefix{prefix}); len(ex) > 0 {
			set, err := r.prefixSet6(fmt.Sprintf("excl_%d", i), ex)
			if err != nil {
				return err
			}
			notExcluded = addr6In(false, set, false)
		}
		if len(st.Sources6) > 0 {
			src, err := r.addrSet6(fmt.Sprintf("src_%d", i), st.Sources6)
			if err != nil {
				return err
			}
			r.rule(steer, addr6In(true, src, true), dstInPrefix96(prefix), notExcluded, jump(pools[st.Pool]))
		}
		if st.Node {
			r.rule(output, dstInPrefix96(prefix), notExcluded, jump(pools[st.Pool]))
		}
	}

	// As for IPv4: new flows out of a tunnel come only from cluster nodes,
	// and none out of a device to a gateway.
	pre := r.base("prerouting", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, prioMangle, nil)
	for _, link := range append(cfg.GeneveLinks(), WireGuardLink) {
		r.rule(pre, ifIs(true, link, true), ctOriginal(), addr6In(true, nodes, false), verdict(expr.VerdictDrop))
	}
	r.rule(pre, ifWireGuard(true), ctOriginal(), verdict(expr.VerdictDrop))
	r.rule(pre, jump("steer"))

	fwd := r.base("forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter-10, nil)
	for _, link := range append(cfg.GeneveLinks(), WireGuardLink) {
		if link == gatewayTunnel || (gatewayTunnel == TunnelLink && link == NextTunnelLink) {
			r.rule(fwd, ifIs(true, link, true), ctOriginal(), ifIs(false, VethHost, false), verdict(expr.VerdictDrop))
		} else {
			r.rule(fwd, ifIs(true, link, true), ctOriginal(), verdict(expr.VerdictDrop))
		}
	}

	if d.NodeIP.IsValid() {
		self := cfg.NodeAddr6(d.NodeIP)
		post := r.base("postrouting", nftables.ChainTypeNAT, nftables.ChainHookPostrouting, prioSrcNAT-10, nil)
		// Every GENEVE device sends: a node sends to a peer's next tunnel port
		// through its own.
		for _, link := range append(cfg.GeneveLinks(), VethHost) {
			r.rule(post, markBits(false, mask, expr.CmpOpNeq), ifIs(false, link, true), snat6(self))
		}
		r.rule(post, markBits(false, mask, expr.CmpOpNeq), ifWireGuard(false), snat6(self))
		for _, link := range gatewayLinks(cfg, gatewayTunnel) {
			r.rule(post, ifIs(true, link, true), ifIs(false, VethHost, true), keepSource6())
		}
	}
	mss := r.base("mss", nftables.ChainTypeFilter, nftables.ChainHookPostrouting, prioMangle, nil)
	for _, link := range cfg.GeneveLinks() {
		r.rule(mss, ifIs(false, link, true), tcpSyn(), clampToRoute())
	}
	r.rule(mss, ifWireGuard(false), tcpSyn(), clampToRoute())
	if err := r.resetRules(true); err != nil {
		return err
	}
	r.finish()
	return nil
}

// gatewayRuleset6 is the gateway namespace's ip6 table: only NAT64 flows
// from cluster nodes through the veth, or from the VPC through the slot, go
// in, and only into the translator, after NAT66; nothing enters from the
// internet. Without NAT64 the namespace has no ip6 table and no IPv6.
func gatewayRuleset6(c *nftables.Conn, d *agent.Desired, cfg Config, whole bool) error {
	g := d.Gateway
	r := replaceTable6(c, 0, whole)
	var nodes6 []netip.Addr
	for _, n := range d.Nodes {
		nodes6 = append(nodes6, cfg.NodeAddr6(n))
	}
	nodes, err := r.addrSet6("nodes", nodes6)
	if err != nil {
		return err
	}
	excluded, err := r.prefixSet6("excluded", embedExcluded(d.Excluded, []netip.Prefix{g.NAT64}))
	if err != nil {
		return err
	}
	routed, err := r.prefixSet6("routed", g.Routed)
	if err != nil {
		return err
	}
	drop := nftables.ChainPolicyDrop

	pre := r.base("prerouting", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, prioMangle, nil)
	r.rule(pre, ifIs(true, EgressLink, true), ctOriginal(), addr6In(true, routed, true), setMarkBits(true, routedMark, routedMark))
	r.rule(pre, markBits(true, routedMark, expr.CmpOpNeq), setMarkBits(false, routedMark, routedMark))

	input := r.base("input", nftables.ChainTypeFilter, nftables.ChainHookInput, prioFilter, &drop)
	r.rule(input, ctEstablished(), verdict(expr.VerdictAccept))
	r.rule(input, ifIs(true, "lo", true), verdict(expr.VerdictAccept))
	for _, link := range []string{VethGateway, EgressLink} {
		for _, rule := range ndOnLink(link) {
			r.rule(input, rule)
		}
	}

	fwd := r.base("forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter, &drop)
	r.rule(fwd, ctEstablished(), verdict(expr.VerdictAccept))
	toXlat := append(append(ifIs(false, XlatLink, true), dstInPrefix96(g.NAT64)...), addr6In(false, excluded, false)...)
	r.rule(fwd, ifIs(true, VethGateway, true), addr6In(true, nodes, true), toXlat, verdict(expr.VerdictAccept))
	r.rule(fwd, ifIs(true, EgressLink, true), addr6In(true, routed, true), toXlat, verdict(expr.VerdictAccept))

	// The IPv4 MSS ceiling, less the 20 bytes the IPv6 header adds.
	mss := r.base("mss", nftables.ChainTypeFilter, nftables.ChainHookForward, prioMangle, nil)
	r.rule(mss, ifIs(false, XlatLink, true), tcpSyn(), clampTo(cfg.MSS-20))

	post := r.base("postrouting", nftables.ChainTypeNAT, nftables.ChainHookPostrouting, prioSrcNAT, nil)
	r.rule(post, ifIs(false, XlatLink, true), addr6Is(true, cfg.Xlat6, false), snat6(cfg.Xlat6))
	r.finish()
	return nil
}

// isNoTable reports the error deleting a table that is not there gives.
func isNoTable(err error) bool {
	return errors.Is(err, unix.ENOENT) || bytes.Contains([]byte(fmt.Sprint(err)), []byte("no such file"))
}
