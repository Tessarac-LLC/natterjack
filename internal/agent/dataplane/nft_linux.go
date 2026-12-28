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
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// Registers as the kernel numbers them: 0 is the verdict, 1-4 are 16-byte
// registers, 8-23 their 4-byte views. Register 2 starts at view 12.
const (
	regVerdict = 0
	reg1       = 1
	reg2       = 2
)

// Conntrack directions, as the ct direction key returns them.
const (
	ctDirOriginal = 0
	ctDirReply    = 1
)

// ruleset collects one table's objects for one atomic transaction.
type ruleset struct {
	c     *nftables.Conn
	t     *nftables.Table
	mask  uint32
	chain map[string]*nftables.Chain
	// The chains (base ones in hooked) and sets the table has now, by name,
	// until the transaction adds them again or finish removes them.
	hooked  map[string]*nftables.Chain
	regular map[string]*nftables.Chain
	sets    map[string]*nftables.Set
}

// replaceTable starts a transaction that replaces the agent's ip table, in
// place unless whole.
func replaceTable(c *nftables.Conn, mask uint32, whole bool) *ruleset {
	return refreshTable(c, nftables.TableFamilyIPv4, TableName, mask, whole)
}

// refreshTable starts a transaction that replaces a table's contents in
// place, so that no packet looks up a set with nothing in it, whatever
// moment it arrives:
//
//   - every rule goes, and the caller adds the rules anew;
//   - a chain the caller adds again is the same chain, and a base chain
//     stays registered on its hook;
//   - a set the caller adds again is the same set, its elements replaced;
//   - finish removes the chains and sets the caller did not add again.
//
// A packet that entered a chain before the transaction committed may still
// run the old rules, and the sets those rules name are looked up with the
// elements of the generation current at the lookup. When the table was
// deleted and added back, as the agent once did on every apply, those sets
// were deleted with it and had no element in the new generation: such a
// packet found its flow in no ring, no mark map and no address set, and a
// new connection's first packet left unsteered, or was refused, and the
// connection failed. Every apply on every node risked it, and an agent
// restart, which makes every agent apply many times, made it likely.
//
// A table that does not exist yet, or cannot be read, is replaced whole, as
// it is when whole is set: for a table the kernel would not update in place
// (applyTables).
func refreshTable(c *nftables.Conn, family nftables.TableFamily, name string, mask uint32, whole bool) *ruleset {
	t := &nftables.Table{Family: family, Name: name}
	r := &ruleset{
		c: c, t: t, mask: mask, chain: map[string]*nftables.Chain{},
		hooked: map[string]*nftables.Chain{}, regular: map[string]*nftables.Chain{}, sets: map[string]*nftables.Set{},
	}
	chains, sets, err := tableContents(c, t)
	c.AddTable(t)
	if err != nil || whole {
		// Adding the table first makes the delete valid when it does not
		// exist yet.
		c.DelTable(t)
		c.AddTable(t)
		return r
	}
	// Rules first: until they go, they hold the sets and chains they use.
	c.FlushTable(t)
	for _, ch := range chains {
		if ch.Hooknum != nil {
			r.hooked[ch.Name] = ch
		} else {
			r.regular[ch.Name] = ch
		}
	}
	for _, s := range sets {
		if !s.Anonymous {
			r.sets[s.Name] = s
		}
	}
	return r
}

// tableContents lists the chains and sets of t, or fails when t does not
// exist.
func tableContents(c *nftables.Conn, t *nftables.Table) ([]*nftables.Chain, []*nftables.Set, error) {
	if _, err := c.ListTableOfFamily(t.Name, t.Family); err != nil {
		return nil, nil, fmt.Errorf("read table %s: %w", t.Name, err)
	}
	// The library lists the chains of a whole family, not of one table.
	all, err := c.ListChainsOfTableFamily(t.Family)
	if err != nil {
		return nil, nil, fmt.Errorf("list the chains of table %s: %w", t.Name, err)
	}
	var chains []*nftables.Chain
	for _, ch := range all {
		if ch.Table != nil && ch.Table.Name == t.Name {
			ch.Table = t
			chains = append(chains, ch)
		}
	}
	sets, err := c.GetSets(t)
	if err != nil {
		return nil, nil, fmt.Errorf("list the sets of table %s: %w", t.Name, err)
	}
	return chains, sets, nil
}

// base adds a base chain, or keeps the one of that name on its hook: a
// chain on another hook or at another priority, from another release, is
// replaced.
func (r *ruleset) base(name string, typ nftables.ChainType, hook *nftables.ChainHook, prio int32, policy *nftables.ChainPolicy) *nftables.Chain {
	if policy == nil {
		// Explicit, so a kept chain takes it too.
		accept := nftables.ChainPolicyAccept
		policy = &accept
	}
	want := &nftables.Chain{
		Name: name, Table: r.t, Type: typ, Hooknum: hook, Priority: nftables.ChainPriorityRef(nftables.ChainPriority(prio)), Policy: policy,
	}
	if old, ok := r.hooked[name]; ok {
		delete(r.hooked, name)
		if !sameHook(old, want) {
			r.c.DelChain(old)
		}
	}
	ch := r.c.AddChain(want)
	r.chain[name] = ch
	return ch
}

// sameHook reports whether two base chains sit on the same hook, at the
// same priority, with the same type: the kernel keeps a chain registered
// through an update only then.
func sameHook(a, b *nftables.Chain) bool {
	return a.Type == b.Type && a.Hooknum != nil && b.Hooknum != nil && *a.Hooknum == *b.Hooknum &&
		a.Priority != nil && b.Priority != nil && *a.Priority == *b.Priority
}

// finish removes the sets and chains the table had and the transaction did
// not add again: sets first, since a map's elements may jump to a chain.
func (r *ruleset) finish() {
	for _, s := range r.sets {
		r.c.DelSet(s)
	}
	for _, m := range []map[string]*nftables.Chain{r.regular, r.hooked} {
		for _, ch := range m {
			r.c.DelChain(ch)
		}
	}
	r.sets, r.regular, r.hooked = map[string]*nftables.Set{}, map[string]*nftables.Chain{}, map[string]*nftables.Chain{}
}

// regularChain adds a regular chain, or keeps the one of that name.
func (r *ruleset) regularChain(name string) *nftables.Chain {
	delete(r.regular, name)
	ch := r.c.AddChain(&nftables.Chain{Name: name, Table: r.t})
	r.chain[name] = ch
	return ch
}

// addSet adds a set with exactly elems, or keeps the set of that name and
// replaces its elements: at every moment one copy of each element is live,
// the old one or the new. A set of another kind, from another release, is
// replaced.
func (r *ruleset) addSet(s *nftables.Set, elems []nftables.SetElement) error {
	if old, ok := r.sets[s.Name]; ok {
		delete(r.sets, s.Name)
		if sameKind(old, s) {
			r.c.FlushSet(old)
		} else {
			r.c.DelSet(old)
		}
	}
	return r.c.AddSet(s, elems) //nolint:wrapcheck // callers name the set
}

// sameKind reports whether an existing set can be kept for s: the same
// flags, key and data. The library reads a verdict map's data type into its
// key type, so a verdict map's key is not compared: the agent's maps all map
// marks to verdicts.
func sameKind(old, s *nftables.Set) bool {
	if old.IsMap != s.IsMap || old.Interval != s.Interval || old.Concatenation != s.Concatenation ||
		old.HasTimeout != s.HasTimeout || old.Dynamic != s.Dynamic || old.Constant != s.Constant {
		return false
	}
	if s.IsMap {
		return s.DataType.GetNFTMagic() == nftables.TypeVerdict.GetNFTMagic() &&
			(old.KeyType.GetNFTMagic() == nftables.TypeVerdict.GetNFTMagic() || old.DataType.GetNFTMagic() == nftables.TypeVerdict.GetNFTMagic())
	}
	return old.KeyType.GetNFTMagic() == s.KeyType.GetNFTMagic() && old.KeyType.Bytes == s.KeyType.Bytes
}

func (r *ruleset) rule(ch *nftables.Chain, exprs ...[]expr.Any) {
	var all []expr.Any
	for _, e := range exprs {
		all = append(all, e...)
	}
	r.c.AddRule(&nftables.Rule{Table: r.t, Chain: ch, Exprs: all})
}

func (r *ruleset) addrSet(name string, addrs []netip.Addr) (*nftables.Set, error) {
	s := &nftables.Set{Table: r.t, Name: name, KeyType: nftables.TypeIPAddr}
	var el []nftables.SetElement
	for _, a := range addrs {
		b := a.As4()
		el = append(el, nftables.SetElement{Key: b[:]})
	}
	if err := r.addSet(s, el); err != nil {
		return nil, fmt.Errorf("set %s: %w", name, err)
	}
	return s, nil
}

func (r *ruleset) prefixSet(name string, prefixes []netip.Prefix) (*nftables.Set, error) {
	s := &nftables.Set{Table: r.t, Name: name, KeyType: nftables.TypeIPAddr, Interval: true}
	if err := r.addSet(s, intervals(prefixes)); err != nil {
		return nil, fmt.Errorf("set %s: %w", name, err)
	}
	return s, nil
}

func (r *ruleset) verdictMap(name string, elems map[uint32]string) (*nftables.Set, error) {
	s := &nftables.Set{Table: r.t, Name: name, IsMap: true, KeyType: nftables.TypeMark, DataType: nftables.TypeVerdict}
	keys := make([]uint32, 0, len(elems))
	for k := range elems {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var el []nftables.SetElement
	for _, k := range keys {
		el = append(el, nftables.SetElement{Key: binaryutil.NativeEndian.PutUint32(k), VerdictData: &expr.Verdict{Kind: expr.VerdictJump, Chain: elems[k]}})
	}
	if err := r.addSet(s, el); err != nil {
		return nil, fmt.Errorf("map %s: %w", name, err)
	}
	return s, nil
}

// intervals turns prefixes into the disjoint, sorted ranges an interval set
// needs: overlapping or adjacent prefixes are merged.
func intervals(prefixes []netip.Prefix) []nftables.SetElement {
	type rng struct{ lo, hi uint32 }
	var rs []rng
	for _, p := range prefixes {
		if !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		lo := binary.BigEndian.Uint32(p.Addr().AsSlice())
		hi := lo | (uint32(1)<<(32-p.Bits()) - 1)
		if p.Bits() == 0 {
			hi = ^uint32(0)
		}
		rs = append(rs, rng{lo, hi})
	}
	slices.SortFunc(rs, func(a, b rng) int { return int(int64(a.lo) - int64(b.lo)) })
	var merged []rng
	for _, r := range rs {
		if n := len(merged); n > 0 && uint64(r.lo) <= uint64(merged[n-1].hi)+1 {
			merged[n-1].hi = max(merged[n-1].hi, r.hi)
			continue
		}
		merged = append(merged, r)
	}
	be := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	var el []nftables.SetElement
	if len(merged) > 0 && merged[0].lo != 0 {
		el = append(el, nftables.SetElement{Key: be(0), IntervalEnd: true})
	}
	for _, r := range merged {
		el = append(el, nftables.SetElement{Key: be(r.lo)})
		if r.hi != ^uint32(0) {
			el = append(el, nftables.SetElement{Key: be(r.hi + 1), IntervalEnd: true})
		}
	}
	return el
}

// Expression builders, each mirroring what nft itself generates.

func native(v uint32) []byte { return binaryutil.NativeEndian.PutUint32(v) }

func ifname(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}

func verdict(kind expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: kind}} }

func jump(chain string) []expr.Any {
	return []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: chain}}
}

func ctReply() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeyDIRECTION},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{ctDirReply}},
	}
}

func ctOriginal() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeyDIRECTION},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{ctDirOriginal}},
	}
}

func ctEstablished() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: native(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: native(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: reg1, Data: native(0)},
	}
}

// markBits loads the masked meta mark (or ct mark) and compares it with 0.
func markBits(ct bool, mask uint32, op expr.CmpOp) []expr.Any {
	return append(loadMarkBits(ct, mask), &expr.Cmp{Op: op, Register: reg1, Data: native(0)})
}

func loadMarkBits(ct bool, mask uint32) []expr.Any {
	var load expr.Any = &expr.Meta{Key: expr.MetaKeyMARK, Register: reg1}
	if ct {
		load = &expr.Ct{Key: expr.CtKeyMARK, Register: reg1}
	}
	return []expr.Any{load, &expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: native(mask), Xor: native(0)}}
}

// setMarkBits writes v into the masked bits and keeps every other bit, which
// belong to kube-proxy and the CNI.
func setMarkBits(ct bool, mask, v uint32) []expr.Any {
	if ct {
		return []expr.Any{
			&expr.Ct{Key: expr.CtKeyMARK, Register: reg1},
			&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: native(^mask), Xor: native(v)},
			&expr.Ct{Key: expr.CtKeyMARK, Register: reg1, SourceRegister: true},
		}
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: reg1},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: native(^mask), Xor: native(v)},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: reg1, SourceRegister: true},
	}
}

func ifIs(in bool, name string, eq bool) []expr.Any {
	key := expr.MetaKeyOIFNAME
	if in {
		key = expr.MetaKeyIIFNAME
	}
	op := expr.CmpOpEq
	if !eq {
		op = expr.CmpOpNeq
	}
	return []expr.Any{&expr.Meta{Key: key, Register: reg1}, &expr.Cmp{Op: op, Register: reg1, Data: ifname(name)}}
}

// ifWireGuard matches a source node's WireGuard devices: every interface
// whose name starts with WireGuardPrefix.
func ifWireGuard(in bool) []expr.Any {
	key := expr.MetaKeyOIFNAME
	if in {
		key = expr.MetaKeyIIFNAME
	}
	return []expr.Any{&expr.Meta{Key: key, Register: reg1}, &expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte(WireGuardPrefix)}}
}

func addr(src bool) expr.Any {
	off := uint32(16)
	if src {
		off = 12
	}
	return &expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: 4}
}

func addrIn(src bool, s *nftables.Set, in bool) []expr.Any {
	return []expr.Any{addr(src), &expr.Lookup{SourceRegister: reg1, SetName: s.Name, SetID: s.ID, Invert: !in}}
}

func addrIs(src bool, a netip.Addr, eq bool) []expr.Any {
	b := a.As4()
	op := expr.CmpOpEq
	if !eq {
		op = expr.CmpOpNeq
	}
	return []expr.Any{addr(src), &expr.Cmp{Op: op, Register: reg1, Data: b[:]}}
}

func l4(proto byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg1}, &expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{proto}}}
}

func dport(port uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: binaryutil.BigEndian.PutUint16(port)},
	}
}

// localRedirect sends a packet addressed to this node to port on it, as nft
// "fib daddr type local redirect to :port" does: a packet passing through
// to another host keeps its port.
func localRedirect(port uint16) []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: reg1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Immediate{Register: reg1, Data: binaryutil.BigEndian.PutUint16(port)},
		&expr.Redir{RegisterProtoMin: reg1},
	}
}

func tcpSyn() []expr.Any {
	return append(l4(unix.IPPROTO_TCP),
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 1, Mask: []byte{0x02}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: reg1, Data: []byte{0}},
	)
}

const tcpOptMaxseg = 2

// clampToRoute sets the MSS to the route MTU's, like iptables TCPMSS
// --clamp-mss-to-pmtu.
func clampToRoute() []expr.Any {
	return []expr.Any{
		&expr.Rt{Register: reg1, Key: expr.RtTCPMSS},
		&expr.Byteorder{SourceRegister: reg1, DestRegister: reg1, Op: expr.ByteorderHton, Len: 2, Size: 2},
		&expr.Exthdr{SourceRegister: reg1, Type: tcpOptMaxseg, Offset: 2, Len: 2, Op: expr.ExthdrOpTcpopt},
	}
}

// clampTo lowers an MSS above limit to limit.
func clampTo(limit uint16) []expr.Any {
	return []expr.Any{
		&expr.Exthdr{DestRegister: reg1, Type: tcpOptMaxseg, Offset: 2, Len: 2, Op: expr.ExthdrOpTcpopt},
		&expr.Cmp{Op: expr.CmpOpGt, Register: reg1, Data: binaryutil.BigEndian.PutUint16(limit)},
		&expr.Immediate{Register: reg1, Data: binaryutil.BigEndian.PutUint16(limit)},
		&expr.Exthdr{SourceRegister: reg1, Type: tcpOptMaxseg, Offset: 2, Len: 2, Op: expr.ExthdrOpTcpopt},
	}
}

func snat(to netip.Addr) []expr.Any {
	b := to.As4()
	return []expr.Any{
		&expr.Immediate{Register: reg1, Data: b[:]},
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: reg1, Random: true},
	}
}

// keepSource translates a flow's source address to itself. It changes
// nothing but claims the flow's translation, so later source NAT chains,
// such as a CNI's masquerade, pass it by.
func keepSource() []expr.Any {
	return []expr.Any{
		addr(true),
		&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: reg1},
	}
}

// flowHash picks a bucket from the flow's addresses and ports and jumps to
// the bucket's gateway.
func flowHash(ring *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 12, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Payload{DestRegister: 13, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Payload{DestRegister: 14, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		&expr.Payload{DestRegister: 15, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Hash{SourceRegister: reg2, DestRegister: reg1, Length: 16, Modulus: agent.Buckets, Type: expr.HashTypeJenkins},
		&expr.Lookup{SourceRegister: reg1, SetName: ring.Name, SetID: ring.ID, IsDestRegSet: true, DestRegister: regVerdict},
	}
}

func markLookup(m *nftables.Set, mask uint32) []expr.Any {
	return append(loadMarkBits(true, mask), &expr.Lookup{SourceRegister: reg1, SetName: m.Name, SetID: m.ID, IsDestRegSet: true, DestRegister: regVerdict})
}

// Chain priorities, as nft names them.
const (
	prioMangle = -150
	prioDstNAT = -100
	prioFilter = 0
	prioSrcNAT = 100

	routedMark = RoutedMark
)

// hostRuleset is the host namespace table: steering, the tunnel's source
// translation and MSS clamp, and the tunnel's sender check. gatewayTunnel is
// the device a serving gateway takes traffic from, nj0 or njwg, or empty.
//
// wgNext, when not 0, is the port the gateway also takes WireGuard on,
// redirected to cfg.WireGuardPort.
func hostRuleset(c *nftables.Conn, d *agent.Desired, mask uint32, cfg Config, gatewayTunnel string, wgNext uint16, whole bool) error {
	r := replaceTable(c, mask, whole)
	nodes, err := r.addrSet("nodes", d.Nodes)
	if err != nil {
		return err
	}
	excluded, err := r.prefixSet("excluded", d.Excluded)
	if err != nil {
		return err
	}

	// One pick chain (sets the flow's gateway) and one set chain (marks the
	// packet from it) per gateway.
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

	pools := map[string]string{}
	for _, st := range d.Steers {
		pools[st.Pool] = ""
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
		r.rule(ch, markBits(true, mask, expr.CmpOpEq), flowHash(rm))
		r.rule(ch, markLookup(markMap, mask))
	}

	// Steering of pod traffic happens before routing, of node traffic in the
	// output hook, where a changed mark re-routes the packet.
	steer := r.regularChain("steer")
	output := r.base("output", nftables.ChainTypeRoute, nftables.ChainHookOutput, prioMangle, nil)
	for _, ch := range []*nftables.Chain{steer, output} {
		r.rule(ch, ctReply(), verdict(expr.VerdictReturn))
		r.rule(ch, markBits(false, mask, expr.CmpOpNeq), verdict(expr.VerdictReturn))
		r.rule(ch, addrIn(false, excluded, true), verdict(expr.VerdictReturn))
	}
	for i, st := range d.Steers {
		var notExcluded []expr.Any
		if len(st.Excluded) > 0 {
			ex, err := r.prefixSet(fmt.Sprintf("excl_%d", i), st.Excluded)
			if err != nil {
				return err
			}
			notExcluded = addrIn(false, ex, false)
		}
		if len(st.Sources) > 0 {
			src, err := r.addrSet(fmt.Sprintf("src_%d", i), st.Sources)
			if err != nil {
				return err
			}
			r.rule(steer, addrIn(true, src, true), notExcluded, jump(pools[st.Pool]))
		}
		if st.Node {
			r.rule(output, notExcluded, jump(pools[st.Pool]))
		}
	}

	pre := r.base("prerouting", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, prioMangle, nil)
	// New flows out of a tunnel come only from cluster nodes, and never out
	// of a device to a gateway, whether to this node or through it: a
	// gateway only answers.
	for _, link := range append(cfg.GeneveLinks(), WireGuardLink) {
		r.rule(pre, ifIs(true, link, true), ctOriginal(), addrIn(true, nodes, false), verdict(expr.VerdictDrop))
	}
	r.rule(pre, ifWireGuard(true), ctOriginal(), verdict(expr.VerdictDrop))
	// On a serving gateway every packet out of the tunnel goes into its
	// namespace but the replies to this node's own steered flows, which
	// another gateway carries: each gets its flow's gateway mark, which a
	// policy rule ahead of the namespace's sends by the main table to the
	// pod (applyRoutes).
	if gatewayTunnel != "" {
		for _, link := range gatewayLinks(cfg, gatewayTunnel) {
			r.rule(pre, ifIs(true, link, true), ctReply(), markLookup(markMap, mask))
		}
	}
	r.rule(pre, jump("steer"))

	// A gateway of an encrypted pool also takes WireGuard on the next port,
	// on the one device: a session lives in the device, so one device keeps
	// a node's session whichever port it sends to. The ports it publishes
	// say so (wireGuardListenPorts).
	if wgNext != 0 {
		dnat := r.base("dstnat", nftables.ChainTypeNAT, nftables.ChainHookPrerouting, prioDstNAT, nil)
		r.rule(dnat, l4(unix.IPPROTO_UDP), dport(wgNext), localRedirect(cfg.WireGuardPort))
	}

	// Tunnel packets are accepted only from cluster nodes; the input hook
	// sees the next WireGuard port already redirected to WireGuardPort.
	input := r.base("input", nftables.ChainTypeFilter, nftables.ChainHookInput, prioFilter-10, nil)
	for _, port := range append(cfg.ListenPorts(), cfg.WireGuardPort) {
		r.rule(input, l4(unix.IPPROTO_UDP), dport(port), addrIn(true, nodes, false), verdict(expr.VerdictDrop))
	}

	// A node only forwards new flows out of a tunnel into its gateway
	// namespace, and only out of the tunnel its pool uses: a gateway of an
	// encrypted pool takes nothing over GENEVE. Replies to its own steered
	// flows pass.
	fwd := r.base("forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter-10, nil)
	// The tunnel, WireGuard and state sync ports of every node take only
	// what a node itself sends: its tunnel devices and its agent, in the
	// output hook. A flow this node forwards to them comes from one of its
	// pods, and a CNI that gives pod traffic to other nodes the node's
	// address (kindnet, Calico's natOutgoing, the AWS VPC CNI's IPv4
	// egress in an IPv6 cluster) would otherwise pass it off as the node's:
	// a pod could then build its own GENEVE tunnel to a gateway, through
	// the input check below that trusts node addresses, and leave from any
	// pool's address; or hold a peer's state sync handshake slots. A CNI
	// that bypasses netfilter for pod traffic (Cilium's eBPF host routing)
	// skips this hook too: there a WireGuard pool's keys are what a
	// gateway trusts.
	for _, p := range nodeOnlyPorts(cfg, wgNext) {
		r.rule(fwd, ctOriginal(), addrIn(false, nodes, true), l4(p.proto), dport(p.port), verdict(expr.VerdictDrop))
	}
	for _, link := range append(cfg.GeneveLinks(), WireGuardLink) {
		if link == gatewayTunnel || (gatewayTunnel == TunnelLink && link == NextTunnelLink) {
			r.rule(fwd, ifIs(true, link, true), ctOriginal(), ifIs(false, VethHost, false), verdict(expr.VerdictDrop))
		} else {
			r.rule(fwd, ifIs(true, link, true), ctOriginal(), verdict(expr.VerdictDrop))
		}
	}

	// Steered flows leave with the node's address, so replies return here,
	// and an encrypted gateway accepts them from this node's key.
	post := r.base("postrouting", nftables.ChainTypeNAT, nftables.ChainHookPostrouting, prioSrcNAT-10, nil)
	// Every GENEVE device sends: a node sends to a peer's next tunnel port
	// through its own.
	for _, link := range append(cfg.GeneveLinks(), VethHost) {
		r.rule(post, markBits(false, mask, expr.CmpOpNeq), ifIs(false, link, true), snat(d.NodeIP))
	}
	r.rule(post, markBits(false, mask, expr.CmpOpNeq), ifWireGuard(false), snat(d.NodeIP))
	// A serving gateway hands tunneled flows to its namespace with their
	// node's address, which the namespace's firewall checks. Binding the
	// address to itself, before the CNI's own source translation, keeps a
	// masquerade of every destination off the pod network (kindnet's, the AWS
	// VPC CNI's of addresses outside the VPC) from rewriting it.
	for _, link := range gatewayLinks(cfg, gatewayTunnel) {
		r.rule(post, ifIs(true, link, true), ifIs(false, VethHost, true), keepSource())
	}
	mss := r.base("mss", nftables.ChainTypeFilter, nftables.ChainHookPostrouting, prioMangle, nil)
	for _, link := range cfg.GeneveLinks() {
		r.rule(mss, ifIs(false, link, true), tcpSyn(), clampToRoute())
	}
	r.rule(mss, ifWireGuard(false), tcpSyn(), clampToRoute())
	if err := r.resetRules(false); err != nil {
		return err
	}
	r.finish()
	return nil
}

// gatewayRuleset is the gateway namespace table: only flows started from the
// cluster or VPC leave, translated to the slot's address; nothing enters.
func gatewayRuleset(c *nftables.Conn, d *agent.Desired, cfg Config, whole bool) error {
	r := replaceTable(c, 0, whole)
	nodes, err := r.addrSet("nodes", d.Nodes)
	if err != nil {
		return err
	}
	private, err := r.prefixSet("private", d.Excluded)
	if err != nil {
		return err
	}
	// The only sources a route table may send through the slot. Anything
	// else arriving on it carries a forged source, and translating it would
	// send it out from the slot's public address.
	routed, err := r.prefixSet("routed", d.Gateway.Routed)
	if err != nil {
		return err
	}
	drop := nftables.ChainPolicyDrop

	// Flows routed to the slot by a VPC route table come from addresses this
	// namespace routes to the host. Their connection carries routedMark, which
	// picks the slot's own table: the reverse-path check passes, and replies
	// go back out the slot, not through the host, whose interface would drop
	// a source that is not its own.
	pre := r.base("prerouting", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, prioMangle, nil)
	r.rule(pre, ifIs(true, EgressLink, true), ctOriginal(), addrIn(true, routed, true), setMarkBits(true, routedMark, routedMark))
	r.rule(pre, markBits(true, routedMark, expr.CmpOpNeq), setMarkBits(false, routedMark, routedMark))

	input := r.base("input", nftables.ChainTypeFilter, nftables.ChainHookInput, prioFilter, &drop)
	r.rule(input, ctEstablished(), verdict(expr.VerdictAccept))
	r.rule(input, ifIs(true, "lo", true), verdict(expr.VerdictAccept))
	r.rule(input, ifIs(true, VethGateway, true), addrIn(true, nodes, true), l4(unix.IPPROTO_UDP), dport(cfg.ProbePort), verdict(expr.VerdictAccept))
	// A Gateway Load Balancer checks each target's health over plain TCP,
	// from its addresses in the VPC. Its GENEVE never reaches these rules:
	// the slot's ingress program takes it first. Decapsulated flows arrive
	// on the slot from their VPC sources and meet the rules below like any
	// routed flow.
	if lb := d.Gateway.LoadBalancer; lb != nil && len(lb.Targets) > 0 {
		targets, err := r.addrSet("lb_targets", lb.Targets)
		if err != nil {
			return err
		}
		lbSources, err := r.prefixSet("lb_sources", lb.Sources)
		if err != nil {
			return err
		}
		// From the load balancer's subnets; and from the VPC's blocks, as
		// AWS does not say which of its addresses check a target, only that
		// checks are distributed, and one refused here would fail it. Those
		// may open a few connections a second in all (only a SYN counts),
		// so that no flood from
		// the VPC fills the queue the load balancer's own checks wait in
		// (see healthServer for what happens once connected).
		health := append(append(ifIs(true, EgressLink, true), addrIn(false, targets, true)...), append(l4(unix.IPPROTO_TCP), dport(lb.HealthPort)...)...)
		r.rule(input, health, addrIn(true, lbSources, true), verdict(expr.VerdictAccept))
		r.rule(input, health, addrIn(true, routed, true), tcpSyn(),
			[]expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: healthOthersRate, Unit: expr.LimitTimeSecond, Burst: healthOthersRate}},
			verdict(expr.VerdictAccept))
	}

	fwd := r.base("forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter, &drop)
	r.rule(fwd, ctEstablished(), verdict(expr.VerdictAccept))
	// Tunneled flows: their source is always a node, translated there.
	r.rule(fwd, ifIs(true, VethGateway, true), ifIs(false, EgressLink, true), addrIn(true, nodes, true), verdict(expr.VerdictAccept))
	// Flows routed to the slot by a VPC route table, before agents steer.
	r.rule(fwd, ifIs(true, EgressLink, true), ifIs(false, EgressLink, true), addrIn(true, routed, true), addrIn(false, private, false), verdict(expr.VerdictAccept))
	// NAT64 flows out of the translator: from its one address, never to a
	// private destination.
	if d.Gateway.NAT64.IsValid() {
		r.rule(fwd, ifIs(true, XlatLink, true), ifIs(false, EgressLink, true), addrIs(true, cfg.Xlat4, true), addrIn(false, private, false), verdict(expr.VerdictAccept))
	}

	mss := r.base("mss", nftables.ChainTypeFilter, nftables.ChainHookForward, prioMangle, nil)
	r.rule(mss, ifIs(false, EgressLink, true), tcpSyn(), clampTo(cfg.MSS))

	// New flows are translated to the slot's egress address while the slot
	// holds it, and to its own address otherwise: those the gateway itself
	// opens from its primary address too (its self-test), since the Elastic
	// IP is on the egress address. Packets already from an egress address,
	// or from the address flows are translated to, keep it. The flows of an
	// egress address taken over from a dead gateway were written to
	// conntrack with their translation (state sync), so they never meet
	// this rule; nor do replies.
	own, err := r.addrSet("own", append([]netip.Addr{d.Gateway.SNATTo()}, d.Gateway.Held...))
	if err != nil {
		return err
	}
	post := r.base("postrouting", nftables.ChainTypeNAT, nftables.ChainHookPostrouting, prioSrcNAT, nil)
	r.rule(post, ifIs(false, EgressLink, true), addrIn(true, own, false), snat(d.Gateway.SNATTo()))
	r.finish()
	return nil
}

// healthOthersRate is how many new connections a second the health check
// takes, in all, from the VPC outside the load balancer's subnets.
const healthOthersRate = 20

// gatewayLinks are the devices a serving gateway takes its tunneled flows
// from: WireGuard's, or every GENEVE device.
func gatewayLinks(cfg Config, gatewayTunnel string) []string {
	switch gatewayTunnel {
	case "":
		return nil
	case TunnelLink:
		return cfg.GeneveLinks()
	default:
		return []string{gatewayTunnel}
	}
}

type protoPort struct {
	proto byte
	port  uint16
}

// nodeOnlyPorts are the ports on node addresses only nodes themselves send
// to: every tunnel port (both GENEVE ports and both WireGuard ports, those
// of the move whether or not this node uses them, as its peers may), and
// the state sync port.
func nodeOnlyPorts(cfg Config, wgNext uint16) []protoPort {
	var out []protoPort
	seen := map[protoPort]bool{}
	add := func(proto byte, port uint16) {
		pp := protoPort{proto, port}
		if port != 0 && !seen[pp] {
			seen[pp] = true
			out = append(out, pp)
		}
	}
	for _, p := range []uint16{cfg.TunnelPort, cfg.NextTunnelPort, cfg.WireGuardPort, cfg.NextWireGuardPort, wgNext} {
		add(unix.IPPROTO_UDP, p)
	}
	add(unix.IPPROTO_TCP, cfg.StateSyncPort)
	return out
}
