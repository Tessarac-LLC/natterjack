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

package statesync

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// receiveOne waits briefly for a datagram on pc.
func receiveOne(pc net.PacketConn) (string, bool) {
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 64)
	n, from, err := pc.ReadFrom(b)
	if err != nil {
		return err.Error(), false
	}
	return string(b[:n]) + " from " + from.String(), true
}

// TestForgedRecordsOpenNoPinhole: B's forward chain drops new inbound
// flows and accepts established ones, as a gateway's does. Peers send B a
// flow from a host that never sent anything, to an outside address and
// port, with every mark bit, the largest timeout and assured: one peer for
// an egress address it does not have, and the address's owner with a
// source that is not a cluster source. B drops both on receipt, and a
// takeover refuses the same flow put straight into its cache, so the
// outside host cannot reach the host through B. The same commit with a
// policy that admits the source does open the path: the check, not the
// lab, is what closes it.
func TestForgedRecordsOpenNoPinhole(t *testing.T) {
	privileged(t)
	l := newLab(t)
	nft(t, l.b, `table inet filter {
	chain forwarding {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		iifname "lan" oifname "wan" accept
	}
}
`)
	egress := netip.MustParseAddr(egressIP)
	// 10.1.0.2 is not a source of this gateway: only 10.1.0.3 is.
	narrow := labPolicy()
	narrow.Sources = prefixes("10.1.0.3/32")
	allow := newAllow()
	allow.grant("node-a", egress)
	allow.grant("node-x", netip.MustParseAddr(bOwnIP))
	ca := mustCA(t)
	rx := startServerWith(t, ca, "node-b", allow.allow, nil, func(c *ServerConfig) {
		c.Policy = func() Policy { return narrow }
	})

	forged := udpRecord("10.1.0.2:5353", serverIP+":4444", egressIP+":40000")
	forged.Timeout, forged.Mark, forged.Status = ^uint32(0), 0xffffffff, StatusSeenReply|StatusAssured
	// node-x's is from a cluster source, so only ownership stops it.
	fromNode := forged
	fromNode.Key.Src, fromNode.NAT = netip.MustParseAddr("10.1.0.3"), netip.MustParseAddrPort(egressIP+":40001")
	policyBefore := testutil.ToFloat64(cacheRejected.WithLabelValues("policy"))
	for node, rec := range map[string]Record{"node-x": fromNode, "node-a": forged} {
		c, err := tlsDial(rx.addr, clientTLS(mustCred(t, ca, node), "node-b"))
		must(t, err)
		payload, _ := AppendFrame(nil, FrameRecords, []Record{rec})
		must(t, WriteFrame(c, payload))
		next, _ := AppendFrame(nil, FrameResyncStart, nil) // a frame after it: the records were read
		must(t, WriteFrame(c, next))
		time.Sleep(100 * time.Millisecond)
		_ = c.Close()
	}
	if n := rx.cache.Len(egress); n != 0 {
		t.Fatalf("B cached %d forged flows", n)
	}
	if s := rx.cache.Stats(); s.NotOwned != 1 || s.Applied != 0 {
		t.Fatalf("stats %+v", s)
	}
	if n := testutil.ToFloat64(cacheRejected.WithLabelValues("policy")) - policyBefore; n != 1 {
		t.Fatalf("%v records refused by policy, want 1", n)
	}

	// Defense in depth: the same flow in the cache is refused at takeover.
	cache := NewCache(CacheConfig{MaxFlows: 10})
	cache.Grant("node-a", []netip.Addr{egress})
	cache.Apply("node-a", 1, []Record{forged}, time.Now())

	var pc net.PacketConn
	inNS(t, l.client, func() error {
		var err error
		var lc net.ListenConfig
		pc, err = lc.ListenPacket(context.Background(), "udp4", "10.1.0.2:5353")
		return err
	})
	defer func() { _ = pc.Close() }()

	sh(t, l.a, "ip link set wan down", "ip link set lan down")
	committer := NewCommitter(l.b, cache, testr.New(t))
	res, err := committer.Commit(egress, narrow)
	must(t, err)
	if res.Refused != 1 || res.Created != 0 {
		t.Fatalf("commit of a forged flow: %+v", res)
	}
	sh(t, l.b, "ip addr add "+egressIP+"/32 dev wan")
	sh(t, l.server, "ip route replace "+egressIP+"/32 via 198.51.101.1 dev sB")
	send := func() {
		inNS(t, l.server, func() error {
			d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(serverIP + ":4444"))}
			cc, err := d.DialContext(context.Background(), "udp4", egressIP+":40000")
			if err != nil {
				return err
			}
			defer func() { _ = cc.Close() }()
			_, err = cc.Write([]byte("inbound"))
			return err
		})
	}
	send()
	if got, ok := receiveOne(pc); ok {
		t.Fatalf("the outside host reached 10.1.0.2 through B: %s", got)
	}

	// The control: admitted, the flow does open the path, with its mark
	// masked and its timeout bounded. The probe above left B an entry of
	// its own for the inbound tuple (delivered to B, refused), which
	// would hold the flow's translated tuple: flush it first.
	h, err := netlink.NewHandleAt(l.b)
	must(t, err)
	must(t, h.ConntrackTableFlush(netlink.ConntrackTable))
	h.Close()
	wide := labPolicy()
	res, err = committer.Commit(egress, wide)
	must(t, err)
	if res.Created != 1 {
		t.Fatalf("control commit: %+v", res)
	}
	for _, e := range conntrack(t, l.b) {
		if e.Forward.SrcPort == 5353 {
			if e.Mark != wide.MarkMask || e.TimeOut > 120 {
				t.Fatalf("committed mark %#x timeout %d", e.Mark, e.TimeOut)
			}
		}
	}
	send()
	if got, ok := receiveOne(pc); !ok {
		t.Fatalf("control: the admitted flow did not open the path: %s", got)
	}
}

// TestResyncSnapshotIsFresh: a snapshot taken right after another names a
// flow made between them. The replicator drops the batches queued before a
// resync on the promise that its snapshot names their flows.
func TestResyncSnapshotIsFresh(t *testing.T) {
	privileged(t)
	l := newLab(t)
	l.serve(t)
	src := NewSource(SourceConfig{NS: l.a, Log: testr.New(t), MarkMask: 0x00ff0001})
	src.SetEgress([]netip.Addr{netip.MustParseAddr(egressIP)})
	_ = l.dial(t, "udp old", "udp4", "10.1.0.2:41001", serverIP+":9001")
	s1, err := src.Snapshot(t.Context())
	must(t, err)
	_ = l.dial(t, "udp new", "udp4", "10.1.0.2:41000", serverIP+":9001")
	s2, err := src.Snapshot(t.Context())
	must(t, err)
	if len(s1) != 1 || len(s2) != 2 {
		t.Fatalf("snapshots before and after the new flow: %d, %d flows, want 1, 2", len(s1), len(s2))
	}
}

// commitNS is a namespace with the NAT tables conntrack bindings need.
func commitNS(t *testing.T) netns.NsHandle {
	t.Helper()
	ns := newNS(t)
	sysctls(t, ns)
	nft(t, ns, "table ip nat {\n chain post {\n type nat hook postrouting priority srcnat; policy accept;\n }\n}\ntable ip6 nat {\n chain post {\n type nat hook postrouting priority srcnat; policy accept;\n }\n}\n")
	return ns
}

// dumpEntries lists a namespace's conntrack entries of one family as this
// package parses them.
func dumpEntries(t *testing.T, ns netns.NsHandle, family uint8) []ctEntry {
	t.Helper()
	sock, err := openNetlink(ns, 0)
	must(t, err)
	defer func() { _ = sock.Close() }()
	must(t, sock.setRecvTimeout(5*time.Second))
	var out []ctEntry
	must(t, sock.dump(1, family, func(m nlMsg) {
		if e, err := parseEntry(m.data); err == nil {
			out = append(out, e)
		}
	}))
	return out
}

// TestCommitSettlesExistingEntries: a create conntrack refuses as existing
// is looked up. The same binding is existing; another binding not assured
// (a packet of the flow translated before the takeover) is replaced;
// another binding assured, or a translated tuple another flow holds, is a
// conflict, and stays as it was.
func TestCommitSettlesExistingEntries(t *testing.T) {
	privileged(t)
	ns := commitNS(t)
	egress, own := netip.MustParseAddr(egressIP), netip.MustParseAddr(bOwnIP)
	p := labPolicy()
	p.Sources = prefixes("10.0.0.0/8")
	p.Private = nil

	// What the namespace holds already: two flows with its own binding,
	// one assured, and one with the synced binding.
	early := udpRecord("10.0.0.9:7000", serverIP+":53", bOwnIP+":7000")
	assured := udpRecord("10.0.0.10:7000", serverIP+":53", bOwnIP+":7001")
	assured.Status |= StatusAssured
	same := udpRecord("10.0.0.11:7000", serverIP+":53", egressIP+":41002")
	before := NewCache(CacheConfig{})
	before.Grant("b", []netip.Addr{own, egress})
	before.Apply("b", 1, []Record{early, assured, same}, time.Now())
	for _, a := range []netip.Addr{own, egress} {
		res, err := NewCommitter(ns, before, testr.New(t)).Commit(a, p)
		must(t, err)
		if res.Created == 0 {
			t.Fatalf("setup: %+v", res)
		}
	}

	cache := NewCache(CacheConfig{})
	cache.Grant("node-a", []netip.Addr{egress})
	cache.Apply("node-a", 1, []Record{
		udpRecord("10.0.0.5:5000", serverIP+":53", egressIP+":40000"),
		udpRecord("10.0.0.6:5000", serverIP+":53", egressIP+":40000"),  // the same translated tuple
		udpRecord("10.0.0.9:7000", serverIP+":53", egressIP+":41000"),  // early's original tuple
		udpRecord("10.0.0.10:7000", serverIP+":53", egressIP+":41001"), // assured's
		udpRecord("10.0.0.11:7000", serverIP+":53", egressIP+":41002"), // same's, same binding
	}, time.Now())
	c := NewCommitter(ns, cache, testr.New(t))
	res, err := c.Commit(egress, p)
	must(t, err)
	if res.Created != 1 || res.Conflict != 2 || res.Replaced != 1 || res.Existing != 1 || res.Failed != 0 {
		t.Fatalf("commit: %+v", res)
	}
	bind := map[string]string{}
	for _, e := range dumpEntries(t, ns, afInet) {
		bind[netip.AddrPortFrom(e.orig.src, e.orig.sport).String()] = netip.AddrPortFrom(e.reply.dst, e.reply.dport).String()
	}
	for src, want := range map[string]string{
		"10.0.0.9:7000":  egressIP + ":41000", // replaced
		"10.0.0.10:7000": bOwnIP + ":7001",    // left alone
		"10.0.0.11:7000": egressIP + ":41002",
	} {
		if bind[src] != want {
			t.Errorf("%s translates to %s, want %s", src, bind[src], want)
		}
	}
	// Again: nothing new, the same conflicts.
	res, err = c.Commit(egress, p)
	must(t, err)
	if res.Created != 0 || res.Replaced != 0 || res.Existing != 3 || res.Conflict != 2 {
		t.Fatalf("second commit: %+v", res)
	}
}

// TestCreateICMPQueries: conntrack takes an entry for every ICMP and
// ICMPv6 query type it tracks, with the reply type in its reply tuple.
func TestCreateICMPQueries(t *testing.T) {
	privileged(t)
	ns := commitNS(t)
	want := map[uint8]map[uint8]uint8{ // family, type: reply type
		afInet:  {8: 0, 13: 14, 15: 16, 17: 18},
		afInet6: {128: 129, 139: 140},
	}
	sock, err := openNetlink(ns, 0)
	must(t, err)
	defer func() { _ = sock.Close() }()
	must(t, sock.setRecvTimeout(5*time.Second))
	var seq uint32
	for fam, types := range want {
		for typ := range types {
			r := udpRecord("10.0.0.5:0", "198.51.100.1:0", "192.0.2.1:0")
			if fam == afInet6 {
				r = udpRecord("[fd00::5]:0", "[2001:db8::1]:0", "[2001:db8:1::1]:0")
				r.Key.Proto = ProtoICMPv6
			} else {
				r.Key.Proto = ProtoICMP
			}
			r.Key.SrcPort, r.Key.DstPort, r.NAT = uint16(typ), uint16(typ)<<8, netip.AddrPortFrom(r.NAT.Addr(), 1000+uint16(typ))
			seq++
			var m msgBuilder
			appendCreate(&m, &r, seq, 30)
			_, code, err := (&Committer{}).request(sock, m.b, seq, false)
			must(t, err)
			if code != 0 {
				t.Fatalf("family %d type %d: %v", fam, typ, code)
			}
		}
	}
	for fam, types := range want {
		got := map[uint8]uint8{}
		for _, e := range dumpEntries(t, ns, fam) {
			got[e.orig.icmpType] = e.reply.icmpType
			if e.reply.icmpID != 1000+uint16(e.orig.icmpType) {
				t.Errorf("type %d: reply identifier %d, not the bound one", e.orig.icmpType, e.reply.icmpID)
			}
		}
		for typ, reply := range types {
			if r, ok := got[typ]; !ok || r != reply {
				t.Errorf("family %d type %d: reply type %d (present %v), want %d", fam, typ, r, ok, reply)
			}
		}
	}
}

// lab6 is the NAT66 leg of NAT64: a client, two gateways translating to
// Xlat6 with a random port, as nft6 does, and a server on an address in
// the NAT64 prefix (the stateless translator and the NAT44 leg are not
// here: the leg is what a takeover must keep).
type lab6 struct{ client, a, b, server netns.NsHandle }

const (
	client6 = "fd00::5"
	server6 = "64:ff9b::c633:6401" // embeds 198.51.100.1
)

func newLab6(t *testing.T) *lab6 {
	t.Helper()
	l := &lab6{client: newNS(t), a: newNS(t), b: newNS(t), server: newNS(t)}
	for _, ns := range []netns.NsHandle{l.client, l.a, l.b, l.server} {
		inNS(t, ns, func() error {
			for k, v := range map[string]string{"all/forwarding": "1", "all/accept_dad": "0", "default/accept_dad": "0"} {
				if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+k, []byte(v), 0o600); err != nil {
					return err
				}
			}
			return nil
		})
	}
	veth(t, l.client, "cA", "fd00:a::5/64", l.a, "lan", "fd00:a::1/64")
	veth(t, l.client, "cB", "fd00:b::5/64", l.b, "lan", "fd00:b::1/64")
	veth(t, l.a, "wan", "2001:db8:a::1/64", l.server, "sA", "2001:db8:a::2/64")
	veth(t, l.b, "wan", "2001:db8:b::1/64", l.server, "sB", "2001:db8:b::2/64")
	sh(t, l.client, "ip addr add "+client6+"/128 dev lo", "ip -6 route add default via fd00:a::1 dev cA")
	sh(t, l.server, "ip addr add "+server6+"/128 dev lo", "ip -6 route add "+xlat6.String()+"/128 via 2001:db8:a::1 dev sA")
	for _, g := range []struct {
		ns     netns.NsHandle
		lan    string
		server string
	}{{l.a, "fd00:a::5", "2001:db8:a::2"}, {l.b, "fd00:b::5", "2001:db8:b::2"}} {
		sh(t, g.ns, "ip -6 route add "+client6+"/128 via "+g.lan, "ip -6 route add "+server6+"/128 via "+g.server)
		nft(t, g.ns, `table ip6 nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan" snat to `+xlat6.String()+` random
	}
}
table ip nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
	}
}
`)
	}
	return l
}

// serve6 answers each UDP datagram on 9001 with the address it came from.
func (l *lab6) serve6(t *testing.T) {
	t.Helper()
	var pc net.PacketConn
	inNS(t, l.server, func() error {
		var err error
		var lc net.ListenConfig
		pc, err = lc.ListenPacket(context.Background(), "udp6", "["+server6+"]:9001")
		return err
	})
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if string(b[:n]) == "who" {
				_, _ = pc.WriteTo([]byte(from.String()), from)
			}
		}
	}()
}

func (l *lab6) dial(t *testing.T, name, laddr string) *flow {
	t.Helper()
	f := &flow{name: name}
	inNS(t, l.client, func() error {
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(laddr))}
		var err error
		f.conn, err = d.DialContext(context.Background(), "udp6", "["+server6+"]:9001")
		return err
	})
	t.Cleanup(func() { _ = f.conn.Close() })
	f.seen = f.who(t)
	return f
}

// TestNAT64LegKeepsItsPort: A translates two NAT64 flows' IPv6 legs to
// Xlat6 with random ports, and its source syncs them. B takes over A's
// egress address with the IPv4 leg of the first flow only (the leg the
// translator would have made from Xlat6's port): the first flow's next
// packet through B keeps its Xlat6 port, so it would still find its IPv4
// leg; the second, whose IPv4 leg B never had, gets a new port.
func TestNAT64LegKeepsItsPort(t *testing.T) {
	privileged(t)
	l := newLab6(t)
	l.serve6(t)
	kept := l.dial(t, "kept", "["+client6+"]:41000")
	other := l.dial(t, "other", "["+client6+"]:41001")
	if !strings.HasPrefix(kept.seen, "["+xlat6.String()+"]:") || !strings.HasPrefix(other.seen, "["+xlat6.String()+"]:") {
		t.Fatalf("A did not translate to Xlat6: %s, %s", kept.seen, other.seen)
	}
	keptPort := netip.MustParseAddrPort(kept.seen).Port()

	src := NewSource(SourceConfig{NS: l.a, Log: testr.New(t), MarkMask: 0x00ff0001, Xlat6: xlat6})
	snap, err := src.Snapshot(t.Context())
	must(t, err)
	if len(snap) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	egress := netip.MustParseAddr(egressIP)
	nat44 := udpRecord(fmt.Sprintf("%s:%d", xlat4, keptPort), "198.51.100.1:9001", egressIP+":40000")
	cache := NewCache(CacheConfig{Xlat6: xlat6})
	cache.Grant("node-a", []netip.Addr{egress})
	cache.Apply("node-a", 1, append(snap, nat44), time.Now())
	if cache.Legs("node-a") != 2 || cache.Len(egress) != 1 {
		t.Fatalf("cache: %d legs, %d flows", cache.Legs("node-a"), cache.Len(egress))
	}

	sh(t, l.a, "ip link set wan down", "ip link set lan down")
	p := Policy{
		Sources: prefixes("fd00::/64"), Private: prefixes("fc00::/7", "64:ff9b::a00:0/104"),
		NAT64: nat64p, Xlat4: xlat4, Xlat6: xlat6, MarkMask: 0x00ff0001,
	}
	res, err := NewCommitter(l.b, cache, testr.New(t)).Commit(egress, p)
	must(t, err)
	if res.Created != 2 || res.Failed != 0 || res.Refused != 0 {
		t.Fatalf("commit: %+v", res)
	}
	sh(t, l.client, "ip -6 route replace default via fd00:b::1 dev cB")
	sh(t, l.server, "ip -6 route replace "+xlat6.String()+"/128 via 2001:db8:b::1 dev sB")
	if got := kept.who(t); got != kept.seen {
		t.Fatalf("the synced NAT64 flow is %s through B, was %s", got, kept.seen)
	}
	if got := other.who(t); got == other.seen {
		t.Fatalf("control: the flow whose IPv4 leg B never had kept its port %s", got)
	}
}

// TestNAT64CollisionKeepsOwnFlow: the taker's own NAT64 flow already uses
// the synced flow's Xlat6 port, to the same destination. The synced IPv6
// leg cannot have its binding, so its IPv4 leg, whose original tuple is the
// taker's own flow's, is not created either: the taker's own flow keeps
// its binding, and the pair counts as conflicts.
func TestNAT64CollisionKeepsOwnFlow(t *testing.T) {
	privileged(t)
	ns := commitNS(t)
	egress, own := netip.MustParseAddr(egressIP), netip.MustParseAddr(bOwnIP)
	p := labPolicy()
	p.Sources = prefixes("10.0.0.0/8", "fd00::/8")
	p.NAT64, p.Xlat4, p.Xlat6 = nat64p, xlat4, xlat6
	dst6 := "[64:ff9b::cb00:710a]:443" // serverIP

	before := NewCache(CacheConfig{Xlat6: xlat6})
	before.Grant("me", []netip.Addr{own})
	before.Apply("me", 1, []Record{
		udpRecord(xlat4.String()+":5000", serverIP+":443", bOwnIP+":7000"),
		udpRecord("[fd00::7]:1234", dst6, "["+xlat6.String()+"]:5000"),
	}, time.Now())
	res, err := NewCommitter(ns, before, testr.New(t)).Commit(own, p)
	must(t, err)
	if res.Created != 2 {
		t.Fatalf("setup: %+v", res)
	}

	cache := NewCache(CacheConfig{Xlat6: xlat6})
	cache.Grant("node-a", []netip.Addr{egress})
	cache.Apply("node-a", 1, []Record{
		udpRecord(xlat4.String()+":5000", serverIP+":443", egressIP+":9000"),
		udpRecord("[fd00::8]:2222", dst6, "["+xlat6.String()+"]:5000"),
		// A NAT64 flow whose IPv6 leg never arrived: no use without it.
		udpRecord(xlat4.String()+":5001", serverIP+":443", egressIP+":9001"),
	}, time.Now())
	res, err = NewCommitter(ns, cache, testr.New(t)).Commit(egress, p)
	must(t, err)
	if res.Conflict != 2 || res.Replaced != 0 || res.Created != 0 || res.Refused != 1 || res.Errors[errNoLeg.Error()] != 1 {
		t.Fatalf("commit: %+v", res)
	}
	for _, e := range dumpEntries(t, ns, afInet) {
		if e.orig.src == xlat4 && (e.reply.dst != own || e.reply.dport != 7000) {
			t.Fatalf("the taker's own NAT64 flow now translates to %s:%d", e.reply.dst, e.reply.dport)
		}
	}
	if n := len(dumpEntries(t, ns, afInet6)); n != 1 {
		t.Fatalf("%d IPv6 entries, want the taker's own one", n)
	}
}

// countingSink counts a source's resyncs.
type countingSink struct{ resyncs atomic.Int64 }

func (*countingSink) Publish([]Record) {}
func (s *countingSink) Resync()        { s.resyncs.Add(1) }

// TestSourceResyncsOnGain: an egress address added to the source sends
// every peer a resync at once and another GainResyncDelay later, so a
// peer that learns late of the address still gets its flows; the same set
// again, or a smaller one, sends none.
func TestSourceResyncsOnGain(t *testing.T) {
	privileged(t)
	ns := commitNS(t)
	src := NewSource(SourceConfig{NS: ns, Log: testr.New(t), BatchInterval: 10 * time.Millisecond, GainResyncDelay: 300 * time.Millisecond})
	src.SetEgress([]netip.Addr{egressB})
	sink := &countingSink{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- src.Run(ctx, sink) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("source: %v", err)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	if n := sink.resyncs.Load(); n != 0 {
		t.Fatalf("%d resyncs before any change", n)
	}
	src.SetEgress([]netip.Addr{egressB, egressA})
	eventually(t, "the first resync", func() bool { return sink.resyncs.Load() == 1 })
	start := time.Now()
	eventually(t, "the second resync", func() bool { return sink.resyncs.Load() == 2 })
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("the second resync came after %v, before the delay", d)
	}
	src.SetEgress([]netip.Addr{egressA, egressB})
	src.SetEgress([]netip.Addr{egressA})
	time.Sleep(500 * time.Millisecond)
	if n := sink.resyncs.Load(); n != 2 {
		t.Fatalf("%d resyncs, want 2: no address was added", n)
	}
}
