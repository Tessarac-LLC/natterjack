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
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// What a peer may put in a receiver's cache, and what a takeover may write
// from it.

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

var (
	xlat4  = netip.MustParseAddr("192.0.0.2")
	xlat6  = netip.MustParseAddr("fd6e:6a36:3400::2")
	nat64p = netip.MustParsePrefix("64:ff9b::/96")
)

// testPolicy is a gateway whose clients are in 10.0.0.0/8 and fd00::/8,
// with the private ranges excluded, and NAT64.
func testPolicy() Policy {
	return Policy{
		Sources:  prefixes("10.0.0.0/8", "fd00::/8"),
		Private:  prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "64:ff9b::a00:0/104", "64:ff9b::c0a8:0/112"),
		NAT64:    nat64p,
		Xlat4:    xlat4,
		Xlat6:    xlat6,
		MarkMask: 0x00ff0001,
	}
}

// A peer cannot overwrite, destroy or sweep another peer's flows, whether
// or not it is also granted their egress address.
func TestCacheOnlyTheOwnerChangesAFlow(t *testing.T) {
	for _, overlap := range []bool{false, true} {
		t.Run(fmt.Sprintf("granted too %v", overlap), func(t *testing.T) {
			c := NewCache(CacheConfig{MaxFlows: 100, Grace: time.Minute})
			c.Grant("node-a", []netip.Addr{egressA})
			cGrant := []netip.Addr{egressB}
			if overlap {
				cGrant = append(cGrant, egressA)
			}
			c.Grant("node-c", cGrant)
			r := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")
			c.Apply("node-a", 1, []Record{r}, t0)

			evil := r
			evil.NAT = ap("192.0.2.1:2222")
			c.Apply("node-c", 5, []Record{evil}, t0)
			d := r
			d.Op = OpDestroy
			c.Apply("node-c", 5, []Record{d}, t0)
			c.Sweep("node-c", 6)

			fl := c.Flows(egressA, t0)
			if len(fl) != 1 || fl[0].NAT != r.NAT {
				t.Fatalf("node-c changed node-a's flow: %+v", fl)
			}
			if c.Owner(egressA) != "node-a" {
				t.Fatalf("owner %q", c.Owner(egressA))
			}
			// Not granted, node-c's records are refused; granted too, they
			// are kept aside as its own, in case the slot moves to it.
			if s := c.Stats(); !overlap && s.NotOwned != 2 || overlap && s.NotOwned != 0 {
				t.Fatalf("refusals: %+v", s)
			}
			// The owner's own sweep still covers it.
			if n := c.Sweep("node-a", 2); n != 1 {
				t.Fatalf("owner swept %d", n)
			}
		})
	}
}

// A peer's flows go as soon as it loses their egress address or its place,
// and then the address's new owner's flows are taken.
func TestCacheGrantRevokes(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 100, Grace: time.Minute, Xlat6: xlat6})
	c.Grant("node-a", []netip.Addr{egressA, egressB})
	leg := udpRecord("[fd00::5]:1000", "[64:ff9b::c633:6401]:53", "[fd6e:6a36:3400::2]:3000")
	c.Apply("node-a", 1, []Record{
		udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000"),
		udpRecord("10.0.0.5:1001", "198.51.100.1:53", "192.0.2.2:1001"),
		leg,
	}, t0)
	if n := c.Grant("node-a", []netip.Addr{egressB}); n != 1 || c.Len(egressA) != 0 || c.Len(egressB) != 1 {
		t.Fatalf("lost egressA: dropped %d, %d %d", n, c.Len(egressA), c.Len(egressB))
	}
	// A peer cannot claim an address it is not granted, even one nobody
	// holds flows for.
	c.Grant("node-c", []netip.Addr{netip.MustParseAddr("192.0.2.9")})
	c.Apply("node-c", 1, []Record{udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1000")}, t0)
	if c.Len(egressA) != 0 || c.Owner(egressA) != "" {
		t.Fatalf("an ungranted peer claimed egressA: %d flows, owner %q", c.Len(egressA), c.Owner(egressA))
	}
	// Another node takes egressA's flows now.
	c.Grant("node-c", []netip.Addr{egressA})
	c.Apply("node-c", 1, []Record{udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1000")}, t0)
	if c.Owner(egressA) != "node-c" || c.Len(egressA) != 1 {
		t.Fatalf("owner %q len %d", c.Owner(egressA), c.Len(egressA))
	}
	// No place at all: everything of node-a goes, its NAT64 legs too.
	if n := c.Grant("node-a", nil); n != 2 || c.Len(egressB) != 0 || c.Legs("node-a") != 0 {
		t.Fatalf("revoked: dropped %d, egressB %d, legs %d", n, c.Len(egressB), c.Legs("node-a"))
	}
	if s := c.Stats(); s.Revoked != 3 || s.Flows != 1 {
		t.Fatalf("stats %+v", s)
	}
	// And it cannot send again until granted.
	c.Apply("node-a", 2, []Record{udpRecord("10.0.0.5:1001", "198.51.100.1:53", "192.0.2.2:1001")}, t0)
	if c.Len(egressB) != 0 {
		t.Fatal("ungranted peer's flow cached")
	}
}

// One peer filling its own egress address, with the largest timeouts,
// neither locks another peer out nor stays forever.
func TestCacheBoundsArePerEgress(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 1000, Grace: time.Minute})
	evilEgress := netip.MustParseAddr("192.0.2.200")
	c.Grant("evil", []netip.Addr{evilEgress})
	c.Grant("honest", []netip.Addr{egressA})
	recs := make([]Record, 0, 2000)
	for i := range 2000 {
		r := udpRecord(fmt.Sprintf("10.9.%d.%d:1", i/250, i%250), "198.51.100.1:53", fmt.Sprintf("192.0.2.200:%d", 1024+i))
		r.Timeout = ^uint32(0)
		recs = append(recs, r)
	}
	c.Apply("evil", 1, recs, t0)
	c.Apply("honest", 2, []Record{udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")}, t0)
	if c.Len(evilEgress) != 1000 || c.Len(egressA) != 1 {
		t.Fatalf("evil %d honest %d", c.Len(evilEgress), c.Len(egressA))
	}
	// UDP is kept at most nf_conntrack_udp_timeout_stream plus grace.
	if got := c.Flows(evilEgress, t0)[0].Timeout; got != 120 {
		t.Fatalf("timeout %d, want the 120 s bound", got)
	}
	c.Expire(t0.Add(181 * time.Second))
	if c.Len(evilEgress) != 0 {
		t.Fatalf("%d flows outlived their bound", c.Len(evilEgress))
	}
}

// The timeout bound follows the protocol and the TCP state, and the
// gateway's configured timeouts.
func TestTimeoutBounds(t *testing.T) {
	tcp := tcpRecord("10.0.0.5:40000", "198.51.100.1:443", "192.0.2.1:40000")
	icmp := sampleRecords()[3]
	syn := tcp
	syn.TCP.State = tcpStateSynSent
	udp := udpRecord("10.0.0.5:1", "198.51.100.1:2", "192.0.2.1:3")
	for _, c := range []struct {
		r    Record
		t    Timeouts
		want uint32
	}{
		{tcp, Timeouts{}, 432000},
		{tcp, Timeouts{TCPEstablished: time.Hour}, 3600},
		{syn, Timeouts{TCPEstablished: time.Hour}, 120},
		{udp, Timeouts{}, 120},
		{udp, Timeouts{UDPStream: 3 * time.Minute}, 180},
		{icmp, Timeouts{}, 30},
	} {
		if got := c.t.limit(&c.r); got != c.want {
			t.Errorf("%d state %d %+v: %d, want %d", c.r.Key.Proto, c.r.TCP.State, c.t, got, c.want)
		}
	}
}

// A sweep costs the sweeping peer's flows, not the cache's: a peer that
// sends resync ends in a loop cannot make a receiver scan everyone's.
func TestSweepIsPerPeer(t *testing.T) {
	const n = 200_000
	c := NewCache(CacheConfig{MaxFlows: n, Grace: time.Minute})
	c.Grant("honest", []netip.Addr{egressA})
	c.Grant("evil", []netip.Addr{egressB})
	recs := make([]Record, 0, n)
	for i := range n {
		recs = append(recs, udpRecord(fmt.Sprintf("10.%d.%d.%d:1", i/62500, i/250%250, i%250), "198.51.100.1:53", fmt.Sprintf("192.0.2.1:%d", i%60000+1024)))
	}
	c.Apply("honest", 1, recs, t0)
	c.Apply("evil", 1, []Record{udpRecord("10.0.0.5:1", "198.51.100.1:53", "192.0.2.2:1")}, t0)
	start := time.Now()
	c.Expire(t0) // a scan of every flow, dropping none
	scan := time.Since(start)
	start = time.Now()
	for range 100 {
		c.Sweep("evil", 1)
	}
	sweeps := time.Since(start)
	t.Logf("100 sweeps of one flow %v, one scan of %d flows %v", sweeps, n, scan)
	if sweeps > scan {
		t.Fatalf("100 sweeps of one peer's flow took %v, one scan of all %d flows %v", sweeps, n, scan)
	}
	if c.Len(egressA) != n {
		t.Fatalf("honest flows %d", c.Len(egressA))
	}
}

// A takeover pairs a NAT64 flow's IPv4 leg (from Xlat4) with the IPv6 leg
// its owner sent, by the port the IPv6 leg was translated to; legs of other
// flows, and other peers' legs, stay out.
func TestTakeoverPairsNAT64Legs(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 100, Grace: time.Minute, Xlat6: xlat6})
	c.Grant("node-a", []netip.Addr{egressA})
	c.Grant("node-c", []netip.Addr{egressB})
	// 198.51.100.1 is 64:ff9b::c633:6401.
	v4tcp := tcpRecord("192.0.0.2:3001", "198.51.100.1:443", "192.0.2.1:40001")
	v6tcp := tcpRecord("[fd00::5]:50000", "[64:ff9b::c633:6401]:443", "[fd6e:6a36:3400::2]:3001")
	v4ping := udpRecord("192.0.0.2:7", "198.51.100.1:2048", "192.0.2.1:9")
	v4ping.Key.Proto = ProtoICMP
	v6ping := udpRecord("[fd00::5]:1", "[64:ff9b::c633:6401]:32768", "[fd6e:6a36:3400::2]:7")
	v6ping.Key.Proto = ProtoICMPv6
	unpaired := udpRecord("[fd00::5]:50001", "[64:ff9b::c633:6401]:53", "[fd6e:6a36:3400::2]:3002")
	otherPort := tcpRecord("[fd00::6]:50000", "[64:ff9b::c633:6401]:443", "[fd6e:6a36:3400::2]:3009")
	c.Apply("node-a", 1, []Record{v4tcp, v6tcp, v4ping, v6ping, unpaired, otherPort}, t0)
	// node-c's leg with the very port, for its own egress.
	c.Apply("node-c", 1, []Record{tcpRecord("[fd00::7]:50000", "[64:ff9b::c633:6401]:443", "[fd6e:6a36:3400::2]:3001")}, t0)
	if c.Legs("node-a") != 4 || c.Legs("node-c") != 1 || c.Len(egressA) != 2 {
		t.Fatalf("legs %d %d, flows %d", c.Legs("node-a"), c.Legs("node-c"), c.Len(egressA))
	}
	p := testPolicy()
	flows, legs, pair := c.takeover(egressA, &p, t0)
	if len(flows) != 2 || len(legs) != 2 {
		t.Fatalf("flows %+v\nlegs %+v", flows, legs)
	}
	for i, f := range flows {
		want := v6tcp
		if f.Key.Proto == ProtoICMP {
			want = v6ping
		}
		if pair[i] < 0 || legs[pair[i]].Record != want {
			t.Fatalf("%+v paired with %v", f.Record, pair[i])
		}
	}
	// Without NAT64 in the policy, no legs.
	p.NAT64 = netip.Prefix{}
	if _, legs, _ := c.takeover(egressA, &p, t0); len(legs) != 0 {
		t.Fatalf("legs without NAT64: %+v", legs)
	}
}

// The policy admits only flows the gateway's forward chain lets out, to the
// egress being taken over, and masks and bounds what it admits.
func TestPolicyAdmit(t *testing.T) {
	good := udpRecord("10.0.0.5:5000", "198.51.100.1:53", "192.0.2.1:5000")
	goodTCP := tcpRecord("10.0.0.5:5000", "198.51.100.1:443", "192.0.2.1:5000")
	nat44 := udpRecord("192.0.0.2:3000", "198.51.100.1:53", "192.0.2.1:5000")
	leg := udpRecord("[fd00::5]:1000", "[64:ff9b::c633:6401]:53", "[fd6e:6a36:3400::2]:3000")
	p := testPolicy()
	for name, r := range map[string]Record{"udp": good, "tcp": goodTCP, "NAT64 IPv4 leg": nat44, "NAT64 IPv6 leg": leg} {
		r.Mark, r.Timeout = 0xffffffff, ^uint32(0)
		if err := p.admit(&r, egressA); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.Mark != p.MarkMask || r.Timeout == ^uint32(0) {
			t.Fatalf("%s: mark %#x timeout %d", name, r.Mark, r.Timeout)
		}
	}
	bad := map[string]struct {
		r    Record
		want error
	}{}
	add := func(name string, base Record, want error, f func(*Record)) {
		r := base
		f(&r)
		bad[name] = struct {
			r    Record
			want error
		}{r, want}
	}
	add("another egress", good, errNotEgress, func(r *Record) { r.NAT = ap("192.0.2.2:5000") })
	add("outside source", good, errSource, func(r *Record) { r.Key.Src = netip.MustParseAddr("203.0.113.9") })
	add("private destination", good, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("10.1.0.2") })
	add("own destination", good, errDestination, func(r *Record) { r.Key.Dst = egressA })
	add("translator destination", good, errDestination, func(r *Record) { r.Key.Dst = xlat4 })
	add("loopback destination", good, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("127.0.0.1") })
	add("multicast destination", good, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("224.0.0.1") })
	add("broadcast destination", good, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("255.255.255.255") })
	add("port 0", good, errNATPort, func(r *Record) { r.NAT = ap("192.0.2.1:0") })
	add("destroy", good, errDestroyOnly, func(r *Record) { r.Op = OpDestroy })
	add("leg from outside", leg, errSource, func(r *Record) { r.Key.Src = netip.MustParseAddr("2001:db8::5") })
	add("leg outside the prefix", leg, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("2001:db8::1") })
	add("leg to a private address", leg, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("64:ff9b::a01:2") })
	add("leg to a private address only its IPv4 form lists", leg, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("64:ff9b::ac10:1") })
	add("leg to loopback", leg, errDestination, func(r *Record) { r.Key.Dst = netip.MustParseAddr("64:ff9b::7f00:1") })
	add("leg ICMPv6 node information", leg, errNAT64Proto, func(r *Record) { r.Key.Proto, r.Key.DstPort = ProtoICMPv6, 139<<8 })
	add("IPv6 flow to an IPv6 egress", leg, errNotEgress, func(r *Record) { r.NAT = ap("[2001:db8:1::1]:3000") })
	for name, c := range bad {
		r := c.r
		if err := p.admit(&r, egressA); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// Without NAT64, neither leg is admitted.
	p.NAT64, p.Xlat4, p.Xlat6 = netip.Prefix{}, netip.Addr{}, netip.Addr{}
	for name, r := range map[string]Record{"IPv4 leg": nat44, "IPv6 leg": leg} {
		if err := p.admit(&r, egressA); err == nil {
			t.Errorf("%s admitted without NAT64", name)
		}
	}
}

// When a slot moves between two other peers, the new owner's flows are
// kept whichever grant the cache learns of first, and become the address's
// flows when the old owner loses it.
func TestCacheSlotMoveKeepsNewOwnersFlows(t *testing.T) {
	for _, newFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("new owner granted first %v", newFirst), func(t *testing.T) {
			c := NewCache(CacheConfig{})
			c.Grant("p1", []netip.Addr{egressA})
			c.Apply("p1", 1, []Record{udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")}, t0)
			moved := udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:2000")
			if newFirst {
				c.Grant("p2", []netip.Addr{egressA}) // both hold it, briefly
				c.Apply("p2", 2, []Record{moved}, t0)
				if c.Owner(egressA) != "p1" || c.Len(egressA) != 1 {
					t.Fatalf("before p1 lost it: owner %q, %d flows", c.Owner(egressA), c.Len(egressA))
				}
				c.Grant("p1", nil)
			} else {
				c.Grant("p1", nil)
				c.Grant("p2", []netip.Addr{egressA})
				c.Apply("p2", 2, []Record{moved}, t0)
			}
			fl := c.Flows(egressA, t0)
			if c.Owner(egressA) != "p2" || len(fl) != 1 || fl[0].Record != moved {
				t.Fatalf("after the move: owner %q, flows %+v", c.Owner(egressA), fl)
			}
			if s := c.Stats(); s.NotOwned != 0 || s.Flows != 1 {
				t.Fatalf("stats %+v", s)
			}
			// p2's own sweep and destroy reach them.
			c.Apply("p2", 2, []Record{{Op: OpDestroy, Key: moved.Key, NAT: moved.NAT}}, t0)
			if c.Len(egressA) != 0 {
				t.Fatal("the new owner's destroy missed its flow")
			}
		})
	}
}

// A peer's NAT64 legs are bounded by MaxFlows per address it serves: they
// carry the NAT64 flows of every one of its addresses.
func TestCacheLegBoundScalesWithGrants(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 2, Xlat6: xlat6})
	c.Grant("node-a", []netip.Addr{egressA, egressB, netip.MustParseAddr("192.0.2.3")})
	var legs []Record
	for i := range 8 {
		legs = append(legs, udpRecord(fmt.Sprintf("[fd00::5]:%d", 1000+i), "[64:ff9b::c633:6401]:53", fmt.Sprintf("[fd6e:6a36:3400::2]:%d", 3000+i)))
	}
	c.Apply("node-a", 1, legs, t0)
	if n := c.Legs("node-a"); n != 6 {
		t.Fatalf("%d legs held, want 2 per granted address, 6", n)
	}
	if s := c.Stats(); s.Rejected != 2 {
		t.Fatalf("stats %+v", s)
	}
}
