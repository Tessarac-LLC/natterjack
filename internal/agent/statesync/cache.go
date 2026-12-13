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
	"net/netip"
	"sync"
	"time"
)

// Cache holds peers' flows, the latest record of each, keyed by the egress
// address they were translated to. It lives in the agent, not the kernel,
// so a standby's conntrack holds nothing it does not serve.
//
// Each egress address's flows belong to one peer, its owner: the first peer
// granted the address (Grant) that sent a flow for it. Only the owner
// updates, destroys or sweeps them, and they are dropped as soon as the
// owner is no longer granted the address. A NAT64 flow's IPv6 leg is
// translated to the translator's address, the same on every gateway, so the
// legs are held per peer instead, and a takeover pairs them with the egress
// address's IPv4 legs.
//
// Every bound is per egress address or per peer, so no peer can crowd
// another out: at most MaxFlows flows per egress address and MaxFlows legs
// per peer, each kept no longer than the timeout bound plus Grace.
type Cache struct {
	mu     sync.Mutex
	cfg    CacheConfig
	egress map[netip.Addr]*bucket
	peers  map[string]*peerState
	n      int
	stats  CacheStats
}

// CacheConfig configures a cache.
type CacheConfig struct {
	// MaxFlows bounds the flows held for one egress address, and the NAT64
	// legs held for one peer. Default 65536.
	MaxFlows int
	// Grace is how long a flow stays after its timeout runs out. A sender
	// refreshes a flow's timeout only on a conntrack event or a resync, and
	// a live UDP flow sends no events, so Grace should exceed the resync
	// interval. Default 2 minutes.
	Grace time.Duration
	// Timeouts bound the timeout a record keeps here; zero fields are the
	// kernel's defaults.
	Timeouts Timeouts
	// Xlat6 is the NAT64 translator's IPv6 address: records translated to
	// it are NAT64 legs. Zero for a gateway without NAT64; then none are
	// held.
	Xlat6 netip.Addr
}

type bucket struct {
	owner string
	flows map[FlowKey]*cached
}

type peerState struct {
	granted map[netip.Addr]bool
	owned   map[netip.Addr]*bucket
	legs    *bucket
}

type cached struct {
	rec     Record
	gen     uint64
	seen    time.Time
	expires time.Time
}

// CacheStats are the cache's counters since it was made, and its size.
type CacheStats struct {
	Flows     int
	Applied   uint64 // updates stored
	Destroyed uint64 // flows removed by a destroy record
	Rejected  uint64 // new flows refused because their egress address (or the peer's legs) held MaxFlows
	NotOwned  uint64 // records for an egress address the peer is not granted, or another peer owns
	Expired   uint64 // flows removed because their timeout passed
	Swept     uint64 // flows removed because a resync did not name them
	Revoked   uint64 // flows removed because their owner lost the grant of their egress address
}

// NewCache makes a cache.
func NewCache(cfg CacheConfig) *Cache {
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = 1 << 16
	}
	if cfg.Grace <= 0 {
		cfg.Grace = 2 * time.Minute
	}
	return &Cache{cfg: cfg, egress: map[netip.Addr]*bucket{}, peers: map[string]*peerState{}}
}

// Grant sets the egress addresses peer may send flows for, the addresses of
// the slots it serves, and drops its flows for any address it no longer
// has. An empty set drops every flow of the peer, its NAT64 legs included,
// and forgets it. It returns how many flows it dropped.
func (c *Cache) Grant(peer string, egress []netip.Addr) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	ps := c.peers[peer]
	if len(egress) == 0 {
		if ps == nil {
			return 0
		}
		for a, b := range ps.owned {
			n += c.dropBucket(a, b)
		}
		if ps.legs != nil {
			n += len(ps.legs.flows)
			c.n -= len(ps.legs.flows)
		}
		delete(c.peers, peer)
	} else {
		if ps == nil {
			ps = &peerState{owned: map[netip.Addr]*bucket{}}
			c.peers[peer] = ps
		}
		ps.granted = make(map[netip.Addr]bool, len(egress))
		for _, a := range egress {
			ps.granted[a.Unmap()] = true
		}
		for a, b := range ps.owned {
			if !ps.granted[a] {
				n += c.dropBucket(a, b)
				delete(ps.owned, a)
			}
		}
	}
	c.stats.Revoked += uint64(n) //nolint:gosec // a count is never negative
	cacheDropped.WithLabelValues("revoked").Add(float64(n))
	c.sync()
	return n
}

// dropBucket forgets one peer's flows for an egress address. If they were
// the address's flows, those another peer granted the address kept aside
// take their place.
func (c *Cache) dropBucket(a netip.Addr, b *bucket) int {
	if c.egress[a] == b {
		delete(c.egress, a)
		next := ""
		for name, q := range c.peers {
			if q.owned[a] != nil && q.owned[a] != b && q.granted[a] && (next == "" || name < next) {
				next = name
			}
		}
		if next != "" {
			c.egress[a] = c.peers[next].owned[a]
		}
	}
	c.n -= len(b.flows)
	return len(b.flows)
}

// Peers returns the peers the cache holds a grant or flows for.
func (c *Cache) Peers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.peers))
	for p := range c.peers {
		out = append(out, p)
	}
	return out
}

// bucketFor returns peer's bucket for r, or nil when peer may not send
// it. It makes the bucket for an update. A peer granted an address another
// peer holds flows for keeps its own flows for it aside, and they become
// the address's flows when the other peer loses it: so when a slot moves
// between two peers, the new owner's flows are all there, whichever of
// their grants this cache learns of first.
func (c *Cache) bucketFor(ps *peerState, peer string, r *Record) *bucket {
	a := r.NAT.Addr()
	if c.cfg.Xlat6.IsValid() && a == c.cfg.Xlat6 {
		if ps.legs == nil && r.Op == OpUpdate {
			ps.legs = &bucket{owner: peer, flows: map[FlowKey]*cached{}}
		}
		return ps.legs
	}
	if !ps.granted[a] {
		return nil
	}
	b := ps.owned[a]
	if b == nil && r.Op == OpUpdate {
		b = &bucket{owner: peer, flows: map[FlowKey]*cached{}}
		ps.owned[a] = b
		if c.egress[a] == nil {
			c.egress[a] = b
		}
	}
	return b
}

// limit is the most flows b may hold: MaxFlows for an egress address's,
// and MaxFlows per granted address for a peer's NAT64 legs, which carry
// the NAT64 flows of every address the peer serves.
func (c *Cache) limit(ps *peerState, b *bucket) int {
	if b == ps.legs {
		return c.cfg.MaxFlows * max(1, len(ps.granted))
	}
	return c.cfg.MaxFlows
}

// Apply stores records from peer, stamped with gen (see Sweep). Records
// for an egress address peer is not granted or another peer owns are
// dropped and counted, as are new flows past the bound. Timeouts are cut to
// the bound.
func (c *Cache) Apply(peer string, gen uint64, recs []Record, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.stats
	ps := c.peers[peer]
	for i := range recs {
		r := &recs[i]
		var b *bucket
		if ps != nil {
			b = c.bucketFor(ps, peer, r)
		}
		if b == nil {
			if r.Op == OpUpdate || ps == nil || !c.mayDestroy(ps, r) {
				c.stats.NotOwned++
			}
			continue
		}
		if r.Op == OpDestroy {
			if _, ok := b.flows[r.Key]; ok {
				delete(b.flows, r.Key)
				c.n--
				c.stats.Destroyed++
			}
			continue
		}
		e, ok := b.flows[r.Key]
		if !ok {
			if len(b.flows) >= c.limit(ps, b) {
				c.stats.Rejected++
				continue
			}
			e = &cached{}
			b.flows[r.Key] = e
			c.n++
		}
		rec := *r
		rec.Timeout = min(rec.Timeout, c.cfg.Timeouts.limit(&rec))
		*e = cached{
			rec: rec, gen: gen, seen: now,
			expires: now.Add(time.Duration(rec.Timeout)*time.Second + c.cfg.Grace),
		}
		c.stats.Applied++
	}
	cacheRejected.WithLabelValues("full").Add(float64(c.stats.Rejected - before.Rejected))
	cacheRejected.WithLabelValues("not-owned").Add(float64(c.stats.NotOwned - before.NotOwned))
	c.sync()
}

// mayDestroy reports whether a destroy that found no bucket is harmless: one
// for a granted address the peer holds no flows for yet.
func (c *Cache) mayDestroy(ps *peerState, r *Record) bool {
	a := r.NAT.Addr()
	return ps.granted[a] || (c.cfg.Xlat6.IsValid() && a == c.cfg.Xlat6)
}

func (c *Cache) sync() {
	cachedFlows.Set(float64(c.n))
	c.stats.Flows = c.n
}

// buckets returns the buckets a peer owns: its egress addresses' and its
// NAT64 legs.
func (ps *peerState) buckets() []*bucket {
	out := make([]*bucket, 0, len(ps.owned)+1)
	for _, b := range ps.owned {
		out = append(out, b)
	}
	if ps.legs != nil {
		out = append(out, ps.legs)
	}
	return out
}

// Sweep drops peer's flows not stamped with gen: those a resync, which
// stamped every flow it named with gen, did not name. It looks at peer's
// flows only.
func (c *Cache) Sweep(peer string, gen uint64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	ps := c.peers[peer]
	if ps == nil {
		return 0
	}
	n := c.dropIn(ps.buckets(), func(e *cached) bool { return e.gen != gen })
	c.stats.Swept += uint64(n) //nolint:gosec // a count is never negative
	cacheDropped.WithLabelValues("swept").Add(float64(n))
	return n
}

// Expire drops flows whose timeout and grace have passed.
func (c *Cache) Expire(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ps := range c.peers {
		n += c.dropIn(ps.buckets(), func(e *cached) bool { return !now.Before(e.expires) })
	}
	c.stats.Expired += uint64(n) //nolint:gosec // a count is never negative
	cacheDropped.WithLabelValues("expired").Add(float64(n))
	return n
}

func (c *Cache) dropIn(buckets []*bucket, match func(*cached) bool) int {
	n := 0
	for _, b := range buckets {
		for k, e := range b.flows {
			if match(e) {
				delete(b.flows, k)
				n++
			}
		}
	}
	c.n -= n
	c.sync()
	return n
}

// Flows returns the unexpired flows translated to egress, each with the
// seconds its timeout had left at now, which may be zero or less for a flow
// within its grace.
func (c *Cache) Flows(egress netip.Addr, now time.Time) []CachedFlow {
	c.mu.Lock()
	defer c.mu.Unlock()
	return live(c.egress[egress.Unmap()], now)
}

func live(b *bucket, now time.Time) []CachedFlow {
	if b == nil {
		return nil
	}
	out := make([]CachedFlow, 0, len(b.flows))
	for _, e := range b.flows {
		if !now.Before(e.expires) {
			continue
		}
		left := int64(e.rec.Timeout) - int64(now.Sub(e.seen)/time.Second)
		out = append(out, CachedFlow{Record: e.rec, Left: left})
	}
	return out
}

// legKey pairs a NAT64 flow's IPv4 leg with its IPv6 leg: the IPv4 leg's
// source port (or ICMP identifier) is the port the IPv6 leg was translated
// to, its destination is the address the IPv6 destination embeds, and the
// protocol and ports carry over (ICMPv6 echo 128 becomes ICMP echo 8).
type legKey struct {
	proto       uint8
	port, dport uint16
	dst         netip.Addr
}

// takeover returns egress's flows and the IPv6 legs their owner sent for
// those that are a NAT64 flow's IPv4 leg (from Xlat4): pair[i] is the
// index in legs of flows[i]'s IPv6 leg, or -1.
func (c *Cache) takeover(egress netip.Addr, p *Policy, now time.Time) (flows, legs []CachedFlow, pair []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.egress[egress.Unmap()]
	flows = live(b, now)
	pair = make([]int, len(flows))
	for i := range pair {
		pair[i] = -1
	}
	if b == nil || !p.NAT64.IsValid() || !p.Xlat4.IsValid() || !p.Xlat6.IsValid() {
		return flows, nil, pair
	}
	ps := c.peers[b.owner]
	if ps == nil || ps.legs == nil {
		return flows, nil, pair
	}
	want := map[legKey]int{}
	for i := range flows {
		k := &flows[i].Key
		if k.Src == p.Xlat4 {
			want[legKey{proto: k.Proto, port: k.SrcPort, dport: k.DstPort, dst: k.Dst}] = i
		}
	}
	if len(want) == 0 {
		return flows, nil, pair
	}
	for _, l := range live(ps.legs, now) {
		if l.NAT.Addr() != p.Xlat6 {
			continue
		}
		dst, ok := embeddedAddr(p.NAT64, l.Key.Dst)
		if !ok {
			continue
		}
		k := legKey{proto: l.Key.Proto, port: l.NAT.Port(), dport: l.Key.DstPort, dst: dst}
		if k.proto == ProtoICMPv6 {
			if k.dport>>8 != 128 {
				continue
			}
			k.proto, k.dport = ProtoICMP, 8<<8|k.dport&0xff
		}
		if i, ok := want[k]; ok && pair[i] < 0 {
			pair[i] = len(legs)
			legs = append(legs, l)
		}
	}
	return flows, legs, pair
}

// CachedFlow is a cached record and the seconds its timeout has left.
type CachedFlow struct {
	Record
	Left int64
}

// Len returns the number of flows cached for egress.
func (c *Cache) Len(egress netip.Addr) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.egress[egress.Unmap()]; b != nil {
		return len(b.flows)
	}
	return 0
}

// Legs returns the number of NAT64 legs cached for peer.
func (c *Cache) Legs(peer string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ps := c.peers[peer]; ps != nil && ps.legs != nil {
		return len(ps.legs.flows)
	}
	return 0
}

// Owner returns the peer whose flows for egress the cache holds.
func (c *Cache) Owner(egress netip.Addr) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.egress[egress.Unmap()]; b != nil {
		return b.owner
	}
	return ""
}

// Stats returns the cache's counters and size.
func (c *Cache) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}
