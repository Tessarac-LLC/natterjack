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
type Cache struct {
	mu    sync.Mutex
	max   int
	grace time.Duration
	flows map[netip.Addr]map[FlowKey]*cached
	n     int
	stats CacheStats
}

type cached struct {
	rec     Record
	peer    string
	gen     uint64
	seen    time.Time
	expires time.Time
}

// CacheStats are the cache's counters since it was made, and its size.
type CacheStats struct {
	Flows     int
	Applied   uint64 // updates stored
	Destroyed uint64 // flows removed by a destroy record
	Rejected  uint64 // new flows refused because the cache was full
	Expired   uint64 // flows removed because their timeout passed
	Swept     uint64 // flows removed because a resync did not name them
}

// NewCache makes a cache of at most maxFlows flows. A flow expires grace
// after its timeout runs out: a sender refreshes a flow's timeout only on a
// conntrack event or a resync, and a live UDP flow sends no events, so grace
// should exceed the resync interval.
func NewCache(maxFlows int, grace time.Duration) *Cache {
	return &Cache{max: maxFlows, grace: grace, flows: map[netip.Addr]map[FlowKey]*cached{}}
}

// Apply stores records from peer, stamped with gen (see Sweep).
func (c *Cache) Apply(peer string, gen uint64, recs []Record, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.stats
	for i := range recs {
		r := &recs[i]
		egress := r.NAT.Addr()
		bucket := c.flows[egress]
		if r.Op == OpDestroy {
			if _, ok := bucket[r.Key]; ok {
				c.remove(egress, bucket, r.Key)
				c.stats.Destroyed++
			}
			continue
		}
		e, ok := bucket[r.Key]
		if !ok {
			if c.n >= c.max {
				c.stats.Rejected++
				continue
			}
			if bucket == nil {
				bucket = map[FlowKey]*cached{}
				c.flows[egress] = bucket
			}
			e = &cached{}
			bucket[r.Key] = e
			c.n++
		}
		*e = cached{
			rec: *r, peer: peer, gen: gen, seen: now,
			expires: now.Add(time.Duration(r.Timeout)*time.Second + c.grace),
		}
		c.stats.Applied++
	}
	cacheRejected.Add(float64(c.stats.Rejected - before.Rejected))
	cachedFlows.Add(float64(c.n - before.Flows))
	c.stats.Flows = c.n
}

func (c *Cache) remove(egress netip.Addr, bucket map[FlowKey]*cached, k FlowKey) {
	delete(bucket, k)
	c.n--
	if len(bucket) == 0 {
		delete(c.flows, egress)
	}
}

// Sweep drops peer's flows not stamped with gen: those a resync, which
// stamped every flow it named with gen, did not name.
func (c *Cache) Sweep(peer string, gen uint64) int {
	return c.drop(func(e *cached) bool { return e.peer == peer && e.gen != gen }, &c.stats.Swept)
}

// Expire drops flows whose timeout and grace have passed.
func (c *Cache) Expire(now time.Time) int {
	return c.drop(func(e *cached) bool { return !now.Before(e.expires) }, &c.stats.Expired)
}

func (c *Cache) drop(match func(*cached) bool, counter *uint64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for egress, bucket := range c.flows {
		for k, e := range bucket {
			if match(e) {
				c.remove(egress, bucket, k)
				n++
			}
		}
	}
	*counter += uint64(n) //nolint:gosec // a count is never negative
	cachedFlows.Sub(float64(n))
	c.stats.Flows = c.n
	return n
}

// Flows returns the unexpired flows translated to egress, each with the
// seconds its timeout had left at now, which may be zero or less for a flow
// within its grace.
func (c *Cache) Flows(egress netip.Addr, now time.Time) []CachedFlow {
	c.mu.Lock()
	defer c.mu.Unlock()
	bucket := c.flows[egress]
	out := make([]CachedFlow, 0, len(bucket))
	for _, e := range bucket {
		if !now.Before(e.expires) {
			continue
		}
		left := int64(e.rec.Timeout) - int64(now.Sub(e.seen)/time.Second)
		out = append(out, CachedFlow{Record: e.rec, Left: left})
	}
	return out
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
	return len(c.flows[egress])
}

// Stats returns the cache's counters and size.
func (c *Cache) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}
