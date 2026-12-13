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

package agent

import (
	"cmp"
	"encoding/binary"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
)

// Ring spreads a node's buckets over gateways evenly, by rendezvous hashing
// with a quota: each gateway takes Buckets/n of them, and Buckets%n of them,
// picked by a hash of the gateway and self (the node computing the ring),
// one more, so the extras fall on different gateways from node to node
// rather than on the same ones cluster-wide. Buckets go out in order of the
// highest score any gateway has for them, each to its best-scoring gateway
// with room left. Plain rendezvous hashing left shares far apart (two
// gateways at 28 and 36 buckets), and the busiest gateway caps the pool.
//
// A ring is a node's own: it steers that node's flows only. It is a
// function of the gateways and self, so it is the same on every pass.
// Removing a gateway moves its buckets and a few of the others' (an average
// of up to about 5 of 64). A moved bucket changes the gateway of new flows,
// and of a flow whose conntrack entry on this node has expired, such as UDP
// idle past the node's timeout: that flow then leaves from another public
// address. An established flow whose entry lives keeps its gateway by its
// mark.
func Ring(gateways map[netip.Addr]uint32, self netip.Addr) [Buckets]uint32 {
	var ring [Buckets]uint32
	if len(gateways) == 0 {
		return ring
	}
	ips := slices.SortedFunc(maps.Keys(gateways), netip.Addr.Compare)
	room := make(map[netip.Addr]int, len(ips))
	for _, ip := range ips {
		room[ip] = Buckets / len(ips)
	}
	extra := slices.Clone(ips)
	slices.SortStableFunc(extra, func(x, y netip.Addr) int { return cmp.Compare(rank(self, y), rank(self, x)) })
	for _, ip := range extra[:Buckets%len(ips)] {
		room[ip]++
	}
	type bid struct {
		score  uint64
		bucket int
		ip     netip.Addr
	}
	bids := make([]bid, 0, Buckets*len(ips))
	for b := range Buckets {
		for _, ip := range ips {
			bids = append(bids, bid{score(b, ip), b, ip})
		}
	}
	// Highest score first; ties, astronomically rare, by address and then
	// bucket, so every node orders them alike.
	slices.SortFunc(bids, func(x, y bid) int {
		if c := cmp.Compare(y.score, x.score); c != 0 {
			return c
		}
		if c := x.ip.Compare(y.ip); c != 0 {
			return c
		}
		return cmp.Compare(x.bucket, y.bucket)
	})
	var taken [Buckets]bool
	for _, b := range bids {
		if taken[b.bucket] || room[b.ip] == 0 {
			continue
		}
		ring[b.bucket], taken[b.bucket] = gateways[b.ip], true
		room[b.ip]--
	}
	return ring
}

// rank orders gateways for the extra buckets, differently for each node.
func rank(self, ip netip.Addr) uint64 {
	h := fnv.New64a()
	a, b := self.As16(), ip.As16()
	_, _ = h.Write(a[:])
	_, _ = h.Write(b[:])
	return mix(h.Sum64())
}

func score(bucket int, ip netip.Addr) uint64 {
	h := fnv.New64a()
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(bucket)) //nolint:gosec // bucket < Buckets
	_, _ = h.Write(b[:])
	a := ip.As16()
	_, _ = h.Write(a[:])
	return mix(h.Sum64())
}

// mix is the splitmix64 finalizer: FNV alone mixes inputs that differ in
// their last bytes poorly.
func mix(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
