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

// Package agent computes and applies the data path of one node: steering
// selected traffic to gateways and, on a gateway node, serving a slot.
package agent

import (
	"net"
	"net/netip"
	"slices"
	"time"
)

// Buckets is the number of hash buckets per pool. New flows hash into a
// bucket; each bucket names one gateway. A fixed bucket count lets the agent
// change gateways by rewriting map elements, never rules.
const Buckets = 64

// Desired is the complete data path one node should have.
type Desired struct {
	// SlotMACs are the hardware addresses of every slot of every pool
	// (SlotStatus.MAC): the host namespace drops what arrives for them, so
	// a slot attached to this node takes nothing before its gateway moves
	// it into the gateway namespace.
	SlotMACs []net.HardwareAddr
	// NodeIP is this node's IPv4 address. Steered flows are translated to it
	// (NAT64 flows to the IPv6 address embedding it) before they enter the
	// tunnel, so replies find their way back.
	NodeIP netip.Addr
	// Nodes are the IPv4 addresses of every node in the cluster: the only
	// sources a gateway accepts tunnel traffic from, and the destinations it
	// returns replies to.
	Nodes []netip.Addr
	// Excluded destinations are never steered: IPv4 prefixes, and IPv6
	// ones within NAT64 prefixes. An IPv4 prefix also excludes the NAT64
	// addresses that embed it.
	Excluded []netip.Prefix
	// Steers select traffic, one per policy that applies to this node.
	Steers []Steer
	// Rings map each pool's buckets to gateway marks. A pool with no live
	// gateway has no ring, and its traffic is left to the node's own routes.
	Rings map[string][Buckets]uint32
	// CrossZone are the pools, sorted, whose rings use other zones'
	// gateways because none in this node's zone is live.
	CrossZone []string
	// Gateways map each mark in use to the gateway's node IP. Marks stay
	// while a gateway drains so its established flows keep working.
	Gateways map[uint32]netip.Addr
	// WireGuard holds the public key of each gateway, by mark, whose pool
	// encrypts its tunnel. Other gateways are reached over GENEVE.
	WireGuard map[uint32]string
	// TunnelPorts are the GENEVE ports each node's agent publishes that its
	// node receives on, by node IP. A node sends to a peer's next tunnel port
	// only when the peer has published it; to a peer not listed, it sends to
	// the tunnel port every release receives on.
	TunnelPorts map[netip.Addr][]uint16
	// Failed are the marks of gateways this node's probes have seen down
	// for their pool's flush delay (v1.Probe.FlushAfter). Flows pinned to
	// them are flushed, so their next packet picks a live gateway. A
	// gateway down for less takes no new flows, and keeps its open ones.
	Failed []uint32
	// FlushNext is how long until the next down gateway's flush delay
	// ends, or 0.
	FlushNext time.Duration
	// Gateway is set when this node serves a slot.
	Gateway *GatewayRole
	// NAT64 holds the NAT64 prefix of every pool that translates IPv6 to
	// IPv4. A pool not in it has no IPv6 anywhere in the data path.
	NAT64 map[string]netip.Prefix
	// Follows is what this node remembers of state sync gateways after
	// this pass (Follow), for the next pass and the agent's state file.
	Follows map[netip.Addr]Follow
	// Armed are the marks, sorted, of gateways lost without warning whose
	// flows wait for or follow their egress address: never flushed, and
	// never routed through the node's own tables.
	Armed []uint32
	// Redirects send an armed mark's packets the way the mark of the
	// gateway holding its egress address goes.
	Redirects map[uint32]uint32
	// Ghosts are the armed marks, sorted, whose gateway has no pod any
	// more: not probed, and kept until no flow carries them.
	Ghosts []uint32
	// Expired are the gateways, sorted, whose flows stopped waiting for
	// their egress address this pass: they are flushed.
	Expired []netip.Addr
	// FollowNext is how long until the next armed mark's wait ends, or 0.
	FollowNext time.Duration
	// Evicted are the ghosts let go this pass before their flows ended,
	// and why (EvictedMaskFull, EvictedCap, EvictedAge); each is also in
	// Expired.
	Evicted map[netip.Addr]string
}

// Steer selects traffic for one pool.
type Steer struct {
	// Name identifies the policy, unique on the node.
	Name string
	// Pool whose gateways carry the traffic.
	Pool string
	// Sources are the IPv4 addresses of selected pods on this node.
	Sources []netip.Addr
	// Sources6 are their IPv6 addresses, steered to the pool's NAT64
	// prefix when the pool translates.
	Sources6 []netip.Addr
	// Node steers the node's own traffic, including host-network pods.
	Node bool
	// Excluded destinations, in addition to Desired.Excluded: IPv4
	// prefixes, and IPv6 ones within NAT64 prefixes.
	Excluded []netip.Prefix
}

// GatewayRole is the slot this node serves.
type GatewayRole struct {
	Pool string
	// SlotID is the cloud identifier of the slot, named in the readiness
	// condition.
	SlotID string
	// MAC finds the slot interface when it appears on the node.
	MAC string
	// Address is the slot's private IP with its subnet's prefix length.
	Address netip.Prefix
	// Router is the subnet's router, the slot's next hop to the internet.
	Router netip.Addr
	// Public is the address traffic leaves from, checked by the self-test.
	Public netip.Addr
	// Egress is the slot's own egress address, which carries Public: new
	// flows are translated to it while the slot interface holds it.
	// Invalid for a slot without one, whose flows are translated to
	// Address.
	Egress netip.Addr
	// Held are the egress addresses on the slot interface, sorted: Egress
	// unless another gateway took it over, and any moved here from a slot
	// whose gateway died, whose flows this gateway carries on.
	Held []netip.Addr
	// Routed are the only sources a route table may send through the slot,
	// IPv4 and (for NAT64) IPv6. Traffic arriving on the slot from anywhere
	// else is dropped, so a packet with a forged source is never translated
	// and sent out.
	Routed []netip.Prefix
	// Router6 is the subnet router's IPv6 address, where replies to routed
	// IPv6 sources go.
	Router6 netip.Addr
	// NAT64 is the pool's NAT64 prefix; invalid when the pool does not
	// translate.
	NAT64 netip.Prefix
	// Draining is set when the gateway must stop taking new flows.
	Draining bool
	// WireGuard is set when the pool encrypts its tunnel. The gateway then
	// accepts traffic only over WireGuard, from Peers.
	WireGuard bool
	// Peers are the WireGuard public keys of the cluster's nodes, by node IP.
	// A node's key is accepted only for traffic from that node's address.
	Peers map[netip.Addr]string
	// LoadBalancer is set when the pool's route tables send to a Gateway
	// Load Balancer, which encapsulates the routed flows to this gateway.
	LoadBalancer *LoadBalancer
	// StateSync is set when the pool syncs connection state: the gateways
	// this one exchanges flows with.
	StateSync *StateSync
}

// StateSync is who a gateway syncs connection state with.
type StateSync struct {
	// Peers are the other gateways of the pool in the slot's zone, by node
	// name.
	Peers map[string]SyncPeer
}

// SyncPeer is one gateway a gateway syncs with.
type SyncPeer struct {
	// Addr is the IPv4 address its agent listens on.
	Addr netip.Addr
	// Egress are the egress addresses it holds, sorted: the only ones whose
	// flows it may send.
	Egress []netip.Addr
}

// EgressAway reports whether the slot has an egress address that is on
// another slot now: the one that took it over when this slot's gateway died.
func (g *GatewayRole) EgressAway() bool {
	return g.Egress.IsValid() && !slices.Contains(g.Held, g.Egress)
}

// Standby reports whether the gateway stands by: its own egress address is
// on another slot and its slot holds none, so it has no public address and
// carries no traffic until it takes over a dead gateway's addresses.
func (g *GatewayRole) Standby() bool {
	return g.EgressAway() && len(g.Held) == 0
}

// SNATTo is the address new flows leaving the slot are translated to: the
// slot's own egress address while it holds it, else the first it holds (one
// it took over while its own was elsewhere), else its private address
// (v1.SNATAddress says the same of the assignment).
func (g *GatewayRole) SNATTo() netip.Addr {
	if g.Egress.IsValid() && !g.EgressAway() {
		return g.Egress
	}
	if len(g.Held) > 0 {
		return g.Held[0]
	}
	return g.Address.Addr()
}

// DefaultHealthCheckPort is where a gateway answers the load balancer's
// health check when the assignment names no port.
const DefaultHealthCheckPort = 6088

// LoadBalancer is what a gateway needs to take a Gateway Load Balancer's
// traffic.
type LoadBalancer struct {
	// Targets are the addresses on the slot interface the load balancer
	// sends GENEVE to, sorted.
	Targets []netip.Addr
	// Sources are the only outer sources GENEVE is taken from: the load
	// balancer's subnets in the slot's zone.
	Sources []netip.Prefix
	// HealthPort is the TCP port of the health check, on every target.
	HealthPort uint16
}
