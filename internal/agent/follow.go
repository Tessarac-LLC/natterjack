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
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// DefaultFollowWait is how long the steered flows of a gateway lost without
// warning wait for a gateway to hold its egress address before they are
// flushed, as without state sync: the controller moves the address once
// agents agree the gateway is down (seconds) or its node is not ready
// (about 40 seconds).
const DefaultFollowWait = 60 * time.Second

// Follow is what a source node remembers of a gateway of a pool with state
// sync, by the gateway's node address, so that the flows it steered there
// follow the gateway's egress address when the gateway dies.
//
// Every new flow such a gateway translates leaves from its own egress
// address, so the gateway's mark on this node names that address. When this
// node's probes lose the gateway, its mark is armed: its flows are not
// flushed, and its table sends them to whichever gateway holds the address
// (the controller's assignment lists it, and that gateway's agent says it
// holds it, its flows committed), or into a blackhole while none does, for
// at most the wait. An armed mark never carries a new flow. A gateway whose
// pod is gone stays allocated a mark (a ghost) until no flow on this node
// carries it.
type Follow struct {
	// Pool is the gateway's pool.
	Pool string `json:"pool"`
	// Slot is the slot the gateway served: a pod at the same node address
	// serving another slot or pool is another gateway, whose flows its mark
	// carries from then on.
	Slot string `json:"slot"`
	// Egress is the address the gateway's new flows leave from.
	Egress netip.Addr `json:"egress"`
	// Peers is set when the gateway had state sync peers: without one, no
	// gateway can take its address over.
	Peers bool `json:"peers,omitempty"`
	// Armed is set once the gateway was lost without warning: its flows
	// wait for, then follow, Egress.
	Armed bool `json:"armed,omitempty"`
	// Since is when an armed gateway's flows were last left with no holder
	// of Egress; zero while one holds it.
	Since time.Time `json:"since,omitzero"`
	// Holder is the node address of the gateway holding Egress for an
	// armed gateway, while one does.
	Holder netip.Addr `json:"holder,omitzero"`
}

// gatewayInfo is one gateway pod as follow reads it.
type gatewayInfo struct {
	pod  *corev1.Pod
	pool string
	g    v1.Gateway
	ok   bool // the assignment parsed
	raw  string
}

// egressInfo reports whether the gateway's assignment says anything of
// egress addresses: a hold's stand-in for a restarting agent says nothing.
func (gi gatewayInfo) egressInfo() bool {
	return gi.ok && (gi.g.EgressIP != "" || len(gi.g.EgressIPs) > 0)
}

// holds reports whether the controller assigned the gateway e and its agent
// says its data path holds e, under that same assignment.
func (gi gatewayInfo) holds(e netip.Addr) bool {
	if !gi.ok || !slices.Contains(gi.g.EgressIPs, e.String()) {
		return false
	}
	held, hash := v1.EgressHeld(gi.pod)
	return hash == v1.AssignmentHash(gi.raw) && slices.Contains(held, e.String())
}

// followIn is what Compute knows when it applies Follow.
type followIn struct {
	s        *Snapshot
	now      time.Time
	wait     time.Duration
	sync     map[string]bool // pools with state sync
	gateways map[netip.Addr]gatewayInfo
	stopping map[netip.Addr]bool
	// usable reports whether this node has a tunnel to the gateway at ip
	// (an encrypted one only once it knows its key).
	usable func(ip netip.Addr) bool
}

// followOut is what follow decided before marks are assigned.
type followOut struct {
	follows map[netip.Addr]Follow
	// ghosts are armed gateways with no pod, kept in the mark allocation.
	ghosts  []netip.Addr
	expired []netip.Addr
	next    time.Duration
}

// follow updates what this node remembers of state sync gateways, arms the
// ones lost without warning, finds the holder of each armed one's address,
// and ends the waits that ran out.
func follow(in followIn) followOut {
	out := followOut{follows: map[netip.Addr]Follow{}}
	for a, f := range in.s.Follows {
		// A pool that stopped syncing, or is gone, ends its gateways' waits:
		// their flows go as without state sync.
		if in.sync[f.Pool] && f.Egress.IsValid() && a.IsValid() {
			out.follows[a] = f
		}
	}
	// Remember gateways serving their own egress address.
	for a, gi := range in.gateways {
		f, known := out.follows[a]
		e, own := serving(a, gi, in)
		// A slot not recorded (none is from a build before Slot) is not
		// known to differ.
		other := known && gi.ok && (gi.pool != f.Pool || f.Slot != "" && gi.g.SlotID != f.Slot || gi.egressInfo() && gi.g.EgressIP != f.Egress.String())
		switch {
		case f.Armed && other:
			// Another gateway at the node address (reused for a new node,
			// or given another slot or pool): the lost one's flows end, as
			// without state sync, before its mark carries the new one's.
			delete(out.follows, a)
			out.expired = append(out.expired, a)
			if e {
				out.follows[a] = Follow{Pool: gi.pool, Slot: gi.g.SlotID, Egress: own, Peers: gi.g.StateSync != nil && len(gi.g.StateSync.Peers) > 0}
			}
		case f.Armed:
			// Lost: what it served is what its flows follow.
		case own.IsValid() && e:
			out.follows[a] = Follow{Pool: gi.pool, Slot: gi.g.SlotID, Egress: own, Peers: gi.g.StateSync != nil && len(gi.g.StateSync.Peers) > 0}
		case known && (other || gi.pod.Annotations[v1.AnnotationDrainStarted] != ""):
			// Drained on purpose, or another slot now: its flows go as
			// without state sync. (A hold's stand-in, which says nothing
			// of addresses, changes nothing.)
			delete(out.follows, a)
		}
	}
	for a, f := range out.follows {
		_, present := in.gateways[a]
		switch {
		case !f.Armed && in.s.Down[a] && f.Peers:
			f.Armed = true
		case !f.Armed && !present:
			// Gone without being lost: nothing to follow.
			delete(out.follows, a)
			continue
		case f.Armed && !present && in.s.Idle[a]:
			// A ghost with no flow left on this node.
			delete(out.follows, a)
			continue
		}
		if !f.Armed {
			out.follows[a] = f
			continue
		}
		h, ok := holder(a, f, in)
		switch {
		case ok && h == a:
			// The gateway holds its address again: disarmed.
			f = Follow{Pool: f.Pool, Slot: f.Slot, Egress: f.Egress, Peers: f.Peers}
		case ok:
			f.Holder, f.Since = h, time.Time{}
		default:
			f.Holder = netip.Addr{}
			if f.Since.IsZero() {
				f.Since = in.now
			}
			left := f.Since.Add(in.wait).Sub(in.now)
			if left <= 0 {
				delete(out.follows, a)
				out.expired = append(out.expired, a)
				continue
			}
			if out.next == 0 || left < out.next {
				out.next = left
			}
		}
		out.follows[a] = f
		if _, present := in.gateways[a]; !present && f.Armed {
			out.ghosts = append(out.ghosts, a)
		}
	}
	slices.SortFunc(out.ghosts, netip.Addr.Compare)
	slices.SortFunc(out.expired, netip.Addr.Compare)
	return out
}

// serving reports whether the gateway serves its own egress address for a
// pool with state sync, and that address.
func serving(a netip.Addr, gi gatewayInfo, in followIn) (bool, netip.Addr) {
	if !gi.ok || !in.sync[gi.pool] || gi.g.EgressIP == "" || !slices.Contains(gi.g.EgressIPs, gi.g.EgressIP) {
		return false, netip.Addr{}
	}
	own, err := netip.ParseAddr(gi.g.EgressIP)
	if err != nil || !own.Is4() {
		return false, netip.Addr{}
	}
	ready := v1.GatewayReady(gi.pod, gi.g.SlotID) && gi.pod.Annotations[v1.AnnotationDrainStarted] == "" &&
		!in.s.Down[a] && !in.stopping[a] && gi.holds(own)
	return ready, own
}

// holder finds the gateway holding f.Egress for armed gateway a: the
// gateway itself when it holds it again, else one of its pool this node
// does not see down and has a tunnel to, that the controller assigned the
// address and that says it holds it. The holder of the last pass stays one
// while its pod says nothing of addresses (a hold's stand-in, its agent
// restarting).
func holder(a netip.Addr, f Follow, in followIn) (netip.Addr, bool) {
	ok := func(h netip.Addr, gi gatewayInfo) bool {
		return gi.pool == f.Pool && gi.pod.DeletionTimestamp == nil && !in.s.Down[h] && in.usable(h)
	}
	if gi, present := in.gateways[a]; present && ok(a, gi) && gi.holds(f.Egress) {
		return a, true
	}
	var found []netip.Addr
	for h, gi := range in.gateways {
		if h != a && ok(h, gi) && gi.holds(f.Egress) {
			found = append(found, h)
		}
	}
	if len(found) > 0 {
		return slices.MinFunc(found, netip.Addr.Compare), true
	}
	if gi, present := in.gateways[f.Holder]; f.Holder.IsValid() && f.Holder != a && present && ok(f.Holder, gi) && !gi.egressInfo() {
		return f.Holder, true
	}
	return netip.Addr{}, false
}

// followGateways reads the gateway pods for follow, by node address.
func followGateways(pods []corev1.Pod, ipOf map[string]netip.Addr) map[netip.Addr]gatewayInfo {
	out := map[netip.Addr]gatewayInfo{}
	for i := range pods {
		p := &pods[i]
		a, ok := ipOf[p.Spec.NodeName]
		pool := p.Labels[v1.LabelPool]
		if !ok || pool == "" || p.DeletionTimestamp != nil {
			continue
		}
		raw := p.Annotations[v1.AnnotationGateway]
		var g v1.Gateway
		parsed := raw != "" && json.Unmarshal([]byte(raw), &g) == nil && g.Pool == pool
		out[a] = gatewayInfo{pod: p, pool: pool, g: g, ok: parsed, raw: raw}
	}
	return out
}

// syncPools are the pools with state sync.
func syncPools(pools []v1.EgressPool) map[string]bool {
	out := map[string]bool{}
	for i := range pools {
		if pools[i].Spec.StateSyncEnabled() {
			out[pools[i].Name] = true
		}
	}
	return out
}

// CloneFollows copies a set of remembered gateways.
func CloneFollows(in map[netip.Addr]Follow) map[netip.Addr]Follow { return maps.Clone(in) }
