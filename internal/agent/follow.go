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

// DefaultGhostMax and DefaultGhostMaxAge bound the ghosts a source node
// keeps (Follow): at most a quarter of the default mark mask's 255 marks,
// and for at most a day, however long their flows live. A connection
// through a dead gateway that outlives the bound is flushed and ends.
const (
	DefaultGhostMax    = 64
	DefaultGhostMaxAge = 24 * time.Hour
)

// Why a ghost was let go before its flows ended (Desired.Evicted).
const (
	EvictedMaskFull = "mask-full" // a live gateway needed its mark
	EvictedCap      = "cap"       // more ghosts than the cap
	EvictedAge      = "age"       // older than the maximum age
)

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
	// Egress is the address the gateway's new flows leave from
	// (v1.SNATAddress): its own, or the first it holds of those it took
	// over while its own was elsewhere.
	Egress netip.Addr `json:"egress"`
	// Own is the slot's own egress address, which tells the gateway apart
	// from another at the same node address; when unset (a record from
	// before it), Egress does.
	Own netip.Addr `json:"own,omitzero"`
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
	// Lost is when the gateway was armed: ghosts are let go oldest first.
	Lost time.Time `json:"lost,omitzero"`
	// Expire ends the wait at the next pass, decided after this pass's
	// marks were assigned (a holder this node has no mark for): its mark
	// stays armed, a blackhole, until then.
	Expire bool `json:"expire,omitempty"`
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
	// ghostMax and ghostMaxAge bound the ghosts kept.
	ghostMax    int
	ghostMaxAge time.Duration
}

// followOut is what follow decided before marks are assigned.
type followOut struct {
	follows map[netip.Addr]Follow
	// ghosts are armed gateways with no pod, kept in the mark allocation.
	ghosts  []netip.Addr
	expired []netip.Addr
	// evicted are the ghosts let go before their flows ended, and why.
	evicted map[netip.Addr]string
	next    time.Duration
}

// follow updates what this node remembers of state sync gateways, arms the
// ones lost without warning, finds the holder of each armed one's address,
// and ends the waits that ran out.
func follow(in followIn) followOut {
	out := followOut{follows: map[netip.Addr]Follow{}, evicted: map[netip.Addr]string{}}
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
		was := f.Own
		if !was.IsValid() {
			was = f.Egress
		}
		other := known && gi.ok && (gi.pool != f.Pool || f.Slot != "" && gi.g.SlotID != f.Slot || gi.egressInfo() && gi.g.EgressIP != was.String())
		switch {
		case f.Armed && other:
			// Another gateway at the node address (reused for a new node,
			// or given another slot or pool): the lost one's flows end, as
			// without state sync, before its mark carries the new one's.
			delete(out.follows, a)
			out.expired = append(out.expired, a)
			if e {
				out.follows[a] = Follow{Pool: gi.pool, Slot: gi.g.SlotID, Egress: own, Own: ownAddr(gi.g), Peers: gi.g.StateSync != nil && len(gi.g.StateSync.Peers) > 0}
			}
		case f.Armed:
			// Lost: what it served is what its flows follow.
		case own.IsValid() && e:
			out.follows[a] = Follow{Pool: gi.pool, Slot: gi.g.SlotID, Egress: own, Own: ownAddr(gi.g), Peers: gi.g.StateSync != nil && len(gi.g.StateSync.Peers) > 0}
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
		case !f.Armed && (in.s.Down[a] && f.Peers || takenOver(a, f, in)):
			// Lost: this node's probes lost it, or another gateway holds
			// its address, which the controller moves only off a gateway
			// that died. The latter is often first: a gateway whose
			// instance shuts down goes on answering probes for seconds
			// (measured on EKS: 15 s) after it stopped forwarding, while
			// the controller acts on its node going not ready at once.
			f.Armed, f.Lost = true, in.now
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
		if f.Expire {
			delete(out.follows, a)
			out.expired = append(out.expired, a)
			continue
		}
		if f.Lost.IsZero() {
			f.Lost = in.now // remembered by a build before Lost
		}
		// waits reports whether the wait is still on, counting it.
		waits := func() bool {
			if f.Since.IsZero() {
				f.Since = in.now
			}
			left := f.Since.Add(in.wait).Sub(in.now)
			if left <= 0 {
				return false
			}
			if out.next == 0 || left < out.next {
				out.next = left
			}
			return true
		}
		h, ok := holder(a, f, in)
		switch {
		case ok && h == a:
			// The gateway holds its address again: disarmed.
			f = Follow{Pool: f.Pool, Slot: f.Slot, Egress: f.Egress, Own: f.Own, Peers: f.Peers}
		case ok:
			f.Holder, f.Since = h, time.Time{}
		default:
			f.Holder = netip.Addr{}
			if !waits() {
				delete(out.follows, a)
				out.expired = append(out.expired, a)
				continue
			}
		}
		out.follows[a] = f
		if _, present := in.gateways[a]; !present && f.Armed {
			out.ghosts = append(out.ghosts, a)
		}
	}
	// Ghosts are bounded: by age, then by number, the oldest going first.
	slices.SortFunc(out.ghosts, func(x, y netip.Addr) int { return out.follows[x].Lost.Compare(out.follows[y].Lost) })
	var kept []netip.Addr
	for i, a := range out.ghosts {
		switch {
		case in.ghostMaxAge > 0 && !in.now.Before(out.follows[a].Lost.Add(in.ghostMaxAge)):
			out.evicted[a] = EvictedAge
		case in.ghostMax > 0 && len(out.ghosts)-i > in.ghostMax:
			out.evicted[a] = EvictedCap
		default:
			kept = append(kept, a)
			continue
		}
		delete(out.follows, a)
		out.expired = append(out.expired, a)
	}
	out.ghosts = kept
	slices.SortFunc(out.expired, netip.Addr.Compare)
	return out
}

// serving reports whether the gateway serves for a pool with state sync,
// and the egress address its new flows leave from (v1.SNATAddress): its
// own while its slot holds it, else the first it holds of those it took
// over. A gateway holding none (standing by) serves no flows.
func serving(a netip.Addr, gi gatewayInfo, in followIn) (bool, netip.Addr) {
	if !gi.ok || !in.sync[gi.pool] {
		return false, netip.Addr{}
	}
	own, err := netip.ParseAddr(v1.SNATAddress(gi.g))
	if err != nil || !own.Is4() {
		return false, netip.Addr{}
	}
	ready := v1.GatewayReady(gi.pod, gi.g.SlotID) && gi.pod.Annotations[v1.AnnotationDrainStarted] == "" &&
		!in.s.Down[a] && !in.stopping[a] && gi.holds(own)
	return ready, own
}

// ownAddr is the slot's own egress address in g, invalid if none.
func ownAddr(g v1.Gateway) netip.Addr {
	a, err := netip.ParseAddr(g.EgressIP)
	if err != nil {
		return netip.Addr{}
	}
	return a
}

// holder finds the gateway holding f.Egress for armed gateway a: the
// gateway itself when it holds it again, else one of its pool this node
// does not see down and has a tunnel to, that the controller assigned the
// address and that says it holds it, under that same assignment, one that
// serves first. The controller names an address in an assignment only once
// the cloud has moved it there (a move that fails is taken back out of the
// assignment in the same pass), and moves it away only by writing another
// assignment, whose hash a claim made of the old one does not carry: so a
// claim never outlives the address. It moves an address only off a gateway
// that died, so a new holder may still be self-testing: it has committed
// the flows, and the cloud delivers their replies to it, not to the last.
// The holder of the last pass keeps its place while its word lags.
func holder(a netip.Addr, f Follow, in followIn) (h netip.Addr, ok bool) {
	usable := func(h netip.Addr, gi gatewayInfo) bool {
		return gi.pool == f.Pool && !in.s.Down[h] && in.usable(h)
	}
	var found, serving []netip.Addr
	for h, gi := range in.gateways {
		if h != a && usable(h, gi) && gi.holds(f.Egress) {
			found = append(found, h)
			if v1.GatewayReady(gi.pod, gi.g.SlotID) {
				serving = append(serving, h)
			}
		}
	}
	switch {
	case len(serving) > 0:
		return slices.MinFunc(serving, netip.Addr.Compare), true
	case len(found) > 0:
		return slices.MinFunc(found, netip.Addr.Compare), true
	}
	// The holder of the last pass stays one while the controller still
	// names the address in its assignment, or its pod says nothing of
	// addresses: its flows were committed, and only its word lags, while
	// its agent applies a rewritten assignment (each rewrite changes the
	// hash its claim must carry: a few per takeover, as peers and target
	// addresses change) or restarts (a hold's copy carries no claim).
	prev, prevOK := in.gateways[f.Holder]
	if prevOK && f.Holder.IsValid() && f.Holder != a && usable(f.Holder, prev) && (!prev.egressInfo() || slices.Contains(prev.g.EgressIPs, f.Egress.String())) {
		return f.Holder, true
	}
	// The gateway itself, only when no other holds the address: a lost
	// gateway still answering its probes keeps its claim, under an
	// assignment this node may not yet have seen the controller clear.
	if gi, present := in.gateways[a]; present && usable(a, gi) && gi.holds(f.Egress) {
		return a, true
	}
	return netip.Addr{}, false
}

// takenOver reports whether a is lost to another gateway of its pool that
// holds the egress address remembered for it: assigned it by the controller
// and saying it holds it under that assignment, and reachable from this node
// (a tunnel, its key known), so a's flows are not armed into a blackhole.
// Only a gateway with peers has a taker, and only one whose own word no
// longer stands for the address is lost: gone, unassigned it, or stood for
// by a hold's copy, whose claim is stripped (its agent stopped). A gateway
// that holds it, or that the controller still names with a claim of its
// own, is live: another's claim is then the stale word of the previous
// holder, whose agent has yet to see its assignment rewritten.
func takenOver(a netip.Addr, f Follow, in followIn) bool {
	if !f.Peers {
		return false
	}
	if gi, present := in.gateways[a]; present {
		if gi.holds(f.Egress) {
			return false
		}
		if _, hash := v1.EgressHeld(gi.pod); hash != "" && gi.ok && slices.Contains(gi.g.EgressIPs, f.Egress.String()) {
			return false
		}
	}
	for h, gi := range in.gateways {
		if h != a && gi.pool == f.Pool && !in.s.Down[h] && in.usable(h) && gi.holds(f.Egress) {
			return true
		}
	}
	return false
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
