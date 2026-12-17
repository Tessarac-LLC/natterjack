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

package controller

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// RouteMove points a route-table entry at another slot.
type RouteMove struct {
	Table       string
	Destination string
	From, To    string
	Reason      string
	// GaveUp marks a route that stopped waiting for the taker of its
	// slot's egress address (DefaultTakeoverTimeout): its flows end.
	GaveUp bool
}

// minReporters is how many other nodes' agents must see a gateway down
// before its route-table traffic moves. One node's view is never enough: a
// node cut off from the network sees every gateway down.
const minReporters = 2

// probedDown reports why agents on other nodes agree that the gateway on n
// is down, or "" when they do not. Agreement needs at least minReporters
// nodes, from at least two zones when the cluster's reporting agents span
// more than one. An agent that sees every gateway it probes down is cut off
// itself and does not count, nor does one whose container is not ready: a
// crash-looping or restarting agent leaves its last report on the pod. (An
// agent hung while its container stays ready is not caught here: telling
// that apart would take a heartbeat write from every node.)
func probedDown(in Input, n *Node) string {
	if !n.Addr.IsValid() {
		return ""
	}
	var nodes []string
	zones := map[string]bool{}
	allZones := map[string]bool{}
	for i := range in.Nodes {
		o := &in.Nodes[i]
		if o.Name == n.Name || o.Agent == nil || !o.Agent.Reported || !o.Agent.Ready || !o.Ready {
			continue
		}
		a := o.Agent
		if a.Probed >= 2 && len(a.Down) >= a.Probed {
			continue
		}
		allZones[o.Zone] = true
		if slices.Contains(a.Down, n.Addr) {
			nodes = append(nodes, o.Name)
			zones[o.Zone] = true
		}
	}
	if len(nodes) < minReporters || (len(allZones) > 1 && len(zones) < 2) {
		return ""
	}
	slices.Sort(nodes)
	return fmt.Sprintf("agents on %d nodes (%s) see gateway %s on node %s down", len(nodes), strings.Join(nodes, ", "), n.Addr, n.Name)
}

// planRoutes moves every route that targets a slot whose gateway is not
// serving to a serving slot of the same pool: in the route's home zone when
// one serves there, otherwise in another zone. A route that failed over to
// another zone returns home once a slot there serves again; a route on a
// serving slot in its home zone never moves.
// liveness says whether each slot's gateway serves now: its slot is active
// in the plan, it is attached to a node of this cluster, and that node is
// neither not ready nor seen down by agents that agree (probedDown).
type liveness struct {
	status     map[string]v1.SlotStatus
	poolOf     map[string]string
	down       map[string]string // node name -> why its gateway is not serving
	byInstance map[string]*Node
}

func newLiveness(in Input, p *Plan, byInstance map[string]*Node) liveness {
	l := liveness{status: map[string]v1.SlotStatus{}, poolOf: map[string]string{}, down: map[string]string{}, byInstance: byInstance}
	for pool, ss := range p.Pools {
		for _, s := range ss {
			l.status[s.ID] = s
			l.poolOf[s.ID] = pool
		}
	}
	for i := range in.Nodes {
		n := &in.Nodes[i]
		switch {
		case !n.Ready:
			l.down[n.Name] = "node " + n.Name + " is not ready"
		default:
			if why := probedDown(in, n); why != "" {
				l.down[n.Name] = why
			}
		}
	}
	return l
}

// serving reports whether s's gateway serves, or why not.
func (l liveness) serving(s cloud.Slot) (string, bool) {
	st, ok := l.status[s.ID]
	if !ok || st.State != v1.SlotActive {
		if ok && st.Reason != "" {
			return st.Reason, false
		}
		return "slot is not active", false
	}
	n := l.byInstance[s.Instance]
	if n == nil || s.Instance == "" {
		return "slot is not attached to a node of this cluster", false
	}
	if why := l.down[n.Name]; why != "" {
		return why, false
	}
	return "", true
}

// planRoutes moves routes off slots whose gateway is not serving (see the
// comment above liveness). With stateSync, a dead slot's routes homed in
// its zone go where its egress addresses go (planEgress), so its flows meet
// their cached state: each where the egress address of the slot it belongs
// to goes, the dead slot's own or, for a route moved to it with another
// slot's address (AnnotationMovedRoutes), that slot's.
func planRoutes(in Input, p *Plan, byInstance map[string]*Node, e egressPlan) {
	type live struct {
		slot cloud.Slot
		pool string
	}
	l := newLiveness(in, p, byInstance)
	serving, poolOf := l.serving, l.poolOf
	ownerOf := map[string]string{} // "<table> <destination>" -> the slot it belongs to
	for _, pool := range in.Pools {
		maps.Copy(ownerOf, pool.MovedRoutes)
	}
	var candidates []live
	for _, s := range in.Slots {
		if _, ok := serving(s); ok && s.Usable() {
			candidates = append(candidates, live{s, poolOf[s.ID]})
		}
	}
	slices.SortFunc(candidates, func(a, b live) int { return strings.Compare(a.slot.ID, b.slot.ID) })
	// load is how many routes each slot carries, counting the moves this
	// pass plans, so failed-over routes spread over the serving slots.
	load := map[string]int{}
	for _, s := range in.Slots {
		load[s.ID] = len(s.Routes)
	}
	// pick is the least-loaded serving slot of pool, other than from, in
	// zone (or outside it, when in is false); ties go to the lowest ID.
	pick := func(pool, from, zone string, in bool) *cloud.Slot {
		var best *cloud.Slot
		for i := range candidates {
			c := &candidates[i]
			if c.pool == pool && c.slot.ID != from && (c.slot.Zone == zone) == in && (best == nil || load[c.slot.ID] < load[best.ID]) {
				best = &c.slot
			}
		}
		return best
	}
	for _, s := range in.Slots {
		why, ok := serving(s)
		// With state sync, a slot holding egress addresses keeps their
		// routes while its gateway, on a live node, is not ready (a standby
		// that took them over, testing its slot): it carries their flows.
		ok = ok || e.settling[s.ID]
		for _, r := range s.Routes {
			// A route's home is the zone of the subnets its table serves;
			// without one, the zone of the slot it was first pointed at.
			home := r.Zone
			if home == "" {
				home = s.Zone
			}
			var to *cloud.Slot
			reason := why
			giveUp := false
			switch {
			case ok && s.Zone == home:
				continue
			case ok:
				// Serving, but away from home after a failover: back as soon
				// as a slot in its zone serves again, so the zone's traffic
				// stops crossing zones.
				if to = pick(poolOf[s.ID], s.ID, home, true); to == nil {
					continue
				}
				reason = "back to a serving slot in its zone, " + home
			default:
				owner := s.ID
				if o, ok := ownerOf[routeKey(r.Table, r.Destination)]; ok && o != "" {
					owner = o
				}
				if t, moved := e.to[owner]; moved && t != s.ID && home == s.Zone {
					// Its slot's egress address went to t: the route
					// follows once t's gateway holds it, with the dead
					// gateway's flows committed, and waits where it is
					// until then.
					_, ok := e.follows(owner)
					gaveUp := e.gaveUp[owner]
					switch {
					case !ok && gaveUp == "":
						if p.FollowWaiting == nil {
							p.FollowWaiting = map[string]bool{}
						}
						p.FollowWaiting[owner] = true
						if p.RequeueAfter == 0 || p.RequeueAfter > time.Second {
							p.RequeueAfter = time.Second
						}
						continue
					case !ok:
						// Waited long enough, or the taker is gone: the
						// route goes where it would without state sync.
						// The clock is kept until it has moved, so a
						// failed move is retried every pass.
						if p.FollowWaiting == nil {
							p.FollowWaiting = map[string]bool{}
						}
						p.FollowWaiting[owner] = true
						reason = joinReason(why, "no longer waiting for the taker of its egress address: "+gaveUp)
						giveUp = true
					default:
						// The taker, serving or settling: a standby that took
						// the address over may still be testing its slot.
						for i := range in.Slots {
							if in.Slots[i].ID == t && (e.settling[t] || slices.ContainsFunc(candidates, func(c live) bool { return c.slot.ID == t })) {
								to = &in.Slots[i]
							}
						}
					}
				}
				if to == nil {
					to = pick(poolOf[s.ID], s.ID, home, true)
				}
				if to == nil {
					to = pick(poolOf[s.ID], s.ID, home, false)
				}
				if to == nil {
					continue
				}
			}
			p.Routes = append(p.Routes, RouteMove{Table: r.Table, Destination: r.Destination, From: s.ID, To: to.ID, Reason: reason, GaveUp: giveUp})
			load[s.ID]--
			load[to.ID]++
		}
	}
}
