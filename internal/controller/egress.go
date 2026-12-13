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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// EgressMove moves a slot's egress address to another slot's interface.
type EgressMove struct {
	Pool     string
	IP       string
	From, To string
	Reason   string
}

// EgressAssociation associates a slot's Elastic IP with its egress address
// on the interface that holds it.
type EgressAssociation struct {
	Pool         string
	AllocationID string
	IP           string
	// Slot is the interface the address will be on; Owner the slot whose
	// address it is.
	Slot, Owner string
	Reason      string
}

// AnnotationMovedRoutes is set on an EgressPool with stateSync in Direct
// mode. It remembers the routes the controller moved off a dead gateway's slot with
// its egress address: "<table> <destination>" to the slot they belong to.
// They go home with the address once that slot serves again, so the flows
// the stand-in carried for it go on through it.
const AnnotationMovedRoutes = v1.Group + "/moved-routes"

// routeKey names a route in AnnotationMovedRoutes.
func routeKey(table, destination string) string { return table + " " + destination }

// parseMovedRoutes reads AnnotationMovedRoutes; anything unreadable is
// forgotten, which costs only the return of those routes.
func parseMovedRoutes(raw string) map[string]string {
	out := map[string]string{}
	if raw == "" {
		return out
	}
	if json.Unmarshal([]byte(raw), &out) != nil {
		return map[string]string{}
	}
	return out
}

// formatMovedRoutes writes AnnotationMovedRoutes; "" when there is nothing
// to remember.
func formatMovedRoutes(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m) // a map of strings: never fails, keys sorted
	if err != nil {
		return ""
	}
	return string(b)
}

// egressPlan is where planEgress put every egress address, for the route
// and load balancer planners.
type egressPlan struct {
	// to is the slot each slot's own egress address will be on, by owner.
	to map[string]string
	// taker is the slot that takes a dead holder's addresses and routes.
	taker map[string]string
	// home holds the slots whose own address comes home this pass, and
	// settling those holding their own address whose gateway, on a live
	// node, waits for its self-tests: it carries the address's flows, so
	// its routes and target address stay.
	home, settling map[string]bool
	// holds reports, by slot, the egress addresses its gateway says its
	// data path holds: a taken-over address only once its flows were
	// committed. Routes and target addresses follow an address only then.
	holds map[string]map[string]bool
	// egressOf is each slot's own egress address.
	egressOf map[string]string
}

// follows reports where the routes and target address of slot s go: the
// slot its own egress address is on after this pass, once that slot's
// gateway holds it. ok is false while they should wait where they are.
func (e egressPlan) follows(s string) (to string, ok bool) {
	to, moved := e.to[s]
	if !moved {
		return "", false
	}
	return to, e.held(to, e.egressOf[s])
}

// held reports whether slot's gateway holds every address in ips.
func (e egressPlan) held(slot string, ips ...string) bool {
	for _, ip := range ips {
		if !e.holds[slot][ip] {
			return false
		}
	}
	return true
}

// planEgress places every slot's egress address and its Elastic IP.
//
// Without stateSync an egress address stays on its own slot, and goes back
// there if it is anywhere else. With stateSync, a slot's address stays on
// the slot holding it while that slot's gateway serves (or drains on
// purpose, when the interface moves with every address on it). When the
// holder's gateway stops serving without warning, every address on it
// moves to one live slot of the pool in the same subnet (a private address
// cannot leave its subnet), the one holding the fewest: its gateway
// commits the flows it has cached for each address before taking it, and
// carries them on with the same public address and port. In Direct mode
// the dead holder's routes go to that slot too, and are remembered; in
// GatewayLoadBalancer mode the target addresses follow (planLoadBalancers).
// An address comes home once its own slot's gateway serves again, or
// waits for it with its data path up (EgressAway), and the routes moved off
// that slot with it come home in the same pass.
//
// Wherever an address ends up, its Elastic IP is associated with it there.
// The address moves run before the agents are told, and the associations
// after: the order the prototype measured (test/gwlb-proto/RESULTS.md,
// sections 5 and 6).
func planEgress(in Input, p *Plan, byInstance map[string]*Node) egressPlan {
	out := egressPlan{to: map[string]string{}, taker: map[string]string{}, home: map[string]bool{}, settling: map[string]bool{}, holds: map[string]map[string]bool{}, egressOf: map[string]string{}}
	for _, s := range in.Slots {
		n := byInstance[s.Instance]
		if s.Instance == "" || n == nil || n.Agent == nil || n.Agent.Gateway == nil || n.Agent.Gateway.SlotID != s.ID {
			continue
		}
		out.holds[s.ID] = map[string]bool{}
		// Only what the agent says of the assignment it was last given:
		// an address it held under an older one is not held now.
		if n.Agent.HeldFor != v1.AssignmentHash(n.Agent.GatewayRaw) {
			continue
		}
		for _, ip := range n.Agent.Held {
			out.holds[s.ID][ip] = true
		}
	}
	l := newLiveness(in, p, byInstance)
	draining := map[string]bool{}
	for _, w := range p.Agents {
		if !w.DrainStarted.IsZero() {
			draining[w.Gateway.SlotID] = true
		}
	}
	// waiting holds the slots whose gateway reports its own address away.
	waiting := map[string]bool{}
	for i := range in.Nodes {
		if a := in.Nodes[i].Agent; a != nil && a.EgressAway != "" && in.Nodes[i].Ready {
			waiting[a.EgressAway] = true
		}
	}
	for _, pool := range in.Pools {
		var slots []cloud.Slot
		for _, s := range in.Slots {
			if l.poolOf[s.ID] == pool.Name {
				slots = append(slots, s)
			}
		}
		sync := pool.Spec.StateSyncEnabled()
		byID := map[string]cloud.Slot{}
		holder := map[string]string{}
		for _, s := range slots {
			byID[s.ID] = s
			for _, ip := range s.SecondaryIPs {
				holder[ip] = s.ID
			}
		}
		live := func(s cloud.Slot) bool {
			_, ok := l.serving(s)
			return ok && !draining[s.ID]
		}
		// standing: live, or up and waiting for its own address.
		standing := func(s cloud.Slot) bool {
			if live(s) {
				return true
			}
			if !waiting[s.ID] || s.Instance == "" {
				return false
			}
			n := byInstance[s.Instance]
			return n != nil && n.Ready && l.down[n.Name] == "" && n.Agent != nil && n.Agent.Ready && l.status[s.ID].State == v1.SlotAttaching
		}
		// dead reports why the slot's gateway is gone without warning: it
		// is attached to an instance with no node, or a node that is not
		// ready or that agents agree is down.
		dead := func(h cloud.Slot) (string, bool) {
			if h.Instance == "" {
				return "", false
			}
			n := byInstance[h.Instance]
			switch {
			case n == nil:
				return "slot " + h.ID + " is attached to no node of this cluster", true
			case !n.Ready:
				return "node " + n.Name + " is not ready", true
			case l.down[n.Name] != "":
				return l.down[n.Name], true
			}
			return "", false
		}
		held := map[string]int{}
		var missing []string
		var owned []cloud.Slot // slots with a usable egress address, by ID
		for _, s := range slots {
			if s.EgressIP == "" {
				if sync {
					missing = append(missing, s.ID+": no "+v1.TagEgressIP+" and "+v1.TagEgressEIP+" tags")
				}
				continue
			}
			if holder[s.EgressIP] == "" {
				missing = append(missing, s.ID+": its egress address "+s.EgressIP+" is on no slot of the pool")
				continue
			}
			held[holder[s.EgressIP]]++
			owned = append(owned, s)
		}
		// pick is the live slot of subnet holding the fewest addresses, ties
		// to the lowest ID, other than not.
		pick := func(subnet, not string) string {
			best := ""
			for _, s := range slots {
				// A taker must be live, pass its safety checks (as a route
				// target must) and have its agent running: one restarting
				// cannot say it holds the address, and the routes would
				// wait on it.
				if s.SubnetID != subnet || s.ID == not || !live(s) || !s.Usable() {
					continue
				}
				if n := byInstance[s.Instance]; n == nil || n.Agent == nil || !n.Agent.Ready {
					continue
				}
				if best == "" || held[s.ID] < held[best] || held[s.ID] == held[best] && s.ID < best {
					best = s.ID
				}
			}
			return best
		}
		final := map[string]string{} // egress address -> slot holding it after this pass
		for _, s := range owned {
			ip, from := s.EgressIP, holder[s.EgressIP]
			to, reason := from, ""
			h := byID[from]
			switch {
			case !sync:
				if from != s.ID {
					to, reason = s.ID, "back on its own slot (stateSync is off)"
				}
			case from != s.ID && standing(s):
				to, reason = s.ID, "back on its own slot, whose gateway is up again"
				out.home[s.ID] = true
			case draining[from]:
				// Drained on purpose: the address moves with its slot.
			default:
				// Only a gateway that died gives its addresses up: one still
				// coming up (attaching, self-testing, restarting) keeps them,
				// and so does a slot on no node, but for addresses it took
				// over, which go on to a live slot. Every address on a dead
				// holder goes to one taker, so the flows of one route table,
				// on whichever of them, stay together.
				why, gone := dead(h)
				if !gone && h.Instance == "" && from != s.ID {
					why, gone = "the slot holding it is on no node", true
				}
				if !gone {
					break
				}
				t, ok := out.taker[from]
				if !ok {
					t = pick(h.SubnetID, from)
					out.taker[from] = t
				}
				if t != "" {
					to, reason = t, "the gateway holding it is gone: "+why
				}
			}
			if to != from {
				held[from]--
				held[to]++
				p.EgressMoves = append(p.EgressMoves, EgressMove{Pool: pool.Name, IP: ip, From: from, To: to, Reason: reason})
			}
			final[ip] = to
			out.to[s.ID] = to
			out.egressOf[s.ID] = ip
			if sync && to == s.ID && from == s.ID && !live(s) && s.Instance != "" {
				// Pending: self-testing; EgressAway: not yet told the address
				// is home.
				if n := byInstance[s.Instance]; n != nil && n.Ready && l.down[n.Name] == "" && n.Agent != nil &&
					(n.Agent.Pending && n.Agent.Gateway != nil && n.Agent.Gateway.SlotID == s.ID || n.Agent.EgressAway == s.ID) {
					out.settling[s.ID] = true
				}
			}
			if p.egressAt == nil {
				p.egressAt = map[string]string{}
			}
			p.egressAt[ip] = to
			want := cloud.Association{Slot: to, PrivateIP: ip}
			if s.EgressAssociation != want {
				why := "its egress address is on slot " + to
				if s.EgressAssociation == (cloud.Association{}) {
					why = "not associated yet; " + why
				}
				p.EgressAssociations = append(p.EgressAssociations, EgressAssociation{Pool: pool.Name, AllocationID: s.EgressAllocationID, IP: ip, Slot: to, Owner: s.ID, Reason: why})
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			if p.EgressMissing == nil {
				p.EgressMissing = map[string][]string{}
			}
			p.EgressMissing[pool.Name] = missing
		}
		// Each gateway of the pool holds the addresses that end up on its
		// slot. A gateway whose own address is away says so in its status.
		for pod, w := range p.Agents {
			if w.Gateway.Pool != pool.Name {
				continue
			}
			var ips []string
			for ip, slot := range final {
				if slot == w.Gateway.SlotID {
					ips = append(ips, ip)
				}
			}
			slices.Sort(ips)
			w.Gateway.EgressIPs = ips
			p.Agents[pod] = w
		}
		for i, st := range p.Pools[pool.Name] {
			s, ok := byID[st.ID]
			if !ok || s.EgressIP == "" || final[s.EgressIP] == "" || final[s.EgressIP] == s.ID || st.State != v1.SlotAttaching {
				continue
			}
			p.Pools[pool.Name][i].Reason = joinReason("its egress address "+s.EgressIP+" is on slot "+final[s.EgressIP]+", which carries its flows; it comes home once this slot's gateway is up", st.Reason)
		}
	}
	return out
}

// planMovedRoutes keeps, for each Direct pool with stateSync, the routes
// moved off a dead slot with its egress address, and plans their return
// once the address comes home. It runs after planRoutes has planned this
// pass's moves.
func planMovedRoutes(in Input, p *Plan, e egressPlan) {
	poolOf := map[string]string{}
	for pool, ss := range p.Pools {
		for _, s := range ss {
			poolOf[s.ID] = pool
		}
	}
	// Where each route is after this pass's moves.
	at := map[string]string{}
	home := map[string]string{} // route -> its table's home zone
	for _, s := range in.Slots {
		for _, r := range s.Routes {
			at[routeKey(r.Table, r.Destination)] = s.ID
			home[routeKey(r.Table, r.Destination)] = r.Zone
		}
	}
	for _, m := range p.Routes {
		at[routeKey(m.Table, m.Destination)] = m.To
	}
	zoneOf := map[string]string{}
	for _, s := range in.Slots {
		zoneOf[s.ID] = s.Zone
	}
	p.MovedRoutes = map[string]map[string]string{}
	for _, pool := range in.Pools {
		if !pool.Spec.StateSyncEnabled() || pool.Spec.RouteMode == v1.RouteModeGatewayLoadBalancer {
			// Nothing to remember: AnnotationMovedRoutes is cleared.
			p.MovedRoutes[pool.Name] = nil
			continue
		}
		moved := maps.Clone(pool.MovedRoutes)
		if moved == nil {
			moved = map[string]string{}
		}
		// Routes moved this pass with a dead holder's addresses belong to
		// the slot they belonged to before, or to the holder.
		for _, m := range p.Routes {
			if to, ok := e.follows(m.From); poolOf[m.From] != pool.Name || !ok || to != m.To || m.To == "" {
				continue
			}
			k := routeKey(m.Table, m.Destination)
			if _, ok := moved[k]; !ok {
				moved[k] = m.From
			}
		}
		// Routes whose slot comes home go with it.
		var back []RouteMove
		for k, owner := range moved {
			cur, ok := at[k]
			switch {
			case !ok:
				delete(moved, k) // the route is gone
			case cur == owner, zoneOf[owner] == "":
				delete(moved, k) // home, or its slot is gone
			case homeHeld(e, owner) && zoneOf[owner] == routeHome(home[k], zoneOf[cur]):
				table, dest, _ := strings.Cut(k, " ")
				back = append(back, RouteMove{Table: table, Destination: dest, From: cur, To: owner, Reason: "back with its slot's egress address, whose gateway is up again"})
				delete(moved, k)
			}
		}
		slices.SortFunc(back, func(a, b RouteMove) int { return strings.Compare(a.Table+" "+a.Destination, b.Table+" "+b.Destination) })
		p.Routes = append(p.Routes, back...)
		p.MovedRoutes[pool.Name] = moved
	}
}

// homeHeld reports whether slot's own egress address is home and its
// gateway holds it, with the flows its stand-in synced: its routes may come
// home.
func homeHeld(e egressPlan, slot string) bool {
	to, ok := e.follows(slot)
	return ok && to == slot && e.held(slot, e.egressOf[slot])
}

// routeHome is a route's home zone, or the zone of the slot it is on when
// its table has none.
func routeHome(zone, slotZone string) string {
	if zone == "" {
		return slotZone
	}
	return zone
}

// moveEgress moves the plan's egress addresses. It returns the addresses
// it could not move, whose Elastic IPs then stay where they are
// (associateEgress skips them), and the failures.
func (r *Reconciler) moveEgress(ctx context.Context, plan Plan, pools map[string]*v1.EgressPool) (failed map[string]bool, errs []error) {
	failed = map[string]bool{}
	if len(plan.EgressMoves) == 0 {
		return failed, nil
	}
	mover, ok := r.Provider.(cloud.EgressMover)
	if !ok {
		for _, m := range plan.EgressMoves {
			failed[m.IP] = true
		}
		return failed, []error{errors.New("this cloud provider cannot move egress addresses")}
	}
	for _, m := range plan.EgressMoves {
		if err := mover.MoveEgressIP(ctx, m.IP, m.To); err != nil {
			failed[m.IP] = true
			errs = append(errs, r.cloudError("move egress address "+m.IP+" to "+m.To, err))
			r.event(pools, plan, m.From, corev1.EventTypeWarning, "EgressMoveFailed", "MoveEgress", "moving egress address %s from slot %s to %s: %v", m.IP, m.From, m.To, err)
			continue
		}
		egressMoves.WithLabelValues(m.Pool).Inc()
		r.event(pools, plan, m.From, corev1.EventTypeNormal, "EgressMoved", "MoveEgress", "moved egress address %s from slot %s to %s: %s", m.IP, m.From, m.To, m.Reason)
	}
	return failed, errs
}

// keepUnmoved gives each address whose move failed back to the gateway that
// holds it, so no gateway is told it holds an address it does not.
func (p *Plan) keepUnmoved(failed map[string]bool) {
	if len(failed) == 0 {
		return
	}
	from := map[string]string{}
	for _, m := range p.EgressMoves {
		if failed[m.IP] {
			from[m.IP] = m.From
			p.egressAt[m.IP] = m.From
		}
	}
	for pod, w := range p.Agents {
		ips := slices.DeleteFunc(slices.Clone(w.Gateway.EgressIPs), func(ip string) bool { return failed[ip] })
		for ip, slot := range from {
			if slot == w.Gateway.SlotID {
				ips = append(ips, ip)
			}
		}
		slices.Sort(ips)
		w.Gateway.EgressIPs = ips
		p.Agents[pod] = w
	}
	p.syncPeers()
}

// syncPeers lists, for each gateway of a pool with stateSync, the other
// gateways of its pool and slot subnet, with the egress addresses each
// holds after this pass's moves: who it streams its flows to, and whose
// flows, for which addresses, it keeps. Only a slot of the same subnet can
// take an address over, so only those are peers. A gateway whose agent is
// restarting is still a peer, as its slot still serves. A gateway whose
// node has no known IPv4 address cannot be reached, and is left out.
func (p *Plan) syncPeers() {
	type member struct {
		pod string // "" for a gateway whose agent is restarting
		gatewayNode
		pool, slot string
	}
	var members []member
	for pod, w := range p.Agents {
		members = append(members, member{pod: pod, gatewayNode: p.gateways[pod], pool: w.Gateway.Pool, slot: w.Gateway.SlotID})
	}
	for slot, q := range p.restarting {
		members = append(members, member{gatewayNode: q.gatewayNode, pool: q.pool, slot: slot})
	}
	held := map[string][]string{}
	for ip, slot := range p.egressAt {
		held[slot] = append(held[slot], ip)
	}
	for pod, w := range p.Agents {
		if w.Gateway.StateSync == nil {
			continue
		}
		me := p.gateways[pod]
		peers := []v1.StateSyncPeer{}
		for _, m := range members {
			if m.pod == pod || m.pool != w.Gateway.Pool || m.subnet != me.subnet || !m.addr.Is4() {
				continue
			}
			ips := slices.Clone(held[m.slot])
			slices.Sort(ips)
			if ips == nil {
				ips = []string{}
			}
			peers = append(peers, v1.StateSyncPeer{Node: m.node, Address: m.addr.String(), EgressIPs: ips})
		}
		slices.SortFunc(peers, func(a, b v1.StateSyncPeer) int { return strings.Compare(a.Node, b.Node) })
		w.Gateway.StateSync = &v1.GatewayStateSync{Peers: peers}
		p.Agents[pod] = w
	}
}

// associateEgress associates each Elastic IP with its egress address where
// the address now is, but for addresses whose move failed this pass.
func (r *Reconciler) associateEgress(ctx context.Context, plan Plan, pools map[string]*v1.EgressPool, failed map[string]bool) (bool, []error) {
	if len(plan.EgressAssociations) == 0 {
		return false, nil
	}
	mover, ok := r.Provider.(cloud.EgressMover)
	if !ok {
		return false, []error{errors.New("this cloud provider cannot associate Elastic IPs with egress addresses")}
	}
	done := false
	var errs []error
	for _, a := range plan.EgressAssociations {
		if failed[a.IP] {
			continue
		}
		if err := mover.AssociateEgressIP(ctx, a.AllocationID, a.IP, a.Slot); err != nil {
			errs = append(errs, r.cloudError("associate "+a.AllocationID+" with "+a.IP+" on "+a.Slot, err))
			r.event(pools, plan, a.Owner, corev1.EventTypeWarning, "ElasticIPAssociationFailed", "AssociateAddress", "associating Elastic IP %s with egress address %s on slot %s: %v", a.AllocationID, a.IP, a.Slot, err)
			continue
		}
		done = true
		egressAssociations.WithLabelValues(a.Pool).Inc()
		r.event(pools, plan, a.Owner, corev1.EventTypeNormal, "ElasticIPAssociated", "AssociateAddress", "associated Elastic IP %s with egress address %s on slot %s: %s", a.AllocationID, a.IP, a.Slot, a.Reason)
	}
	return done, errs
}

// rememberMovedRoutes writes each pool's AnnotationMovedRoutes when it
// changes.
func (r *Reconciler) rememberMovedRoutes(ctx context.Context, plan Plan, pools map[string]*v1.EgressPool) []error {
	var errs []error
	for name, moved := range plan.MovedRoutes {
		p := pools[name]
		if p == nil {
			continue
		}
		want := formatMovedRoutes(moved)
		if p.Annotations[AnnotationMovedRoutes] == want {
			continue
		}
		var v any = want
		if want == "" {
			if _, ok := p.Annotations[AnnotationMovedRoutes]; !ok {
				continue
			}
			v = nil
		}
		body, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]any{AnnotationMovedRoutes: v}}})
		if err != nil {
			errs = append(errs, fmt.Errorf("encode moved routes of pool %s: %w", name, err))
			continue
		}
		if err := r.Client.Patch(ctx, p, client.RawPatch(types.MergePatchType, body)); err != nil {
			errs = append(errs, fmt.Errorf("remember the routes moved off pool %s's slots: %w", name, err))
		}
	}
	return errs
}
