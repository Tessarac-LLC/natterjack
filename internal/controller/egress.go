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
	// From is empty when the address is on no slot (its interface was
	// deleted, say): it is assigned back to its own slot, To, without
	// taking it from anything that uses it now (cloud.EgressMover's
	// AssignEgressIP). If that fails, To's gateway serves from its primary
	// address meanwhile, with the Elastic IP there: Fallback is that
	// association, and Current where the Elastic IP is now.
	Fallback, Current cloud.Association
	AllocationID      string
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
// Each goes on following that slot's address wherever it goes, so the
// flows its holder carries for it go on through it, and goes back to that
// slot if it ever holds its address again.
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
	// settling holds the slots holding egress addresses whose gateway, on a
	// live node, is not ready (a standby that took addresses over, testing
	// its slot with them; a gateway whose self-test fails): it carries the
	// addresses' flows, so their routes and target addresses stay.
	settling map[string]bool
	// holds reports, by slot, the egress addresses its gateway says its
	// data path holds: a taken-over address only once its flows were
	// committed. Routes and target addresses follow an address only then.
	holds map[string]map[string]bool
	// egressOf is each slot's own egress address.
	egressOf map[string]string
	// gaveUp says, by dead slot, why its routes and target address no
	// longer wait for the taker of its egress address: the taker stopped
	// serving, or did not say it holds the address within the takeover
	// timeout. Empty while they may wait.
	gaveUp map[string]string
}

// takerTier ranks a slot as a taker of a dead gateway's egress addresses,
// as far as EC2's connection tracking goes: the replies of a taken-over
// TCP connection are dropped on an interface that tracks connections and
// never saw it start. Lower is better.
type takerTier int

const (
	// takerUntracked carries its untracked group and keeps it this pass,
	// or no untracked group exists in its VPC (no slot of it can do
	// better).
	takerUntracked takerTier = iota
	// takerGroupFirst is held without its group: the group goes on before
	// the addresses move to it (Plan.UntrackedFirst).
	takerGroupFirst
	// takerRetry is held without its group, and the last addition failed:
	// it is tried again before the move, which goes on whatever happens.
	takerRetry
	// takerTracked is held, with a group on it the controller may not
	// touch: it stays tracked, and keeps UDP flows but not TCP ones.
	takerTracked
	// takerUnheld serves, but its gateway has not said it holds the slot
	// (its agent restarted, say): its group is off or comes off this pass,
	// and goes on only once it does. The last resort: tracked meanwhile,
	// it keeps the UDP flows, and the TCP ones once the group is on,
	// where no taker at all keeps none.
	takerUnheld
	// takerNone ranks below every taker: pick starts from it.
	takerNone
)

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
// A taken-over address stays where it went: moving it again costs its flows
// a second outage, while EC2 delivers its traffic to the old interface, or
// to neither, for seconds (measured on EKS: 2 to 5 s, once about 20 s). The
// dead gateway's slot, back on a node, stands by holding no address, and
// is the first taker of the next gateway of its subnet that dies.
//
// Wherever an address ends up, its Elastic IP is associated with it there.
// The address moves run before the agents are told, and the associations
// after: the order the prototype measured (test/gwlb-proto/RESULTS.md,
// sections 5 and 6).
func planEgress(in Input, p *Plan, byInstance map[string]*Node) egressPlan {
	out := egressPlan{to: map[string]string{}, taker: map[string]string{}, settling: map[string]bool{}, holds: map[string]map[string]bool{}, egressOf: map[string]string{}, gaveUp: map[string]string{}}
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
	// An egress address or Elastic IP tagged on more than one slot cannot
	// be placed: each slot would pull it its way, every pass.
	byEgress, byAlloc := map[string][]string{}, map[string][]string{}
	for _, s := range in.Slots {
		if s.EgressIP != "" {
			byEgress[s.EgressIP] = append(byEgress[s.EgressIP], s.ID)
		}
		if s.EgressAllocationID != "" {
			byAlloc[s.EgressAllocationID] = append(byAlloc[s.EgressAllocationID], s.ID)
		}
	}
	duplicate := func(s cloud.Slot) string {
		var others []string
		for _, id := range append(slices.Clone(byEgress[s.EgressIP]), byAlloc[s.EgressAllocationID]...) {
			if id != s.ID && !slices.Contains(others, id) {
				others = append(others, id)
			}
		}
		slices.Sort(others)
		return strings.Join(others, ", ")
	}
	timeout := in.TakeoverTimeout
	if timeout <= 0 {
		timeout = DefaultTakeoverTimeout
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
		// A move this controller made a moment ago wins over a read that
		// still shows the address where it was: acting on the stale read
		// would hand the address straight back.
		for ip, m := range in.RecentEgress {
			if _, ok := byID[m.To]; ok && in.Now.Sub(m.At) < RecentEgressFor && holder[ip] != m.To {
				holder[ip] = m.To
			}
		}
		live := func(s cloud.Slot) bool {
			_, ok := l.serving(s)
			return ok && !draining[s.ID]
		}
		// standby reports whether s's gateway stands by, a taker as good as
		// a live one: on a ready node no agent sees down, its agent running
		// and saying so of s.
		standby := func(s cloud.Slot) bool {
			if s.Instance == "" || draining[s.ID] || l.status[s.ID].State != v1.SlotStandby {
				return false
			}
			n := byInstance[s.Instance]
			return n != nil && n.Ready && l.down[n.Name] == "" && n.Agent != nil && n.Agent.Ready && n.Agent.Standby == s.ID &&
				n.Agent.Gateway != nil && n.Agent.Gateway.SlotID == s.ID
		}
		// tier ranks s as a taker (takerTier). A live slot is ranked as a
		// standby is: serving does not mean carrying the untracked group,
		// which goes on last in a pass and comes off a gateway whose agent
		// restarted until it says it holds the slot again (planUntracked,
		// which runs on the same inputs).
		tier := func(s cloud.Slot) takerTier {
			held, _ := slotHeld(s, l, byInstance)
			_, failed := in.UntrackedFailed[s.ID]
			switch {
			case s.UntrackedGroup == "":
				return takerUntracked
			case s.Untracked && held:
				// It keeps the group this pass: planUntracked takes it only
				// off a slot not held. One not held is the last resort even
				// carrying it (one with a foreign group keeps it, the
				// controller changing none): the group lets anything in,
				// and its gateway namespace does not hold the interface.
				return takerUntracked
			case !held:
				return takerUnheld
			case len(s.ForeignGroups) > 0:
				return takerTracked
			case failed:
				return takerRetry
			default:
				return takerGroupFirst
			}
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
		// refused are slots whose egress tags another slot shares: their
		// addresses stay where they are, nothing is associated, and a
		// gateway is told its own address only where it holds it.
		refused := map[string]bool{}
		for _, s := range slots {
			if s.EgressIP == "" {
				if sync {
					missing = append(missing, s.ID+": no "+v1.TagEgressIP+" and "+v1.TagEgressEIP+" tags")
				}
				continue
			}
			if others := duplicate(s); others != "" {
				missing = append(missing, s.ID+": its "+v1.TagEgressIP+" or "+v1.TagEgressEIP+" tag names the same address or Elastic IP as slot "+others+"; neither is moved or associated until the tags differ")
				refused[s.ID] = true
				continue
			}
			if holder[s.EgressIP] == "" {
				missing = append(missing, s.ID+": its egress address "+s.EgressIP+" is on no slot of the pool; assigning it back to the slot")
			}
			if s.EgressUnknown != "" {
				missing = append(missing, s.ID+": its Elastic IP "+s.EgressAllocationID+" could not be read ("+s.EgressUnknown+"); its association is left as it is")
			}
			if sync && s.UntrackedGroup == "" {
				missing = append(missing, s.ID+": no untracked security group (tagged "+v1.TagCluster+" and "+v1.TagUntracked+"=true) exists in its VPC, so EC2 tracks its connections and a stand-in's interface drops the replies of TCP connections it takes over: they end with the gateway; Terraform state_sync and CloudFormation StateSync create it")
			}
			held[holder[s.EgressIP]]++
			owned = append(owned, s)
		}
		// takerGone reports whether slot t, which holds addresses it took
		// over, can no longer say it holds them: it failed its safety
		// checks, its node is gone, not ready or seen down, it drains, or
		// its agent is gone past the restart grace or serves another slot.
		// A taker still testing its slot with the addresses (a standby that
		// took them over), an agent restarting within the grace, or whose
		// container is not ready for a moment, may still: the takeover
		// timeout bounds that.
		takerGone := func(t string) bool {
			s, ok := byID[t]
			if !ok || !s.Usable() || s.Instance == "" || draining[t] {
				return true
			}
			n := byInstance[s.Instance]
			if n == nil || !n.Ready || l.down[n.Name] != "" {
				return true
			}
			if n.Agent != nil && n.Agent.Gateway != nil && n.Agent.Gateway.SlotID != t {
				return true
			}
			if n.Agent == nil {
				return n.AgentGone.IsZero() || in.Now.Sub(n.AgentGone) >= in.AgentGrace
			}
			return false
		}
		// pick is the live or standing-by slot of subnet, other than not, of
		// the best tier, then holding the fewest addresses, ties to the
		// lowest ID: a standby holds none, so it is first of its tier. A
		// taker that is held without its group gets it before the
		// addresses move to it, rather than have them wait a pass for it:
		// waiting, they would sit on the dead slot, which may be detached
		// meanwhile, and its peers may drop its flows.
		pick := func(subnet, not string) (string, takerTier) {
			best, bestTier := "", takerNone
			for _, s := range slots {
				// A taker must be live or stand by, pass its safety checks
				// (as a route target must) and have its agent running: one
				// restarting cannot say it holds the address, and the
				// routes would wait on it.
				if s.SubnetID != subnet || s.ID == not || !live(s) && !standby(s) || !s.Usable() {
					continue
				}
				if n := byInstance[s.Instance]; n == nil || n.Agent == nil || !n.Agent.Ready {
					continue
				}
				t := tier(s)
				if best == "" || t < bestTier || t == bestTier && (held[s.ID] < held[best] || held[s.ID] == held[best] && s.ID < best) {
					best, bestTier = s.ID, t
				}
			}
			return best, bestTier
		}
		final := map[string]string{} // egress address -> slot holding it after this pass
		publicOf := map[string]string{}
		for _, s := range owned {
			publicOf[s.EgressIP] = s.PublicIP
		}
		for _, s := range owned {
			ip, from := s.EgressIP, holder[s.EgressIP]
			to, reason := from, ""
			h := byID[from]
			switch {
			case from == "":
				// On no slot: its interface was deleted or the address
				// released. Assigned back to its own slot, if nothing else
				// took it meanwhile (moveEgress).
				to, reason = s.ID, "its egress address is on no slot: assigned back to its own slot"
			case !sync:
				if from != s.ID {
					to, reason = s.ID, "back on its own slot (stateSync is off)"
				}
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
					var tt takerTier
					t, tt = pick(h.SubnetID, from)
					out.taker[from] = t
					if tt == takerGroupFirst || tt == takerRetry {
						if p.UntrackedFirst == nil {
							p.UntrackedFirst = map[string]bool{}
						}
						p.UntrackedFirst[t] = true
					}
				}
				if t != "" {
					to, reason = t, "the gateway holding it is gone: "+why
				}
			}
			if to != from {
				held[from]--
				held[to]++
				m := EgressMove{Pool: pool.Name, IP: ip, From: from, To: to, Reason: reason}
				if from == "" {
					m.AllocationID, m.Current = s.EgressAllocationID, s.EgressAssociation
					m.Fallback = cloud.Association{Slot: s.ID, PrivateIP: s.PrivateIP}
				}
				p.EgressMoves = append(p.EgressMoves, m)
			}
			final[ip] = to
			out.to[s.ID] = to
			out.egressOf[s.ID] = ip
			// A dead slot's routes and target address wait for the taker
			// to hold its address, but not for a taker that stopped
			// serving, nor longer than the takeover timeout.
			if sync && to != s.ID && !out.held(to, ip) {
				since := in.FollowSince[s.ID]
				switch {
				case takerGone(to):
					out.gaveUp[s.ID] = "slot " + to + ", which took its egress address, no longer serves"
				case !since.IsZero() && in.Now.Sub(since) >= timeout:
					out.gaveUp[s.ID] = "slot " + to + " did not say it holds its egress address within " + timeout.String() + "; its connections end"
				}
			}
			if p.egressAt == nil {
				p.egressAt = map[string]string{}
			}
			p.egressAt[ip] = to
			want := cloud.Association{Slot: to, PrivateIP: ip}
			if s.EgressUnknown != "" && to == from {
				// Where the Elastic IP is now is not known this pass.
				continue
			}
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
		// A refused slot's address stays on whichever slot holds it. A
		// refused slot that does not hold it serves from its primary
		// address: its Elastic IP goes there, when no other slot names
		// that Elastic IP too (one shared is left where it is).
		for _, s := range slots {
			if !refused[s.ID] {
				continue
			}
			if h := holder[s.EgressIP]; h != "" && final[s.EgressIP] == "" {
				final[s.EgressIP] = h
				if p.egressAt == nil {
					p.egressAt = map[string]string{}
				}
				p.egressAt[s.EgressIP] = h
			}
			want := cloud.Association{Slot: s.ID, PrivateIP: s.PrivateIP}
			if final[s.EgressIP] != s.ID && len(byAlloc[s.EgressAllocationID]) == 1 && s.EgressUnknown == "" && s.PrivateIP != "" && s.EgressAssociation != want {
				p.EgressAssociations = append(p.EgressAssociations, EgressAssociation{
					Pool: pool.Name, AllocationID: s.EgressAllocationID, IP: s.PrivateIP, Slot: s.ID, Owner: s.ID,
					Reason: "its egress address cannot be placed (its tags are shared with another slot): on the slot's primary address meanwhile",
				})
			}
		}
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
			// A gateway whose address cannot be placed serves from its
			// primary address rather than wait for it.
			if refused[w.Gateway.SlotID] && final[w.Gateway.EgressIP] != w.Gateway.SlotID {
				w.Gateway.EgressIP = ""
			}
			// A gateway translates new flows to its own address while its
			// slot holds it, else to the first it holds (v1.SNATAddress):
			// its self-test must see that address's Elastic IP.
			if snat := v1.SNATAddress(w.Gateway); snat != "" && snat != w.Gateway.EgressIP && publicOf[snat] != "" {
				w.Gateway.PublicIP = publicOf[snat]
			}
			p.Agents[pod] = w
		}
		// Settling: a slot holding addresses whose gateway, on a live node
		// and still assigned the slot, is not ready, and is settling its
		// self-tests or says it holds them, keeps their routes and target
		// addresses (planRoutes, planLoadBalancers). A standby that
		// took addresses over tests its slot with them first, and EC2 may
		// take seconds to deliver their traffic to it; moving the routes or
		// targets on would strand the flows it committed.
		for _, s := range slots {
			if s.Instance == "" || live(s) {
				continue
			}
			n := byInstance[s.Instance]
			if n == nil || !n.Ready || l.down[n.Name] != "" || n.Agent == nil || n.Agent.Gateway == nil || n.Agent.Gateway.SlotID != s.ID {
				continue
			}
			// Pending: its self-test settling, its claim maybe not in yet;
			// else it must say it holds an address of its own.
			for ip, slot := range final {
				if slot == s.ID && (n.Agent.Pending || out.held(s.ID, ip)) {
					out.settling[s.ID] = true
				}
			}
		}
		for i, st := range p.Pools[pool.Name] {
			s, ok := byID[st.ID]
			if !ok || s.EgressIP == "" || final[s.EgressIP] == "" || final[s.EgressIP] == s.ID {
				continue
			}
			switch st.State {
			case v1.SlotStandby:
				p.Pools[pool.Name][i].Reason = joinReason("its egress address "+s.EgressIP+" is on slot "+final[s.EgressIP]+", which took it over and carries its flows; this slot takes over the next gateway of its subnet that dies", st.Reason)
			case v1.SlotAttaching:
				p.Pools[pool.Name][i].Reason = joinReason("its egress address "+s.EgressIP+" is on slot "+final[s.EgressIP]+", which took it over and carries its flows; this slot stands by once its gateway is up", st.Reason)
			}
		}
	}
	return out
}

// planMovedRoutes keeps, for each Direct pool with stateSync, the routes
// moved off a dead slot with its egress address, by the slot they belong
// to, so each goes on following that slot's address, and plans their
// return once that slot holds it again. It runs after planRoutes has
// planned this pass's moves.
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
	p.routeAdds, p.routeReturns = map[string]map[string]string{}, map[string]map[string]string{}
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
			k := routeKey(m.Table, m.Destination)
			owner := m.From
			if o, ok := moved[k]; ok && o != "" {
				owner = o
			}
			if to, ok := e.follows(owner); poolOf[m.From] != pool.Name || !ok || to != m.To || m.To == "" {
				continue
			}
			if _, ok := moved[k]; !ok {
				moved[k] = m.From
				if p.routeAdds[pool.Name] == nil {
					p.routeAdds[pool.Name] = map[string]string{}
				}
				p.routeAdds[pool.Name][k] = m.From
			}
		}
		// A route goes back to the slot it belongs to once that slot holds
		// its own egress address again, with the flows: when, standing by,
		// it took it back over from a holder that died.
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
				back = append(back, RouteMove{Table: table, Destination: dest, From: cur, To: owner, Reason: "back with its slot's egress address"})
				if p.routeReturns[pool.Name] == nil {
					p.routeReturns[pool.Name] = map[string]string{}
				}
				p.routeReturns[pool.Name][k] = owner
				delete(moved, k)
			}
		}
		slices.SortFunc(back, func(a, b RouteMove) int { return strings.Compare(a.Table+" "+a.Destination, b.Table+" "+b.Destination) })
		p.Routes = append(p.Routes, back...)
		p.MovedRoutes[pool.Name] = moved
	}
}

// homeHeld reports whether slot's own egress address is on it and its
// gateway holds it, with the flows synced to it: its routes may go back.
func homeHeld(e egressPlan, slot string) bool {
	to, ok := e.follows(slot)
	return ok && to == slot && e.held(slot, e.egressOf[slot])
}

// movedRoutesBefore is what each pool's AnnotationMovedRoutes must hold
// before this pass's route moves run: the routes about to move with a dead
// slot's address are recorded already, and those about to go home are
// still remembered. A controller that dies between a move and the write
// then forgets nothing.
func (p *Plan) movedRoutesBefore() map[string]map[string]string {
	out := map[string]map[string]string{}
	for pool, m := range p.MovedRoutes {
		c := maps.Clone(m)
		if len(p.routeReturns[pool]) > 0 {
			if c == nil {
				c = map[string]string{}
			}
			maps.Copy(c, p.routeReturns[pool])
		}
		out[pool] = c
	}
	return out
}

// movedRoutesAfter is what each pool's AnnotationMovedRoutes holds once
// the route moves ran, failed holding the routes ("<table> <destination>")
// whose ReplaceRoute failed: a route that did not go home is still
// remembered, and one that did not move with its slot's address is not.
func (p *Plan) movedRoutesAfter(failed map[string]bool) map[string]map[string]string {
	out := map[string]map[string]string{}
	for pool, m := range p.MovedRoutes {
		c := maps.Clone(m)
		for k, owner := range p.routeReturns[pool] {
			if failed[k] {
				if c == nil {
					c = map[string]string{}
				}
				c[k] = owner
			}
		}
		for k := range p.routeAdds[pool] {
			if failed[k] {
				delete(c, k)
			}
		}
		out[pool] = c
	}
	return out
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
		move := mover.MoveEgressIP
		if m.From == "" {
			// On no slot: assigned back, never taken from what uses it.
			move = mover.AssignEgressIP
		}
		if err := move(ctx, m.IP, m.To); err != nil {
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
// holds it, so no gateway is told it holds an address it does not. An
// address that could not be assigned back from no slot is held by none:
// its own gateway serves from its slot's primary address meanwhile, with
// the Elastic IP associated there, rather than wait for it.
func (p *Plan) keepUnmoved(failed map[string]bool) {
	if len(failed) == 0 {
		return
	}
	from := map[string]string{}
	reclaim := map[string]EgressMove{}
	for _, m := range p.EgressMoves {
		if !failed[m.IP] {
			continue
		}
		if m.From == "" {
			reclaim[m.IP] = m
			delete(p.egressAt, m.IP)
			continue
		}
		from[m.IP] = m.From
		p.egressAt[m.IP] = m.From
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
		if m, ok := reclaim[w.Gateway.EgressIP]; ok && m.To == w.Gateway.SlotID {
			w.Gateway.EgressIP = ""
		}
		p.Agents[pod] = w
	}
	for _, ip := range slices.Sorted(maps.Keys(reclaim)) {
		m := reclaim[ip]
		if m.Current != m.Fallback && m.Fallback.PrivateIP != "" {
			p.EgressAssociations = append(p.EgressAssociations, EgressAssociation{
				Pool: m.Pool, AllocationID: m.AllocationID, IP: m.Fallback.PrivateIP, Slot: m.To, Owner: m.To,
				Reason: "its egress address " + ip + " could not be assigned back: on the slot's primary address meanwhile",
			})
		}
		if p.EgressMissing == nil {
			p.EgressMissing = map[string][]string{}
		}
		// It replaces the entry saying the address is being assigned back.
		p.EgressMissing[m.Pool] = slices.DeleteFunc(p.EgressMissing[m.Pool], func(e string) bool {
			return strings.HasPrefix(e, m.To+": its egress address "+ip+" is on no slot")
		})
		p.EgressMissing[m.Pool] = append(p.EgressMissing[m.Pool], m.To+": its egress address "+ip+" could not be assigned back (see the EgressMoveFailed event); its gateway serves from the slot's primary address, with the Elastic IP there")
		slices.Sort(p.EgressMissing[m.Pool])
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
	// A slot that still holds addresses after this pass stays a peer even
	// with no gateway assigned (its node died, and the move of its
	// addresses failed or found no taker): its peers keep its flows, which
	// a later takeover commits, rather than drop them within a second.
	for _, slot := range slices.Sorted(maps.Keys(held)) {
		if slices.ContainsFunc(members, func(m member) bool { return m.slot == slot }) {
			continue
		}
		if q, ok := p.holders[slot]; ok {
			members = append(members, member{gatewayNode: q.gatewayNode, pool: q.pool, slot: slot})
		}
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
func (r *Reconciler) rememberMovedRoutes(ctx context.Context, all map[string]map[string]string, pools map[string]*v1.EgressPool) []error {
	var errs []error
	for name, moved := range all {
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
