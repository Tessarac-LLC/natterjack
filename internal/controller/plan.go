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

// Package controller assigns egress slots to gateway nodes. The planner in
// this file is a pure function of the observed cloud and cluster state; the
// reconciler gathers that state, applies the plan and reports it.
package controller

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// Node is a cluster node as the planner sees it.
type Node struct {
	Name     string
	Instance string
	// Zone of the node's instance.
	Zone    string
	Created time.Time
	Labels  map[string]string
	Taints  []corev1.Taint
	// Ready is the node's Ready condition.
	Ready bool
	// Disruption is why the node is going away (cordon, drain, Karpenter or
	// autoscaler removal), or empty.
	Disruption string
	// Agent is the node's agent pod, or nil when none runs there.
	Agent *Agent
	// AgentGone is when the node was first seen without a running agent,
	// while Agent is nil. Zero means not known.
	AgentGone time.Time
	// LastServed is the slot the node's last running agent reported ready,
	// or empty.
	LastServed string
	// Addr is the address other nodes' agents probe this node's gateway at.
	Addr netip.Addr
	// Controller reports that a controller replica runs on the node. A
	// gateway there is avoided: if the node dies, route-table failover
	// would wait for the leader's lease as well as the probes.
	Controller bool
}

// Agent is the agent pod on a node.
type Agent struct {
	Pod string
	// Ready reports whether the agent container is ready to take a slot.
	Ready bool
	// GatewayReady is the pod's gateway readiness gate.
	GatewayReady bool
	// Gateway is the assignment currently written on the pod, if any.
	Gateway *v1.Gateway
	// Serves is the slot the agent reports serving, whatever is written on
	// the pod: a restarted agent serves its saved assignment before the
	// controller writes it again.
	Serves string
	// Held are the egress addresses the agent's data path holds
	// (ConditionEgressHeld), and HeldFor the assignment it said that of
	// (AssignmentHash); GatewayRaw is the assignment written on its pod.
	Held                []string
	HeldFor, GatewayRaw string
	// SlotHeld is the slot whose interface the agent says its gateway
	// namespace holds (ConditionSlotHeld), or "".
	SlotHeld string
	// Standby is the slot whose gateway this agent runs standing by: its
	// data path up, holding no egress address, its own on the slot that
	// took it over (ReasonStandby), or "".
	Standby string
	// Pending reports whether the agent has yet to say whether it serves:
	// no gateway condition yet, or waiting for its self-tests to settle.
	Pending bool
	// DrainStarted is when the controller asked this gateway to drain.
	DrainStarted time.Time
	// Reported is true once the agent has published what its probes see:
	// Down, the gateways it sees as down, out of Probed it probes.
	Reported bool
	Down     []netip.Addr
	Probed   int
}

// Pool is an EgressPool as the planner needs it.
type Pool struct {
	Name string
	Spec v1.EgressPoolSpec
	// Created is when the pool was created: of two pools naming one target
	// group, the older keeps it.
	Created time.Time
	// MovedRoutes is the pool's AnnotationMovedRoutes.
	MovedRoutes map[string]string
}

// Input is everything the planner looks at.
type Input struct {
	Pools []Pool
	// Slots are every slot of this cluster, from the cloud.
	Slots []cloud.Slot
	Nodes []Node
	// Avoid are nodes that recently refused an attach (for example, at their
	// interface limit), with the reason.
	Avoid map[string]string
	// AgentGrace is how long a slot stays on a node whose agent pod is being
	// replaced, as in a rolling update. The kernel keeps serving the slot
	// meanwhile.
	AgentGrace time.Duration
	Now        time.Time
	// LoadBalancers are the target groups of GatewayLoadBalancer pools, as
	// read this reconcile, by ARN. One that could not be read is missing:
	// its targets are left as they are.
	LoadBalancers map[string]cloud.LoadBalancerState
	// TargetGroupsGone are target groups that do not exist or cannot carry
	// a pool, with why: unlike one that failed to read, their gateways'
	// old sources are not kept.
	TargetGroupsGone map[string]string
	// RecentEgress are the egress addresses this controller moved lately,
	// by address: a read of the cloud that puts one elsewhere within
	// RecentEgressFor of its move is stale (EC2 reads are eventually
	// consistent) and is not acted on.
	RecentEgress map[string]RecentEgress
	// FollowSince is, by dead slot, when its routes or target address
	// started waiting for the taker of its egress address to hold it, and
	// TakeoverTimeout how long they wait (DefaultTakeoverTimeout when
	// zero) before going to another serving slot without its flows.
	FollowSince     map[string]time.Time
	TakeoverTimeout time.Duration
	// UntrackedFailed is, by slot, when adding its untracked security
	// group last failed (cleared once it is on): as a taker of a dead
	// gateway's addresses it ranks after a held slot whose addition has
	// not failed (takerRetry), and the addition is tried again first.
	UntrackedFailed map[string]time.Time
}

// RecentEgress is an egress address move this controller made.
type RecentEgress struct {
	To string
	At time.Time
}

// RecentEgressFor is how long the controller trusts its own move of an
// egress address over a read of the cloud that contradicts it. EC2's
// DescribeNetworkInterfaces is eventually consistent: a read right after
// AssignPrivateIpAddresses can still show the address where it was.
const RecentEgressFor = time.Minute

// DefaultTakeoverTimeout is how long a dead slot's routes and target
// address wait for the taker of its egress address to say it holds it,
// with the flows committed, before going to another serving slot without
// them. A taker commits from memory and reports within seconds.
const DefaultTakeoverTimeout = 30 * time.Second

// Detach removes a slot from its node.
type Detach struct {
	Slot   string
	Node   string // empty when the node no longer exists
	Force  bool
	Reason string
}

// Attach puts a slot on a node.
type Attach struct {
	Slot     string
	Node     string
	Instance string
}

// Plan is what the reconciler must do, and the resulting status.
type Plan struct {
	// Detaches run first; the agent's assignment is cleared before each.
	Detaches []Detach
	Attaches []Attach
	// Agents is the desired assignment of every agent pod. A pod not listed
	// has no assignment.
	Agents map[string]AgentWant
	// Pools holds the slot table of each pool.
	Pools map[string][]v1.SlotStatus
	// Unmatched are slots of this cluster that no pool claims.
	Unmatched []string
	// RequeueAfter is when a drain window or a restart grace ends, or zero.
	RequeueAfter time.Duration
	// Routes move route-table entries off slots whose gateway is not
	// serving. They run first: they are the fastest repair.
	Routes []RouteMove
	// TargetMoves move Gateway Load Balancer target addresses between
	// slots, for the same reason as Routes, and run with them.
	TargetMoves []TargetMove
	// TargetChanges register and deregister target addresses.
	TargetChanges []TargetChange
	// Untargeted names, by GatewayLoadBalancer pool, the slots that cannot
	// take the load balancer's traffic, each as "<slot>: <why>": no target
	// address tag, or a target address on no slot of the pool.
	Untargeted map[string][]string
	// TargetGroupMissing maps each GatewayLoadBalancer pool whose target
	// group does not exist, or cannot carry it, to why.
	TargetGroupMissing map[string]string
	// TargetGroupUnread holds each GatewayLoadBalancer pool whose target
	// group could not be read this pass, for a transient reason: whether it
	// exists is not known.
	TargetGroupUnread map[string]bool
	// TargetGroupShared maps each GatewayLoadBalancer pool refused because
	// an older pool names the same target group to that pool.
	TargetGroupShared map[string]string
	// UntaggedRoutes are, per pool, the routes to its slots in route tables
	// not tagged for this cluster, sorted: they never move.
	UntaggedRoutes map[string][]UntaggedRoute
	// EgressMoves move egress addresses between slots; they run with the
	// route and target moves, before the agents are told.
	EgressMoves []EgressMove
	// EgressAssociations associate Elastic IPs with their egress addresses
	// where those end up; they run after the agents are told.
	EgressAssociations []EgressAssociation
	// EgressMissing names, by pool with stateSync, the slots whose egress
	// address cannot be used, each as "<slot>: <why>".
	EgressMissing map[string][]string
	// UntrackedChanges add a state sync slot's untracked security group
	// while its gateway holds it, and take it off otherwise. Removals run
	// after the route and address moves and before any detach, additions
	// last, but for the slots in UntrackedFirst, before the address moves.
	UntrackedChanges []UntrackedChange
	// UntrackedFirst are the slots taking a dead gateway's egress addresses
	// over this pass while held without their untracked group: theirs is
	// added before the addresses move, so they arrive on an interface EC2
	// does not track. A failed addition is reported and does not hold the
	// move up.
	UntrackedFirst map[string]bool
	// UntrackedUnheld counts, by pool, the slots that carry an untracked
	// security group while no gateway holds them, as this pass found them:
	// the internet reaches such a slot's address unless the host's own
	// network stack keeps it out. Removals put it back to 0; a count that
	// stays up means they keep failing (natterjack_untracked_slots_unheld).
	UntrackedUnheld map[string]int
	// MovedRoutes is, by pool, what AnnotationMovedRoutes should hold once
	// every route move of this pass succeeded: nil or empty clears it.
	// routeAdds are the routes it starts remembering this pass (moving
	// with a dead slot's address), routeReturns those it forgets as they
	// go home: the reconciler records the adds before the moves and
	// forgets the returns only after them (movedRoutesBefore, After).
	MovedRoutes             map[string]map[string]string
	routeAdds, routeReturns map[string]map[string]string
	// FollowWaiting holds the dead slots whose routes or target address
	// wait this pass for the taker of their egress address, or gave up
	// waiting and have yet to move: their clock (Input.FollowSince) is
	// kept, so a move that fails after giving up is retried every pass.
	FollowWaiting map[string]bool
	// gateways describes each agent pod in Agents, and restarting each
	// slot kept on a node while its agent restarts, for syncPeers.
	gateways   map[string]gatewayNode
	restarting map[string]restartingGateway
	// holders describes the node of every slot attached to one, for
	// syncPeers to keep a dead holder of addresses a peer.
	holders map[string]restartingGateway
	// egressAt is the slot each egress address ends up on, after this
	// pass's moves.
	egressAt map[string]string
}

// gatewayNode is where a gateway runs, for its peers.
type gatewayNode struct {
	node, subnet string
	addr         netip.Addr
}

// restartingGateway is a gateway whose agent is restarting.
type restartingGateway struct {
	gatewayNode
	pool string
}

// UntaggedRoute is a route to a slot in a route table the controller may not
// repoint.
type UntaggedRoute struct {
	Table       string
	Destination string
	Slot        string
}

// AgentWant is the desired gateway state of one agent pod.
type AgentWant struct {
	Gateway      v1.Gateway
	DrainStarted time.Time // zero unless draining
	// SyncCert and SyncCA are the state sync certificate and CA bundle
	// (AnnotationStateSyncCert, AnnotationStateSyncCA); empty for none.
	SyncCert, SyncCA string
}

// Compute plans one reconcile.
func Compute(in Input) Plan {
	p := Plan{Agents: map[string]AgentWant{}, Pools: map[string][]v1.SlotStatus{}, UntaggedRoutes: map[string][]UntaggedRoute{}}
	owners, unmatched := matchPools(in.Pools, in.Slots)
	p.Unmatched = unmatched

	byInstance := map[string]*Node{}
	for i := range in.Nodes {
		byInstance[in.Nodes[i].Instance] = &in.Nodes[i]
	}
	// A node runs at most one gateway, whatever the pool.
	occupied := map[string]bool{}
	served := map[string]string{}
	for _, s := range in.Slots {
		if n := byInstance[s.Instance]; s.Instance != "" && n != nil {
			occupied[n.Name] = true
		}
	}

	for _, pool := range in.Pools {
		pp := planner{in: in, pool: pool, plan: &p, byInstance: byInstance, occupied: occupied, served: served}
		var mine []cloud.Slot
		for _, s := range in.Slots {
			if slices.Contains(owners[s.ID], pool.Name) {
				mine = append(mine, s)
			}
		}
		p.Pools[pool.Name] = pp.run(mine, owners)
		if u := untaggedRoutes(mine); len(u) > 0 {
			p.UntaggedRoutes[pool.Name] = u
		}
	}

	// A slot no pool claims has no gateway to keep its interface isolated,
	// so it does not stay on a node of this cluster.
	for _, s := range in.Slots {
		if !slices.Contains(unmatched, s.ID) || s.Instance == "" || !s.InstanceInCluster {
			continue
		}
		d := Detach{Slot: s.ID, Force: true, Reason: "no EgressPool claims it"}
		if n := byInstance[s.Instance]; n != nil {
			d.Node, d.Force = n.Name, !n.Ready
		}
		p.Detaches = append(p.Detaches, d)
	}
	e := planEgress(in, &p, byInstance)
	planUntracked(in, &p, byInstance)
	planRoutes(in, &p, byInstance, e)
	planMovedRoutes(in, &p, e)
	planLoadBalancers(in, &p, byInstance, e)
	subnetOf := map[string]string{}
	for _, s := range in.Slots {
		subnetOf[s.ID] = s.SubnetID
	}
	p.gateways = map[string]gatewayNode{}
	for i := range in.Nodes {
		n := &in.Nodes[i]
		if n.Agent == nil {
			continue
		}
		if w, ok := p.Agents[n.Agent.Pod]; ok {
			p.gateways[n.Agent.Pod] = gatewayNode{node: n.Name, subnet: subnetOf[w.Gateway.SlotID], addr: n.Addr}
		}
	}
	for slot, q := range p.restarting {
		q.subnet = subnetOf[slot]
		p.restarting[slot] = q
	}
	p.holders = map[string]restartingGateway{}
	for _, s := range in.Slots {
		if n := byInstance[s.Instance]; s.Instance != "" && n != nil {
			p.holders[s.ID] = restartingGateway{gatewayNode: gatewayNode{node: n.Name, subnet: s.SubnetID, addr: n.Addr}, pool: poolOf(p, s.ID)}
		}
	}
	syncs := map[string]bool{}
	for _, pool := range in.Pools {
		syncs[pool.Name] = pool.Spec.StateSyncEnabled()
	}
	for pod, w := range p.Agents {
		if syncs[w.Gateway.Pool] {
			w.Gateway.StateSync = &v1.GatewayStateSync{}
			p.Agents[pod] = w
		}
	}
	p.syncPeers()
	return p
}

// untaggedRoutes lists the routes to slots in route tables not tagged for
// this cluster, sorted by table, destination and slot.
func untaggedRoutes(slots []cloud.Slot) []UntaggedRoute {
	var out []UntaggedRoute
	for _, s := range slots {
		for _, r := range s.UntaggedRoutes {
			out = append(out, UntaggedRoute{Table: r.Table, Destination: r.Destination, Slot: s.ID})
		}
	}
	slices.SortFunc(out, func(a, b UntaggedRoute) int {
		return strings.Compare(a.Table+" "+a.Destination+" "+a.Slot, b.Table+" "+b.Destination+" "+b.Slot)
	})
	return out
}

// matchPools maps each slot to the pools that claim it. A pool claims a slot
// when every extra tag matches; a pool that does not ask for a pool tag only
// claims slots that have none.
func matchPools(pools []Pool, slots []cloud.Slot) (map[string][]string, []string) {
	owners := map[string][]string{}
	var unmatched []string
	for _, s := range slots {
		for _, pool := range pools {
			tags := pool.Spec.Discovery.ExtraTags
			if _, ok := tags[v1.TagPool]; !ok {
				if _, tagged := s.Tags[v1.TagPool]; tagged {
					continue
				}
			}
			match := true
			for k, v := range tags {
				if s.Tags[k] != v {
					match = false
					break
				}
			}
			if match {
				owners[s.ID] = append(owners[s.ID], pool.Name)
			}
		}
		if len(owners[s.ID]) == 0 {
			unmatched = append(unmatched, s.ID)
		}
	}
	return owners, unmatched
}

type planner struct {
	in         Input
	pool       Pool
	plan       *Plan
	byInstance map[string]*Node
	occupied   map[string]bool
	// served maps a node to the slot it serves, across pools.
	served map[string]string
}

func (pp *planner) run(slots []cloud.Slot, owners map[string][]string) []v1.SlotStatus {
	// Slots that private route tables point at carry node traffic before any
	// agent steers it, so they are placed first.
	sort.SliceStable(slots, func(i, j int) bool {
		if slots[i].RouteTarget != slots[j].RouteTarget {
			return slots[i].RouteTarget
		}
		return slots[i].ID < slots[j].ID
	})

	status := map[string]v1.SlotStatus{}
	set := func(s cloud.Slot, state v1.SlotState, node, reason string) {
		status[s.ID] = v1.SlotStatus{ID: s.ID, Zone: s.Zone, PublicIP: s.PublicIP, MAC: s.MAC, State: state, Node: node, Reason: reason}
	}

	// serving holds slots that stay on a healthy node, per zone, in priority
	// order; any above the zone cap are drained below.
	serving := map[string][]cloud.Slot{}
	var free, held []cloud.Slot
	for _, s := range slots {
		problems := pp.problems(s, owners)
		node := pp.byInstance[s.Instance]
		switch {
		case s.Instance != "" && !s.InstanceInCluster:
			set(s, v1.SlotForeign, "", fmt.Sprintf("attached to instance %s, which is not in this cluster; Natterjack never touches it", s.Instance))
		case s.Instance != "" && s.Detaching:
			// A detach this controller started is under way: its gateway
			// was told to stop when it began. It is seen through, never
			// drained or served again (a drain would open a new window
			// and hand the slot back to the agent it is leaving), and
			// forced once its node is not ready or gone.
			name, force := "", true
			if node != nil {
				name, force = node.Name, !node.Ready
			}
			pp.detach(s, name, force, "its detach finished")
			set(s, v1.SlotPending, "", "detaching from instance "+s.Instance)
		case s.Instance != "" && node == nil:
			pp.detach(s, "", true, fmt.Sprintf("instance %s has no node in the cluster", s.Instance))
			set(s, v1.SlotPending, "", "detaching from an instance whose node is gone")
		case s.Instance != "" && len(problems) > 0 && pp.enforce():
			pp.detach(s, node.Name, !node.Ready, "failed safety checks: "+strings.Join(problems, "; "))
			set(s, v1.SlotQuarantined, "", strings.Join(problems, "; "))
		case s.Instance != "" && !node.Ready:
			pp.detach(s, node.Name, true, fmt.Sprintf("node %s is not ready", node.Name))
			set(s, v1.SlotPending, "", fmt.Sprintf("moving off node %s, which is not ready", node.Name))
		case s.Instance != "" && node.Agent == nil && pp.restarting(node):
			held = append(held, s)
		case s.Instance != "" && node.Agent == nil:
			pp.detach(s, node.Name, false, fmt.Sprintf("node %s has no agent", node.Name))
			set(s, v1.SlotPending, "", fmt.Sprintf("moving off node %s, which has no agent", node.Name))
		case s.Instance != "":
			if why := pp.leaving(node); why != "" {
				pp.drain(s, node, why, set)
				continue
			}
			serving[s.Zone] = append(serving[s.Zone], s)
		case len(problems) > 0 && pp.enforce():
			set(s, v1.SlotQuarantined, "", strings.Join(problems, "; "))
		default:
			free = append(free, s)
		}
	}

	capacity := map[string]int{}
	for _, s := range held {
		node := pp.byInstance[s.Instance]
		capacity[s.Zone]++
		pp.served[node.Name] = s.ID
		left := node.AgentGone.Add(pp.in.AgentGrace).Sub(pp.in.Now)
		pp.requeue(left)
		state := v1.SlotAttaching
		if node.LastServed == s.ID {
			state = v1.SlotActive
		}
		set(s, state, node.Name, fmt.Sprintf("the agent on node %s is restarting; the slot moves if it is not back in %s", node.Name, left.Round(time.Second)))
		if pp.plan.restarting == nil {
			pp.plan.restarting = map[string]restartingGateway{}
		}
		pp.plan.restarting[s.ID] = restartingGateway{gatewayNode: gatewayNode{node: node.Name, addr: node.Addr}, pool: pp.pool.Name}
	}
	for _, zone := range slices.Sorted(maps.Keys(serving)) {
		for _, s := range serving[zone] {
			node := pp.byInstance[s.Instance]
			if other, ok := pp.served[node.Name]; ok {
				pp.detach(s, node.Name, false, fmt.Sprintf("node %s already serves slot %s", node.Name, other))
				set(s, v1.SlotPending, "", fmt.Sprintf("moving off node %s, which already serves slot %s", node.Name, other))
				continue
			}
			if pp.atCap(capacity[zone]) {
				pp.drain(s, node, "above maxGatewaysPerZone", set)
				continue
			}
			capacity[zone]++
			pp.serve(s, node)
			reason := strings.Join(pp.problems(s, owners), "; ")
			switch {
			case node.Agent.GatewayReady && node.Agent.Gateway != nil && node.Agent.Gateway.SlotID == s.ID || resuming(node, s.ID):
				set(s, v1.SlotActive, node.Name, reason)
			case node.Agent.Standby == s.ID && node.Agent.Gateway != nil && node.Agent.Gateway.SlotID == s.ID:
				set(s, v1.SlotStandby, node.Name, reason)
			default:
				set(s, v1.SlotAttaching, node.Name, joinReason("waiting for the gateway to report ready", reason))
			}
		}
	}

	for _, s := range free {
		if s.Untracked {
			// Attached carrying the untracked group, it would come up with
			// nothing in AWS keeping the internet out until its gateway
			// holds it: it waits for the group to come off (this pass, or a
			// later one if that fails), and the next free slot of its zone
			// takes the node meanwhile.
			set(s, v1.SlotPending, "", "waiting for its untracked security group ("+strings.Join(s.UntrackedOn, ", ")+") to come off before it is attached")
			continue
		}
		if pp.atCap(capacity[s.Zone]) {
			set(s, v1.SlotSpare, "", fmt.Sprintf("zone %s already has maxGatewaysPerZone gateways", s.Zone))
			continue
		}
		node, why := pp.choose(s.Zone)
		if node == nil {
			set(s, v1.SlotUnschedulable, "", why)
			continue
		}
		pp.occupied[node.Name] = true
		capacity[s.Zone]++
		pp.plan.Attaches = append(pp.plan.Attaches, Attach{Slot: s.ID, Node: node.Name, Instance: node.Instance})
		pp.serve(s, node)
		set(s, v1.SlotAttaching, node.Name, strings.Join(pp.problems(s, owners), "; "))
	}

	out := slices.Collect(maps.Values(status))
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (pp *planner) enforce() bool { return pp.pool.Spec.SafetyChecks != v1.SafetyChecksWarn }

func (pp *planner) atCap(n int) bool {
	c := pp.pool.Spec.MaxGatewaysPerZone
	return c != nil && n >= int(*c)
}

// problems are the slot's failed safety checks, plus being claimed by more
// than one pool.
func (pp *planner) problems(s cloud.Slot, owners map[string][]string) []string {
	out := slices.Clone(s.Problems)
	if o := owners[s.ID]; len(o) > 1 {
		out = append(out, fmt.Sprintf("claimed by more than one EgressPool (%s); give it a %s tag", strings.Join(o, ", "), v1.TagPool))
	}
	return out
}

// leaving reports why a node holding a slot must give it up in an orderly
// way, or "" when it may keep it.
func (pp *planner) leaving(n *Node) string {
	if n.Disruption != "" {
		return n.Disruption
	}
	return pp.ineligible(n)
}

// ineligible reports why this pool may not run a gateway on the node.
func (pp *planner) ineligible(n *Node) string {
	if n.Labels[corev1.LabelOSStable] != "linux" {
		return fmt.Sprintf("node %s is not Linux", n.Name)
	}
	for k, v := range pp.pool.Spec.GatewayNodeSelector {
		if n.Labels[k] != v {
			return fmt.Sprintf("node %s does not match gatewayNodeSelector %s=%s", n.Name, k, v)
		}
	}
	for i := range n.Taints {
		t := &n.Taints[i]
		if t.Effect == corev1.TaintEffectPreferNoSchedule {
			continue
		}
		if !slices.ContainsFunc(pp.pool.Spec.GatewayTolerations, func(tol corev1.Toleration) bool { return tol.ToleratesTaint(logr.Discard(), t, false) }) {
			return fmt.Sprintf("node %s has taint %s=%s:%s, which gatewayTolerations do not tolerate", n.Name, t.Key, t.Value, t.Effect)
		}
	}
	return ""
}

// drain keeps the slot in place for the pool's drain window with the agent
// told to take no new flows, then detaches it.
func (pp *planner) drain(s cloud.Slot, n *Node, why string, set func(cloud.Slot, v1.SlotState, string, string)) {
	started := n.Agent.DrainStarted
	if started.IsZero() {
		started = pp.in.Now
	}
	window := time.Duration(pp.pool.Spec.DrainSeconds) * time.Second
	// Behind a Gateway Load Balancer, the deregistered gateway keeps its
	// flows for the target group's deregistration delay: the slot stays
	// that long at least.
	if lb := pp.pool.Spec.GatewayLoadBalancer; pp.pool.Spec.RouteMode == v1.RouteModeGatewayLoadBalancer && lb != nil {
		window = max(window, pp.in.LoadBalancers[lb.TargetGroupARN].DeregistrationDelay)
	}
	if left := started.Add(window).Sub(pp.in.Now); left > 0 {
		pp.plan.Agents[n.Agent.Pod] = AgentWant{Gateway: pp.gateway(s), DrainStarted: started}
		pp.requeue(left)
		set(s, v1.SlotDraining, n.Name, fmt.Sprintf("%s; moving in %s", why, left.Round(time.Second)))
		return
	}
	pp.detach(s, n.Name, false, why)
	set(s, v1.SlotPending, "", "moved off node "+n.Name+": "+why)
}

// restarting reports whether a node without an agent keeps its slot: its
// agent went away within the grace period and the node is not leaving. An
// agent that never comes back, or one on a node going away, loses the slot.
func (pp *planner) restarting(n *Node) bool {
	return !n.AgentGone.IsZero() && pp.in.Now.Sub(n.AgentGone) < pp.in.AgentGrace && n.Disruption == ""
}

func (pp *planner) requeue(after time.Duration) {
	if pp.plan.RequeueAfter == 0 || after < pp.plan.RequeueAfter {
		pp.plan.RequeueAfter = after
	}
}

func (pp *planner) detach(s cloud.Slot, node string, force bool, reason string) {
	pp.plan.Detaches = append(pp.plan.Detaches, Detach{Slot: s.ID, Node: node, Force: force, Reason: reason})
}

// resuming reports whether n's agent restarted while serving slot and is
// coming back up on it. Its kernel state carried the traffic throughout, so
// the slot stays Active unless the new agent reports otherwise.
func resuming(n *Node, slot string) bool {
	a := n.Agent
	return n.LastServed == slot && (a.Gateway == nil || a.Gateway.SlotID == slot) && (a.Serves == slot || a.Serves == "" && a.Pending)
}

func (pp *planner) serve(s cloud.Slot, n *Node) {
	pp.served[n.Name] = s.ID
	pp.plan.Agents[n.Agent.Pod] = AgentWant{Gateway: pp.gateway(s)}
}

func (pp *planner) gateway(s cloud.Slot) v1.Gateway {
	tunnel := pp.pool.Spec.Tunnel
	if tunnel == "" {
		tunnel = v1.TunnelGeneve
	}
	return v1.Gateway{Pool: pp.pool.Name, SlotID: s.ID, MAC: s.MAC, PrivateIP: s.PrivateIP, SubnetCIDR: s.SubnetCIDR, PublicIP: s.PublicIP, Tunnel: tunnel, RoutedSources: s.RoutedSources, RoutedSources6: s.RoutedSources6, Router6: s.Router6, EgressIP: s.EgressIP}
}

// choose picks the node for a free slot: an eligible node in the slot's zone
// with a ready agent and no gateway. Nodes without a controller replica come
// first, so one node dying does not take both a gateway and the leader; then
// the oldest, because long-lived nodes are the least likely to be
// consolidated. It explains an empty result.
func (pp *planner) choose(zone string) (*Node, string) {
	var best *Node
	var refused []string
	inZone := 0
	for i := range pp.in.Nodes {
		n := &pp.in.Nodes[i]
		if n.Zone != zone {
			continue
		}
		inZone++
		why := ""
		switch {
		case pp.occupied[n.Name]:
			why = "already a gateway"
		case !n.Ready:
			why = "not ready"
		case n.Disruption != "":
			why = n.Disruption
		case n.Agent == nil:
			why = "no agent"
		case !n.Agent.Ready:
			why = "agent not ready"
		case pp.in.Avoid[n.Name] != "":
			why = pp.in.Avoid[n.Name]
		default:
			why = pp.ineligible(n)
		}
		if why != "" {
			refused = append(refused, n.Name+": "+why)
			continue
		}
		if best == nil || better(n, best) {
			best = n
		}
	}
	if best != nil {
		return best, ""
	}
	if inZone == 0 {
		return nil, fmt.Sprintf("no nodes in zone %s", zone)
	}
	sort.Strings(refused)
	return nil, fmt.Sprintf("no eligible node in zone %s (%s)", zone, strings.Join(refused, "; "))
}

// better reports whether n is a better gateway node than best: no controller
// replica, then older, then by name so the choice is stable.
func better(n, best *Node) bool {
	if n.Controller != best.Controller {
		return !n.Controller
	}
	if !n.Created.Equal(best.Created) {
		return n.Created.Before(best.Created)
	}
	return n.Name < best.Name
}

func joinReason(a, b string) string {
	if b == "" {
		return a
	}
	return a + "; " + b
}
