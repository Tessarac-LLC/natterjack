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
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

const tg = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/natterjack/0123456789abcdef"

var lbSpec = v1.EgressPoolSpec{DrainSeconds: 60, RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: tg, HealthCheckPort: 6088}}

// lbCluster: zone a has gateways gw1 (eni-1, target 10.0.1.101) and gw2
// (eni-2, target 10.0.1.102), zone b has gw3 (eni-3, target 10.0.2.103);
// w4 (zone a) and w5 (zone b) are plain nodes. Each target address is on its
// own slot and registered; every agent reports, seeing nothing down.
func lbCluster() ([]cloud.Slot, []Node, cloud.LoadBalancerState) {
	mk := func(id, zone, inst, target string) cloud.Slot {
		s := attached(slot(id, zone), inst)
		s.TargetIP, s.SecondaryIPs = target, []string{target}
		return s
	}
	s1 := mk("eni-1", "a", "i-gw1", "10.0.1.101")
	s2 := mk("eni-2", "a", "i-gw2", "10.0.1.102")
	s3 := mk("eni-3", "b", "i-gw3", "10.0.2.103")
	nodes := []Node{
		serving(node("gw1", "a", 50), s1), serving(node("gw2", "a", 40), s2), serving(node("gw3", "b", 30), s3),
		node("w4", "a", 20), node("w5", "b", 10),
	}
	for i := range nodes {
		nodes[i].Addr = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		nodes[i].Agent.Reported, nodes[i].Agent.Probed = true, 3
	}
	st := cloud.LoadBalancerState{
		Registered: map[string]string{"10.0.1.101": "healthy", "10.0.1.102": "healthy", "10.0.2.103": "healthy"},
		Sources:    map[string][]string{"a": {"10.0.1.5"}, "b": {"10.0.2.5"}},
	}
	return []cloud.Slot{s1, s2, s3}, nodes, st
}

func runLB(slots []cloud.Slot, st cloud.LoadBalancerState, nodes ...Node) Plan {
	return Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
}

func movesOfTargets(p Plan) []string {
	var out []string
	for _, m := range p.TargetMoves {
		out = append(out, m.IP+" "+m.From+"->"+m.To)
	}
	return out
}

func TestLoadBalancerSteadyState(t *testing.T) {
	slots, nodes, st := lbCluster()
	p := runLB(slots, st, nodes...)
	if len(p.TargetMoves) != 0 || len(p.TargetChanges) != 0 {
		t.Fatalf("moves %v, changes %+v; want none", movesOfTargets(p), p.TargetChanges)
	}
	got := p.Agents["agent-gw1"].Gateway.LoadBalancer
	if got == nil || !slices.Equal(got.TargetIPs, []string{"10.0.1.101"}) || !slices.Equal(got.Sources, []string{"10.0.1.5"}) || got.HealthCheckPort != 6088 {
		t.Fatalf("gw1's load balancer settings %+v", got)
	}
	if got := p.Agents["agent-gw3"].Gateway.LoadBalancer; got == nil || !slices.Equal(got.Sources, []string{"10.0.2.5"}) {
		t.Fatalf("gw3 takes traffic from %+v; want zone b's load balancer address", got)
	}
}

// A direct pool's gateways carry no load balancer settings, and nothing is
// registered.
func TestDirectPoolHasNoLoadBalancer(t *testing.T) {
	slots, nodes, st := lbCluster()
	p := Compute(Input{Pools: pool(v1.EgressPoolSpec{}), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if p.Agents["agent-gw1"].Gateway.LoadBalancer != nil || len(p.TargetMoves)+len(p.TargetChanges) != 0 {
		t.Fatalf("a direct pool got load balancer work: %+v %v %+v", p.Agents["agent-gw1"].Gateway.LoadBalancer, movesOfTargets(p), p.TargetChanges)
	}
}

// When agents in two zones see gw1 down, its target address moves to the
// other serving slot of zone a, and stays registered: the load balancer
// keeps sending gw1's flows to that address, now on gw2.
func TestDeadGatewaysTargetMovesInItsZone(t *testing.T) {
	slots, nodes, st := lbCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w4", "w5")
	p := runLB(slots, st, nodes...)
	if !slices.Equal(movesOfTargets(p), []string{"10.0.1.101 eni-1->eni-2"}) || !strings.Contains(p.TargetMoves[0].Reason, "not serving") {
		t.Fatalf("moves %v (%+v); want gw1's address on eni-2", movesOfTargets(p), p.TargetMoves)
	}
	if len(p.TargetChanges) != 0 {
		t.Fatalf("changes %+v; a moved address stays registered", p.TargetChanges)
	}
	if got := p.Agents["agent-gw2"].Gateway.LoadBalancer; got == nil || !slices.Equal(got.TargetIPs, []string{"10.0.1.101", "10.0.1.102"}) {
		t.Fatalf("gw2 takes traffic on %+v; want both zone a addresses", got)
	}
}

// With no serving slot left in its zone, a dead gateway's address does not
// cross zones, and is deregistered: the load balancer does not send flows
// across zones.
func TestTargetNeverCrossesZones(t *testing.T) {
	slots, nodes, st := lbCluster()
	sees(nodes, byName(nodes, "gw3").Addr, "w4", "w5")
	p := runLB(slots, st, nodes...)
	if len(p.TargetMoves) != 0 {
		t.Fatalf("moves %v; zone b has no other gateway, so nothing moves", movesOfTargets(p))
	}
	if len(p.TargetChanges) != 1 || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.2.103"}) || !strings.Contains(p.TargetChanges[0].Reason, "not serving") {
		t.Fatalf("changes %+v; want zone b's address deregistered", p.TargetChanges)
	}
}

// Once gw1 serves again, its address comes home.
func TestTargetReturnsHome(t *testing.T) {
	slots, nodes, st := lbCluster()
	slots[0].SecondaryIPs = nil
	slots[1].SecondaryIPs = []string{"10.0.1.101", "10.0.1.102"}
	p := runLB(slots, st, nodes...)
	if !slices.Equal(movesOfTargets(p), []string{"10.0.1.101 eni-2->eni-1"}) || !strings.Contains(p.TargetMoves[0].Reason, "own slot") {
		t.Fatalf("moves %v; want gw1's address back on eni-1", movesOfTargets(p))
	}
}

// A gateway drained on purpose is deregistered, not moved: the load
// balancer stops giving it new flows and lets its flows finish.
func TestDrainingGatewayIsDeregistered(t *testing.T) {
	slots, nodes, st := lbCluster()
	byName(nodes, "gw1").Disruption = "the node is being drained"
	p := runLB(slots, st, nodes...)
	if len(p.TargetMoves) != 0 {
		t.Fatalf("moves %v; a drained gateway's address is not moved", movesOfTargets(p))
	}
	if len(p.TargetChanges) != 1 || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.1.101"}) || !strings.Contains(p.TargetChanges[0].Reason, "draining") {
		t.Fatalf("changes %+v; want gw1's address deregistered", p.TargetChanges)
	}
}

// A target the load balancer lists as draining is deregistered: a serving
// gateway's address in that state is registered again at once, rather than
// after the drain and the next resync. ELBv2's states for a target being
// deregistered: draining, or unhealthy.draining.
func TestDeregisteredTargetOfAServingGatewayIsRegisteredAgain(t *testing.T) {
	for _, st8 := range []string{"draining", "unhealthy.draining"} {
		slots, nodes, st := lbCluster()
		st.Registered["10.0.1.101"] = st8
		p := runLB(slots, st, nodes...)
		if len(p.TargetChanges) != 1 || !p.TargetChanges[0].Register || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.1.101"}) {
			t.Errorf("%s: changes %+v; want gw1's address registered again", st8, p.TargetChanges)
		}
	}
	// Registered and in any other state, it is left alone. That includes
	// unused: a registered target of a group no listener uses yet, or in a
	// zone the load balancer left, is unused too (Target.NotInUse), and
	// registering it again would change nothing, every pass.
	for _, st8 := range []string{"initial", "healthy", "unhealthy", "unavailable", "unused"} {
		slots, nodes, st := lbCluster()
		st.Registered["10.0.1.101"] = st8
		if p := runLB(slots, st, nodes...); len(p.TargetChanges) != 0 {
			t.Errorf("%s: changes %+v; want none", st8, p.TargetChanges)
		}
	}
}

// A drained gateway's target that is already draining is not deregistered
// again on every pass.
func TestDrainingTargetIsNotDeregisteredAgain(t *testing.T) {
	for _, st8 := range []string{"draining", "unhealthy.draining"} {
		slots, nodes, st := lbCluster()
		byName(nodes, "gw1").Disruption = "the node is being drained"
		st.Registered["10.0.1.101"] = st8
		if p := runLB(slots, st, nodes...); len(p.TargetChanges) != 0 {
			t.Errorf("%s: changes %+v; want none", st8, p.TargetChanges)
		}
	}
}

// An unused target is registered: one whose gateway no longer serves, as in
// a zone the load balancer left, is deregistered like any other.
func TestUnusedTargetIsDeregistered(t *testing.T) {
	for _, why := range []string{"drained", "dead"} {
		slots, nodes, st := lbCluster()
		st.Registered["10.0.2.103"] = "unused"
		if why == "drained" {
			byName(nodes, "gw3").Disruption = "the node is being drained"
		} else {
			sees(nodes, byName(nodes, "gw3").Addr, "w4", "w5")
		}
		p := runLB(slots, st, nodes...)
		if len(p.TargetChanges) != 1 || p.TargetChanges[0].Register || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.2.103"}) {
			t.Errorf("%s: changes %+v; want zone b's unused target deregistered", why, p.TargetChanges)
		}
	}
}

// A slot with no target address, or whose target address is on no slot of
// the pool, cannot take the load balancer's traffic, and is named.
func TestUntargetedSlotsAreNamed(t *testing.T) {
	slots, nodes, st := lbCluster()
	slots[0].TargetIP = ""                                       // no natterjack.io/target-ip tag
	slots[2].SecondaryIPs = []string{}                           // its address is nowhere in the pool
	slots[1].SecondaryIPs = []string{"10.0.1.102", "10.0.1.150"} // a stray address: not a problem
	p := runLB(slots, st, nodes...)
	want := []string{
		"eni-1: no natterjack.io/target-ip tag",
		"eni-3: its target address 10.0.2.103 is on no slot of the pool",
	}
	if !slices.Equal(p.Untargeted["default"], want) {
		t.Fatalf("untargeted %q; want %q", p.Untargeted["default"], want)
	}
	slots, nodes, st = lbCluster()
	if p := runLB(slots, st, nodes...); len(p.Untargeted) != 0 {
		t.Fatalf("untargeted %v in a whole pool", p.Untargeted)
	}
	// A direct pool's slots need no target address.
	slots[0].TargetIP = ""
	if p := Compute(Input{Pools: pool(v1.EgressPoolSpec{}), Slots: slots, Nodes: nodes, Now: t0}); len(p.Untargeted) != 0 {
		t.Fatalf("untargeted %v in a direct pool", p.Untargeted)
	}
}

// Two pools cannot share a target group: the load balancer would hand
// either pool's flows to the other's gateways, and deregistering one pool's
// targets would leave the group to the other. The older pool keeps it; the
// other is refused, its gateways take GENEVE from nobody, and nothing of its
// is registered.
func TestPoolsSharingATargetGroup(t *testing.T) {
	slots, nodes, st := lbCluster()
	other := attached(slot("eni-9", "a"), "i-w4")
	other.TargetIP, other.SecondaryIPs = "10.0.1.109", []string{"10.0.1.109"}
	other.Tags = map[string]string{v1.TagPool: "second"}
	slots = append(slots, other)
	w4 := byName(nodes, "w4")
	w4.Agent.GatewayReady = true
	w4.Agent.Gateway = &v1.Gateway{Pool: "second", SlotID: "eni-9"}
	second := lbSpec
	second.Discovery.ExtraTags = map[string]string{v1.TagPool: "second"}
	pools := []Pool{{Name: "default", Spec: lbSpec, Created: t0.Add(-time.Hour)}, {Name: "second", Spec: second, Created: t0}}
	st.Registered = map[string]string{}
	p := Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if p.TargetGroupShared["second"] != "default" || p.TargetGroupShared["default"] != "" {
		t.Fatalf("shared %v; want the newer pool refused in favor of the older", p.TargetGroupShared)
	}
	for _, c := range p.TargetChanges {
		if c.Pool == "second" || slices.Contains(c.IPs, "10.0.1.109") {
			t.Fatalf("change %+v for the refused pool", c)
		}
	}
	if len(p.TargetChanges) != 1 || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.1.101", "10.0.1.102", "10.0.2.103"}) {
		t.Fatalf("changes %+v; want the older pool's targets registered", p.TargetChanges)
	}
	// The refused pool's target, registered before it was refused, leaves;
	// one already leaving is left alone.
	st.Registered = map[string]string{"10.0.1.101": "healthy", "10.0.1.102": "healthy", "10.0.2.103": "healthy", "10.0.1.109": "healthy"}
	p = Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if len(p.TargetChanges) != 1 || p.TargetChanges[0].Pool != "second" || p.TargetChanges[0].Register || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.1.109"}) {
		t.Fatalf("changes %+v; want only the refused pool's target deregistered", p.TargetChanges)
	}
	st.Registered["10.0.1.109"] = "draining"
	if p := Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}}); len(p.TargetChanges) != 0 {
		t.Fatalf("changes %+v; want none", p.TargetChanges)
	}
	got := p.Agents["agent-w4"].Gateway.LoadBalancer
	if got == nil || len(got.Sources) != 0 || len(got.TargetIPs) != 0 {
		t.Fatalf("the refused pool's gateway gets %+v; want no sources and no targets", got)
	}
	// Same age: the name decides, so every replica agrees.
	pools[1].Created = pools[0].Created
	if p := Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}}); p.TargetGroupShared["second"] != "default" {
		t.Fatalf("shared %v at equal age", p.TargetGroupShared)
	}
}

// A target group that cannot be read this pass leaves each gateway taking
// GENEVE from the sources it already has, rather than from nobody.
func TestUnreadTargetGroupKeepsTheGatewaysSources(t *testing.T) {
	slots, nodes, _ := lbCluster()
	gw1 := byName(nodes, "gw1")
	gw1.Agent.Gateway.LoadBalancer = &v1.GatewayLoadBalancer{TargetIPs: []string{"10.0.1.101"}, Sources: []string{"10.0.1.5/32"}, HealthCheckPort: 6088}
	p := Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := p.Agents["agent-gw1"].Gateway.LoadBalancer; got == nil || !slices.Equal(got.Sources, []string{"10.0.1.5/32"}) {
		t.Fatalf("gw1 gets %+v; want its sources kept", got)
	}
	// Sources written for another slot are not carried over.
	gw1.Agent.Gateway.SlotID = "eni-2"
	if got := Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0}).Agents["agent-gw1"].Gateway.LoadBalancer; got == nil || len(got.Sources) != 0 {
		t.Fatalf("gw1 gets %+v; want no sources from another slot's assignment", got)
	}
}

// An address not yet registered is registered once its gateway serves; one
// whose holder is not active yet is not.
func TestServingTargetsAreRegistered(t *testing.T) {
	slots, nodes, st := lbCluster()
	st.Registered = map[string]string{}
	byName(nodes, "gw3").Agent.GatewayReady = false
	p := runLB(slots, st, nodes...)
	if len(p.TargetChanges) != 1 || !slices.Equal(p.TargetChanges[0].IPs, []string{"10.0.1.101", "10.0.1.102"}) {
		t.Fatalf("changes %+v; want zone a's two addresses registered, not gw3's", p.TargetChanges)
	}
}

// A target group that could not be read is left as it is.
func TestUnreadTargetGroupIsLeftAlone(t *testing.T) {
	slots, nodes, _ := lbCluster()
	p := Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0})
	if len(p.TargetChanges) != 0 {
		t.Fatalf("changes %+v against an unread target group", p.TargetChanges)
	}
	if got := p.Agents["agent-gw1"].Gateway.LoadBalancer; got == nil || len(got.Sources) != 0 {
		t.Fatalf("settings %+v; want the gateway set up with no sources until the group is read", got)
	}
}

// Moves spread a zone's dead gateways over its live ones.
func TestMovesSpreadOverLiveGateways(t *testing.T) {
	slots, nodes, st := lbCluster()
	s4 := attached(slot("eni-4", "a"), "i-w4")
	s4.TargetIP, s4.SecondaryIPs = "10.0.1.104", []string{"10.0.1.104"}
	slots = append(slots, s4)
	byName(nodes, "w4").Agent.GatewayReady = true
	byName(nodes, "w4").Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-4"}
	st.Registered["10.0.1.104"] = "healthy"
	sees(nodes, byName(nodes, "gw1").Addr, "w4", "w5")
	sees(nodes, byName(nodes, "gw2").Addr, "w4", "w5")
	p := runLB(slots, st, nodes...)
	if !slices.Equal(movesOfTargets(p), []string{"10.0.1.101 eni-1->eni-4", "10.0.1.102 eni-2->eni-4"}) {
		t.Fatalf("moves %v; both dead addresses go to the one live gateway of zone a", movesOfTargets(p))
	}
}

// A drain behind a load balancer lasts at least its deregistration delay.
func TestDrainLastsTheDeregistrationDelay(t *testing.T) {
	slots, nodes, st := lbCluster()
	st.DeregistrationDelay = 300 * time.Second
	byName(nodes, "gw1").Disruption = "the node is being drained"
	byName(nodes, "gw1").Agent.DrainStarted = t0.Add(-90 * time.Second)
	p := runLB(slots, st, nodes...)
	expect(t, state(t, p, "default", "eni-1"), v1.SlotDraining, "moving in 3m30s")
}

// A target group that is gone, or cannot carry a pool, is no transient
// fault: its gateways' old sources (the load balancer's interface addresses,
// which return to the subnet) are cleared, not kept, and the pool is told.
func TestMissingTargetGroupClearsTheGatewaysSources(t *testing.T) {
	slots, nodes, _ := lbCluster()
	gw1 := byName(nodes, "gw1")
	gw1.Agent.Gateway.LoadBalancer = &v1.GatewayLoadBalancer{TargetIPs: []string{"10.0.1.101"}, Sources: []string{"10.0.1.5/32"}, HealthCheckPort: 6088}
	why := "target group " + tg + ": not found"
	p := Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0, TargetGroupsGone: map[string]string{tg: why}})
	if got := p.Agents["agent-gw1"].Gateway.LoadBalancer; got == nil || len(got.Sources) != 0 {
		t.Fatalf("gw1 gets %+v; want no sources from a target group that is gone", got)
	}
	if p.TargetGroupMissing["default"] != why || len(p.TargetChanges) != 0 {
		t.Fatalf("missing %v, changes %+v; want the pool told and nothing registered", p.TargetGroupMissing, p.TargetChanges)
	}
	// A transient fault keeps them, and tells nobody it is missing.
	p = Compute(Input{Pools: pool(lbSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := p.Agents["agent-gw1"].Gateway.LoadBalancer; got == nil || !slices.Equal(got.Sources, []string{"10.0.1.5/32"}) || len(p.TargetGroupMissing) != 0 {
		t.Fatalf("gw1 gets %+v, missing %v after a transient fault", got, p.TargetGroupMissing)
	}
}

// A pool leaving a target group takes only targets of slots it alone
// claims: a slot another pool of the group claims too stays, and so does a
// slot of a pool in another group or one being deleted no longer counts.
func TestPoolSlotsLeaveSharedSlots(t *testing.T) {
	spec := func(arn string, tags map[string]string) v1.EgressPoolSpec {
		return v1.EgressPoolSpec{RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: arn}, Discovery: v1.Discovery{ExtraTags: tags}}
	}
	const otherTG = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/other/fedcba9876543210"
	a := v1.EgressPool{Spec: spec(tg, map[string]string{"team": "x"})}
	a.Name = "a"
	b := v1.EgressPool{Spec: spec(tg, map[string]string{"team": "x", "tier": "edge"})}
	b.Name = "b"
	mk := func(id string, tags map[string]string) cloud.Slot {
		s := slot(id, "a")
		s.Tags = tags
		return s
	}
	slots := []cloud.Slot{mk("eni-1", map[string]string{"team": "x"}), mk("eni-2", map[string]string{"team": "x", "tier": "edge"})}
	ids := func(ss []cloud.Slot) []string {
		var out []string
		for _, s := range ss {
			out = append(out, s.ID)
		}
		return out
	}
	if got := ids(poolSlots(&a, []v1.EgressPool{a, b}, tg, slots)); !slices.Equal(got, []string{"eni-1"}) {
		t.Fatalf("pool a may deregister %v; want eni-1 only, eni-2 is pool b's too", got)
	}
	// Pool b in another group, or being deleted, no longer holds eni-2.
	b.Spec.GatewayLoadBalancer.TargetGroupARN = otherTG
	if got := ids(poolSlots(&a, []v1.EgressPool{a, b}, tg, slots)); !slices.Equal(got, []string{"eni-1", "eni-2"}) {
		t.Fatalf("pool a may deregister %v with pool b elsewhere; want both", got)
	}
	b.Spec.GatewayLoadBalancer.TargetGroupARN = tg
	now := metav1.Now()
	b.DeletionTimestamp = &now
	if got := ids(poolSlots(&a, []v1.EgressPool{a, b}, tg, slots)); !slices.Equal(got, []string{"eni-1", "eni-2"}) {
		t.Fatalf("pool a may deregister %v with pool b being deleted; want both", got)
	}
}
