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

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// routedCluster: zone a has gateways gw1 (whose slot eni-1 a route table
// targets) and gw2; zone b has gw3; w4 (zone a) and w5 (zone b) are plain
// nodes. Every agent reports, seeing nothing down.
func routedCluster() ([]cloud.Slot, []Node) {
	routes := []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0"}, {Table: "rtb-1", Destination: "64:ff9b::/96"}}
	s1 := attached(slot("eni-1", "a"), "i-gw1")
	s1.RouteTarget, s1.Routes = true, routes
	s2 := attached(slot("eni-2", "a"), "i-gw2")
	s3 := attached(slot("eni-3", "b"), "i-gw3")
	nodes := []Node{
		serving(node("gw1", "a", 50), s1), serving(node("gw2", "a", 40), s2), serving(node("gw3", "b", 30), s3),
		node("w4", "a", 20), node("w5", "b", 10),
	}
	for i := range nodes {
		nodes[i].Addr = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		nodes[i].Agent.Reported, nodes[i].Agent.Probed = true, 3
	}
	return []cloud.Slot{s1, s2, s3}, nodes
}

func byName(nodes []Node, name string) *Node {
	for i := range nodes {
		if nodes[i].Name == name {
			return &nodes[i]
		}
	}
	panic(name)
}

// sees makes the named nodes' agents report addr down.
func sees(nodes []Node, addr netip.Addr, names ...string) {
	for _, n := range names {
		a := byName(nodes, n).Agent
		a.Down = append(a.Down, addr)
	}
}

func movesOf(p Plan) []string {
	var out []string
	for _, m := range p.Routes {
		out = append(out, m.Table+" "+m.Destination+" "+m.From+"->"+m.To)
	}
	return out
}

func TestRoutesStayOnAServingSlot(t *testing.T) {
	slots, nodes := routedCluster()
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("a serving gateway's routes must not move: %v", movesOf(p))
	}
}

func TestRoutesMoveWhenNodesInTwoZonesSeeTheGatewayDown(t *testing.T) {
	slots, nodes := routedCluster()
	gw1 := byName(nodes, "gw1").Addr
	sees(nodes, gw1, "w4", "w5")
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	want := []string{"rtb-1 0.0.0.0/0 eni-1->eni-2", "rtb-1 64:ff9b::/96 eni-1->eni-2"}
	if !slices.Equal(movesOf(p), want) {
		t.Fatalf("route moves %v; want both routes to the zone's other slot %v", movesOf(p), want)
	}
	if !strings.Contains(p.Routes[0].Reason, "agents on 2 nodes (w4, w5) see gateway 10.0.0.1") {
		t.Fatalf("reason %q", p.Routes[0].Reason)
	}
	// Only the routes move on probes: the slot stays until Kubernetes
	// agrees, so a wrong verdict never takes a working gateway's slot.
	if len(p.Detaches) != 0 {
		t.Fatalf("probes alone must not detach the slot: %+v", p.Detaches)
	}
}

func TestOneNodeSeeingTheGatewayDownIsNotEnough(t *testing.T) {
	slots, nodes := routedCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w4")
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("one node's view moved routes: %v", movesOf(p))
	}
}

func TestTwoNodesInOneZoneAreNotEnoughWhenTheClusterSpansZones(t *testing.T) {
	slots, nodes := routedCluster()
	// gw2 and w4 are both in zone a: a zone-local fault, not the gateway.
	sees(nodes, byName(nodes, "gw1").Addr, "gw2", "w4")
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("one zone's view moved routes: %v", movesOf(p))
	}
}

func TestAnAgentThatSeesEveryGatewayDownIsCutOffItself(t *testing.T) {
	slots, nodes := routedCluster()
	gw1, gw2, gw3 := byName(nodes, "gw1").Addr, byName(nodes, "gw2").Addr, byName(nodes, "gw3").Addr
	sees(nodes, gw1, "w4")
	// w5 sees all three down: it is the one cut off, and does not count.
	byName(nodes, "w5").Agent.Down = []netip.Addr{gw1, gw2, gw3}
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("a cut-off node's view moved routes: %v", movesOf(p))
	}
}

func TestReportsFromNotReadyNodesOrSilentAgentsDoNotCount(t *testing.T) {
	slots, nodes := routedCluster()
	gw1 := byName(nodes, "gw1").Addr
	sees(nodes, gw1, "w4", "w5")
	byName(nodes, "w5").Ready = false
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("a not-ready node's report counted: %v", movesOf(p))
	}
	byName(nodes, "w5").Ready = true
	byName(nodes, "w5").Agent.Reported = false
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("an agent that published nothing counted: %v", movesOf(p))
	}
}

// An agent whose container is not ready, crash-looping or restarting, left
// its last report on the pod: it says nothing about now, so it does not count.
func TestReportsFromNotReadyAgentsDoNotCount(t *testing.T) {
	slots, nodes := routedCluster()
	gw1 := byName(nodes, "gw1").Addr
	sees(nodes, gw1, "w4", "w5")
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) == 0 {
		t.Fatal("two ready agents in two zones seeing the gateway down moved no route")
	}
	byName(nodes, "w5").Agent.Ready = false
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("a not-ready agent's report counted: %v", movesOf(p))
	}
}

func TestRoutesMoveOffANotReadyNode(t *testing.T) {
	slots, nodes := routedCluster()
	byName(nodes, "gw1").Ready = false
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if len(p.Routes) != 2 || p.Routes[0].To != "eni-2" || !strings.Contains(p.Routes[0].Reason, "not ready") {
		t.Fatalf("route moves %v (%+v)", movesOf(p), p.Routes)
	}
}

func TestRoutesGoToAnotherZoneOnlyWhenTheirsHasNoServingSlot(t *testing.T) {
	slots, nodes := routedCluster()
	gw1, gw2 := byName(nodes, "gw1").Addr, byName(nodes, "gw2").Addr
	// Both zone a gateways are down, seen from zones a and b.
	sees(nodes, gw1, "w4", "w5", "gw3")
	sees(nodes, gw2, "w4", "w5", "gw3")
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if len(p.Routes) != 2 || p.Routes[0].To != "eni-3" {
		t.Fatalf("with zone a dark, routes must go to zone b's slot: %v", movesOf(p))
	}
}

func TestRoutesNeverMoveToAnotherPoolsSlot(t *testing.T) {
	slots, nodes := routedCluster()
	slots[1].Tags[v1.TagPool] = "other"
	slots[2].Tags[v1.TagPool] = "other"
	pools := []Pool{{Name: "default"}, {Name: "other", Spec: v1.EgressPoolSpec{Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: "other"}}}}}
	sees(nodes, byName(nodes, "gw1").Addr, "w4", "w5")
	if p := Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0}); len(p.Routes) != 0 {
		t.Fatalf("routes moved to a slot of another pool (another public address): %v", movesOf(p))
	}
}

func TestARouteToADetachedSlotMoves(t *testing.T) {
	slots, nodes := routedCluster()
	// eni-1 lost its node; its route is a blackhole until it moves.
	slots[0].Instance, slots[0].InstanceInCluster = "", false
	nodes = slices.DeleteFunc(nodes, func(n Node) bool { return n.Name == "gw1" })
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if len(p.Routes) != 2 || p.Routes[0].From != "eni-1" || p.Routes[0].To != "eni-2" {
		t.Fatalf("route moves %v", movesOf(p))
	}
}

func TestMovedRoutesDoNotFlapBack(t *testing.T) {
	slots, nodes := routedCluster()
	// The routes already moved to eni-2; eni-1 serves again.
	slots[1].Routes, slots[0].Routes = slots[0].Routes, nil
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("routes flapped back to a recovered slot: %v", movesOf(p))
	}
}

func TestARouteThatLeftItsZoneReturnsWhenAGatewayThereServes(t *testing.T) {
	slots, nodes := routedCluster()
	// After zone a went dark, the route (home: zone a) sits on eni-3 in
	// zone b; zone a's gateways serve again.
	slots[2].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "a"}}
	slots[0].Routes = nil
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if !slices.Equal(movesOf(p), []string{"rtb-1 0.0.0.0/0 eni-3->eni-1"}) || !strings.Contains(p.Routes[0].Reason, "back to a serving slot in its zone") {
		t.Fatalf("route moves %v (%+v); want it back in zone a", movesOf(p), p.Routes)
	}
	// While zone a has no serving slot, it stays in zone b.
	sees(nodes, byName(nodes, "gw1").Addr, "w4", "w5", "gw3")
	sees(nodes, byName(nodes, "gw2").Addr, "w4", "w5", "gw3")
	if p := run(pool(v1.EgressPoolSpec{}), slots, nodes...); len(p.Routes) != 0 {
		t.Fatalf("a route left its serving slot for a dead zone: %v", movesOf(p))
	}
}

func TestAFailedRouteGoesToItsHomeZoneFirst(t *testing.T) {
	slots, nodes := routedCluster()
	// The table serves zone b's subnets though its route sat on eni-1 in
	// zone a: on failure it goes home to zone b, not to eni-2.
	for i := range slots[0].Routes {
		slots[0].Routes[i].Zone = "b"
	}
	byName(nodes, "gw1").Ready = false
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if len(p.Routes) != 2 || p.Routes[0].To != "eni-3" {
		t.Fatalf("route moves %v; want them home on eni-3", movesOf(p))
	}
}

func TestFailedOverRoutesSpreadOverServingSlots(t *testing.T) {
	// Zone a: eni-1 (two tables' routes) dies; eni-2 already carries one
	// table, eni-4 none. The two routes split, the first to the emptier slot.
	slots, nodes := routedCluster()
	slots[0].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0"}, {Table: "rtb-2", Destination: "0.0.0.0/0"}}
	slots[1].Routes = []cloud.Route{{Table: "rtb-3", Destination: "0.0.0.0/0"}}
	s4 := attached(slot("eni-4", "a"), "i-w4")
	slots = append(slots, s4)
	byName(nodes, "w4").Agent.GatewayReady = true
	byName(nodes, "w4").Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-4"}
	byName(nodes, "gw1").Ready = false
	p := run(pool(v1.EgressPoolSpec{}), slots, nodes...)
	if !slices.Equal(movesOf(p), []string{"rtb-1 0.0.0.0/0 eni-1->eni-4", "rtb-2 0.0.0.0/0 eni-1->eni-2"}) {
		t.Fatalf("route moves %v; want them spread over eni-4 then eni-2", movesOf(p))
	}
}
