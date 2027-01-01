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
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

var syncSpec = v1.EgressPoolSpec{DrainSeconds: 60, StateSync: v1.StateSyncEnabled}

// egressCluster: zone a has gw1 (eni-1, egress 10.0.1.201) and gw2 (eni-2,
// egress 10.0.1.202) in subnet-a, and gw4 (eni-4, egress 10.0.9.204) in
// another subnet of the same zone; zone b has gw3 (eni-3, egress
// 10.0.2.203). eni-1 carries rtb-1's routes, homed in zone a. Every egress
// address is on its own slot with its Elastic IP associated there; every
// agent reports, seeing nothing down. w5 and w6 are plain nodes.
func egressCluster() ([]cloud.Slot, []Node) {
	mk := func(id, zone, subnet, inst, egress string) cloud.Slot {
		s := attached(slot(id, zone), inst)
		s.SubnetID, s.EgressIP, s.EgressAllocationID = subnet, egress, "eipalloc-"+id
		s.SecondaryIPs = []string{egress}
		s.EgressAssociation = cloud.Association{Slot: id, PrivateIP: egress}
		s.Untracked, s.UntrackedGroup, s.UntrackedOn = true, "sg-untracked", []string{"sg-untracked"}
		return s
	}
	s1 := mk("eni-1", "a", "subnet-a", "i-gw1", "10.0.1.201")
	s1.RouteTarget, s1.Routes = true, []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "a"}, {Table: "rtb-1", Destination: "64:ff9b::/96", Zone: "a"}}
	s2 := mk("eni-2", "a", "subnet-a", "i-gw2", "10.0.1.202")
	s3 := mk("eni-3", "b", "subnet-b", "i-gw3", "10.0.2.203")
	s4 := mk("eni-4", "a", "subnet-a2", "i-gw4", "10.0.9.204")
	nodes := []Node{
		serving(node("gw1", "a", 50), s1), serving(node("gw2", "a", 40), s2), serving(node("gw3", "b", 30), s3),
		serving(node("gw4", "a", 35), s4), node("w5", "a", 20), node("w6", "b", 10),
	}
	for i := range nodes {
		nodes[i].Addr = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		nodes[i].Agent.Reported, nodes[i].Agent.Probed = true, 4
	}
	return []cloud.Slot{s1, s2, s3, s4}, nodes
}

func runEgress(spec v1.EgressPoolSpec, slots []cloud.Slot, nodes ...Node) Plan {
	return Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0})
}

func egressMovesOf(p Plan) []string {
	var out []string
	for _, m := range p.EgressMoves {
		out = append(out, m.IP+" "+m.From+"->"+m.To)
	}
	return out
}

func associationsOf(p Plan) []string {
	var out []string
	for _, a := range p.EgressAssociations {
		out = append(out, a.AllocationID+" "+a.IP+"@"+a.Slot)
	}
	return out
}

func held(p Plan, pod string) []string { return p.Agents[pod].Gateway.EgressIPs }

// holds makes n's agent say its data path holds ips under the assignment
// written on its pod.
func holds(n *Node, ips ...string) {
	if n.Agent.GatewayRaw == "" {
		n.Agent.GatewayRaw = `{"slotID":"` + n.Name + `"}`
	}
	n.Agent.Held, n.Agent.HeldFor = ips, v1.AssignmentHash(n.Agent.GatewayRaw)
}

// In the steady state nothing moves, every gateway holds its own address,
// and the assignment names it.
func TestEgressSteadyState(t *testing.T) {
	slots, nodes := egressCluster()
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves)+len(p.EgressAssociations) != 0 {
		t.Fatalf("moves %v associations %v; want none", egressMovesOf(p), associationsOf(p))
	}
	g := p.Agents["agent-gw1"].Gateway
	if g.EgressIP != "10.0.1.201" || !slices.Equal(g.EgressIPs, []string{"10.0.1.201"}) {
		t.Fatalf("gw1's assignment: egress %q holding %v", g.EgressIP, g.EgressIPs)
	}
	if len(p.EgressMissing) != 0 {
		t.Fatalf("missing %v", p.EgressMissing)
	}
}

// An Elastic IP not associated with its address (as the Terraform module
// leaves it), or associated elsewhere, is associated where the address is.
func TestEgressAssociatesWhereTheAddressIs(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].EgressAssociation = cloud.Association{}
	slots[1].EgressAssociation = cloud.Association{Slot: "eni-1", PrivateIP: "10.0.1.202"}
	p := runEgress(syncSpec, slots, nodes...)
	if got := associationsOf(p); !slices.Equal(got, []string{"eipalloc-eni-1 10.0.1.201@eni-1", "eipalloc-eni-2 10.0.1.202@eni-2"}) {
		t.Fatalf("associations %v", got)
	}
	if !strings.Contains(p.EgressAssociations[0].Reason, "not associated yet") {
		t.Fatalf("reason %q", p.EgressAssociations[0].Reason)
	}
}

// When agents in two zones see gw1 down, its egress address moves to the
// live slot of its subnet holding the fewest, its routes go there with it
// (not to the least-loaded slot), the taker holds both addresses, and the
// Elastic IP is associated there. The slot in another subnet of the zone
// is never a taker.
func TestDeadGatewaysEgressMovesWithItsRoutes(t *testing.T) {
	slots, nodes := egressCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p := runEgress(syncSpec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-1->eni-2"}) || !strings.Contains(p.EgressMoves[0].Reason, "is gone") {
		t.Fatalf("moves %v (%+v)", got, p.EgressMoves)
	}
	if got := held(p, "agent-gw2"); !slices.Equal(got, []string{"10.0.1.201", "10.0.1.202"}) {
		t.Fatalf("gw2 holds %v; want both subnet-a addresses", got)
	}
	if got := associationsOf(p); !slices.Equal(got, []string{"eipalloc-eni-1 10.0.1.201@eni-2"}) {
		t.Fatalf("associations %v", got)
	}
	// The routes wait for the taker to hold the address, with the flows
	// committed: a packet that reached it first would be translated anew.
	if got := movesOf(p); len(got) != 0 || p.RequeueAfter == 0 || p.RequeueAfter > time.Second {
		t.Fatalf("route moves %v, requeue %s; want none yet, and a pass within a second", got, p.RequeueAfter)
	}
	if got := held(p, "agent-gw4"); !slices.Equal(got, []string{"10.0.9.204"}) {
		t.Fatalf("gw4, in another subnet, holds %v", got)
	}
	// The address is on eni-2 now; its gateway says it holds both.
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = nil, []string{"10.0.1.201", "10.0.1.202"}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
	p = runEgress(syncSpec, slots, nodes...)
	if got := movesOf(p); len(got) != 0 {
		t.Fatalf("route moves %v before the taker said it holds the address", got)
	}
	holds(byName(nodes, "gw2"), "10.0.1.201", "10.0.1.202")
	p = runEgress(syncSpec, slots, nodes...)
	if got := movesOf(p); !slices.Equal(got, []string{"rtb-1 0.0.0.0/0 eni-1->eni-2", "rtb-1 64:ff9b::/96 eni-1->eni-2"}) {
		t.Fatalf("route moves %v; want both with the address", got)
	}
	if want := (map[string]string{"rtb-1 0.0.0.0/0": "eni-1", "rtb-1 64:ff9b::/96": "eni-1"}); !mapsEqual(p.MovedRoutes["default"], want) {
		t.Fatalf("moved routes %v, want %v", p.MovedRoutes["default"], want)
	}
	if len(p.EgressMoves) != 0 {
		t.Fatalf("egress moves %v on the second pass", egressMovesOf(p))
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Without state sync nothing follows a dead gateway: its address stays, and
// its routes take the least-loaded serving slot as before. An address found
// elsewhere goes home.
func TestEgressWithoutStateSync(t *testing.T) {
	slots, nodes := egressCluster()
	for i := range slots {
		slots[i].Untracked = false // a pool without state sync never has it on
	}
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	spec := syncSpec
	spec.StateSync = v1.StateSyncDisabled
	p := runEgress(spec, slots, nodes...)
	if len(p.EgressMoves) != 0 || len(p.MovedRoutes["default"]) != 0 {
		t.Fatalf("moves %v moved routes %v; want none", egressMovesOf(p), p.MovedRoutes)
	}
	slots, nodes = egressCluster()
	for i := range slots {
		slots[i].Untracked = false
	}
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = nil, []string{"10.0.1.201", "10.0.1.202"}
	p = runEgress(spec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-1"}) || !strings.Contains(p.EgressMoves[0].Reason, "stateSync is off") {
		t.Fatalf("moves %v", got)
	}
	if len(p.EgressMissing) != 0 {
		t.Fatalf("a pool without state sync reports missing addresses: %v", p.EgressMissing)
	}
}

// A dead holder of several addresses gives them all to one taker.
func TestDeadHolderGivesEveryAddressToOneTaker(t *testing.T) {
	slots, nodes := egressCluster()
	// eni-2 already carries eni-1's address; a third slot of subnet-a
	// holds nothing, and eni-2's gateway dies.
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = nil, []string{"10.0.1.201", "10.0.1.202"}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
	s5 := attached(slot("eni-5", "a"), "i-w5")
	s5.SubnetID = "subnet-a"
	slots = append(slots, s5)
	nodes[4] = serving(nodes[4], s5)
	// eni-1's own gateway is gone: its node is not ready.
	byName(nodes, "gw1").Ready = false
	sees(nodes, byName(nodes, "gw2").Addr, "w5", "w6", "gw3")
	p := runEgress(syncSpec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-5", "10.0.1.202 eni-2->eni-5"}) {
		t.Fatalf("moves %v; want both on eni-5", got)
	}
	if got := held(p, "agent-w5"); !slices.Equal(got, []string{"10.0.1.201", "10.0.1.202"}) {
		t.Fatalf("eni-5's gateway holds %v", got)
	}
}

// With no live slot in its subnet, a dead gateway's address stays: a
// private address cannot leave its subnet.
func TestEgressStaysWithoutATakerInItsSubnet(t *testing.T) {
	slots, nodes := egressCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	sees(nodes, byName(nodes, "gw2").Addr, "w5", "w6")
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v; want none", egressMovesOf(p))
	}
}

// A gateway drained on purpose keeps its address: the slot moves with it.
func TestDrainingHolderKeepsItsAddress(t *testing.T) {
	slots, nodes := egressCluster()
	byName(nodes, "gw1").Disruption = "node gw1 is cordoned"
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v; want none while draining", egressMovesOf(p))
	}
	if got := held(p, "agent-gw1"); !slices.Equal(got, []string{"10.0.1.201"}) {
		t.Fatalf("the draining gateway holds %v", got)
	}
	// So does one draining with another slot's address, whose own
	// gateway is gone.
	slots, nodes = egressCluster()
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = nil, []string{"10.0.1.201", "10.0.1.202"}
	s5 := attached(slot("eni-5", "a"), "i-w5")
	s5.SubnetID = "subnet-a"
	slots = append(slots, s5)
	nodes[4] = serving(nodes[4], s5)
	byName(nodes, "gw1").Ready = false
	byName(nodes, "gw2").Disruption = "node gw2 is cordoned"
	p = runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v; want none while the holder drains", egressMovesOf(p))
	}
}

// A drained slot holding an address it took over leaves its node with both
// of its addresses, its untracked group taken off first (it must never be
// attached carrying it), and no taken-over flow reaches an interface EC2
// tracks: while the slot is on no node, the address it took over goes on to
// an untracked live slot of its subnet (one held without its group gets it
// first; one not held takes it only as the last resort),
// and its own address comes back with it. No other gateway holds that
// address, so no peer streams flows of it to the new gateway, whose sync
// run starts with an empty cache (the agent keys a run by slot and node):
// it has nothing of it to commit, and only flows it starts itself use the
// address, which EC2 sees start. The group goes back on once the new
// gateway holds the slot.
func TestDrainedSlotTakesNoFlowsTracked(t *testing.T) {
	setup := func() ([]cloud.Slot, []Node) {
		slots, nodes := egressCluster()
		// eni-1's node is gone; eni-2 took its address over, and drains.
		slots[0].Instance, slots[0].SecondaryIPs, slots[0].Routes = "", nil, nil
		slots[0].Untracked, slots[0].UntrackedOn = false, nil
		slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
		slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
		nodes = slices.DeleteFunc(nodes, func(n Node) bool { return n.Name == "gw1" })
		// eni-5 serves in eni-2's subnet, untracked; w7 and w8 are free
		// nodes of zone a.
		s5 := attached(slot("eni-5", "a"), "i-w5")
		s5.SubnetID, s5.EgressIP, s5.EgressAllocationID = "subnet-a", "10.0.1.205", "eipalloc-eni-5"
		s5.SecondaryIPs = []string{"10.0.1.205"}
		s5.EgressAssociation = cloud.Association{Slot: "eni-5", PrivateIP: "10.0.1.205"}
		s5.Untracked, s5.UntrackedGroup, s5.UntrackedOn = true, "sg-untracked", []string{"sg-untracked"}
		slots = append(slots, s5)
		for i := range nodes {
			if nodes[i].Name == "w5" {
				nodes[i] = serving(nodes[i], s5)
			}
		}
		for i, name := range []string{"w7", "w8"} {
			n := node(name, "a", 5+i)
			n.Addr = netip.AddrFrom4([4]byte{10, 0, 0, byte(70 + i)})
			n.Agent.Reported, n.Agent.Probed = true, 4
			nodes = append(nodes, n)
		}
		byName(nodes, "gw2").Disruption = "node gw2 is cordoned"
		return slots, nodes
	}
	in := func(slots []cloud.Slot, nodes []Node) Input {
		return Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0}
	}

	// The drain window is over: eni-2 leaves with both addresses, its
	// group off before it does.
	slots, nodes := setup()
	byName(nodes, "gw2").Agent.DrainStarted = t0.Add(-61 * time.Second)
	p := Compute(in(slots, nodes))
	if !slices.ContainsFunc(p.Detaches, func(d Detach) bool { return d.Slot == "eni-2" }) {
		t.Fatalf("detaches %+v; want eni-2 moved off its cordoned node", p.Detaches)
	}
	if got := egressMovesOf(p); len(got) != 0 {
		t.Fatalf("moves %v; the drained slot's addresses leave with it", got)
	}
	if !slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool {
		return c.Slot == "eni-2" && !c.On && c.Reason == "the slot leaves its node"
	}) {
		t.Fatalf("changes %+v; want eni-2's group off before it leaves", p.UntrackedChanges)
	}

	// Detached: on no node, tracked. The address it took over goes on to
	// the untracked eni-5; its own stays with it.
	slots, nodes = setup()
	slots[1].Instance, slots[1].Untracked, slots[1].UntrackedOn = "", false, nil
	gw2 := byName(nodes, "gw2")
	gw2.Agent.Gateway, gw2.Agent.SlotHeld, gw2.Agent.GatewayReady = nil, "", false
	p = Compute(in(slots, nodes))
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-5"}) {
		t.Fatalf("moves %v; want only the taken-over address, to the untracked eni-5", got)
	}
	// With eni-5 held but its group not on yet, it gets it before the
	// move; not held, it takes it as the last resort, no group added.
	slots[4].Untracked, slots[4].UntrackedOn = false, nil
	p = Compute(in(slots, nodes))
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-5"}) || !p.UntrackedFirst["eni-5"] {
		t.Fatalf("moves %v first %v; want eni-5's group added, then the address moved", got, p.UntrackedFirst)
	}
	byName(nodes, "w5").Agent.SlotHeld = ""
	p = Compute(in(slots, nodes))
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-5"}) || len(p.UntrackedFirst) != 0 {
		t.Fatalf("moves %v first %v; want the address on eni-5, no group added while it is not held", got, p.UntrackedFirst)
	}

	// Attached again, to w8, with its own address: no peer of its gateway,
	// coming up, holds that address, and the group stays off until the
	// gateway holds the slot.
	slots, nodes = setup()
	slots[1].Instance, slots[1].SecondaryIPs = "i-w8", []string{"10.0.1.202"}
	slots[1].Untracked, slots[1].UntrackedOn = false, nil
	slots[4].SecondaryIPs = []string{"10.0.1.205", "10.0.1.201"}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-5", PrivateIP: "10.0.1.201"}
	gw2 = byName(nodes, "gw2")
	gw2.Agent.Gateway, gw2.Agent.SlotHeld, gw2.Agent.GatewayReady = nil, "", false
	w8 := byName(nodes, "w8")
	w8.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-2"}
	p = Compute(in(slots, nodes))
	if got := held(p, "agent-w8"); !slices.Equal(got, []string{"10.0.1.202"}) {
		t.Fatalf("eni-2's new gateway holds %v; want its own address only", got)
	}
	for _, peer := range p.Agents["agent-w8"].Gateway.StateSync.Peers {
		if slices.Contains(peer.EgressIPs, "10.0.1.202") {
			t.Fatalf("peer %+v holds eni-2's address: it would stream that address's flows to the new gateway", peer)
		}
	}
	if slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-2" && c.On }) {
		t.Fatalf("changes %+v; eni-2 got its group before its gateway holds it", p.UntrackedChanges)
	}
	w8.Agent.SlotHeld = "eni-2"
	p = Compute(in(slots, nodes))
	if !slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-2" && c.On }) {
		t.Fatalf("changes %+v; want eni-2's group on once its gateway holds it", p.UntrackedChanges)
	}
}

// A dead gateway's slot back on a node stands by: its egress address and
// the routes moved with it stay on the slot that took them over, which
// carries their flows. When that slot dies too, the standby takes every
// address on it, and each route follows the address of the slot it
// belongs to; rtb-1's, back with its own slot's address, is forgotten.
func TestEgressStaysWithItsTakerAndTheSlotStandsBy(t *testing.T) {
	slots, nodes := egressCluster()
	// eni-1 was re-attached to w5 after gw1 died; its address and routes
	// are on eni-2, and rtb-2's route, never eni-1's, is on eni-2 too.
	slots[0].Instance, slots[0].SecondaryIPs, slots[0].Routes = "i-w5", nil, nil
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	slots[1].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "a"}, {Table: "rtb-2", Destination: "0.0.0.0/0", Zone: "a"}}
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	gw2, w5 := byName(nodes, "gw2"), byName(nodes, "w5")
	holds(gw2, "10.0.1.201", "10.0.1.202")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	w5.Agent.Standby, w5.Agent.SlotHeld = "eni-1", "eni-1"
	pools := pool(syncSpec)
	pools[0].MovedRoutes = map[string]string{"rtb-1 0.0.0.0/0": "eni-1", "rtb-9 0.0.0.0/0": "eni-1"}
	p := Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0})
	if got, rm := egressMovesOf(p), movesOf(p); len(got) != 0 || len(rm) != 0 {
		t.Fatalf("egress moves %v route moves %v; nothing goes back to a standby", got, rm)
	}
	if got := held(p, "agent-w5"); len(got) != 0 {
		t.Fatalf("the standby holds %v", got)
	}
	expect(t, state(t, p, "default", "eni-1"), v1.SlotStandby, "egress address 10.0.1.201 is on slot eni-2, which took it over")
	if got := p.MovedRoutes["default"]; len(got) != 1 || got["rtb-1 0.0.0.0/0"] != "eni-1" {
		t.Fatalf("moved routes %v; want rtb-1's remembered, the vanished one forgotten", got)
	}
	st := Status(1, p.Pools["default"], nil, nil, nil)
	if i := slices.IndexFunc(st.Zones, func(z v1.ZoneStatus) bool { return z.Zone == "a" }); i < 0 || st.Zones[i].ReadyGateways != 2 || st.Zones[i].StandbyGateways != 1 {
		t.Fatalf("zones %+v; want zone a with eni-2 and eni-4 ready, eni-1 standing by", st.Zones)
	}

	// gw2 dies: both addresses go to the standby (it holds none, so it is
	// first), and the routes wait for it to hold them.
	gw2.Ready = false
	pools[0].MovedRoutes = p.MovedRoutes["default"]
	p = Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0})
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-1", "10.0.1.202 eni-2->eni-1"}) {
		t.Fatalf("egress moves %v; want both to the standby", got)
	}
	if got := movesOf(p); len(got) != 0 {
		t.Fatalf("route moves %v before the standby holds the addresses", got)
	}
	// It holds both while its self-test runs (settling): the routes
	// follow; rtb-1's is home with its own slot's address, so forgotten.
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}, nil
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-1", PrivateIP: "10.0.1.201"}
	w5.Agent.Standby, w5.Agent.Pending = "", true
	w5.Agent.GatewayRaw = `{"slotID":"eni-1"}`
	holds(w5, "10.0.1.201", "10.0.1.202")
	pools[0].MovedRoutes = p.MovedRoutes["default"]
	p = Compute(Input{Pools: pools, Slots: slots, Nodes: nodes, Now: t0})
	if got := movesOf(p); !slices.Equal(got, []string{"rtb-1 0.0.0.0/0 eni-2->eni-1", "rtb-2 0.0.0.0/0 eni-2->eni-1"}) {
		t.Fatalf("route moves %v; want both with their addresses", got)
	}
	if got := p.MovedRoutes["default"]; len(got) != 1 || got["rtb-2 0.0.0.0/0"] != "eni-2" {
		t.Fatalf("moved routes %v; want rtb-2's remembered for eni-2, rtb-1's forgotten", got)
	}
}

// A standby that took over a dead slot whose own address was elsewhere (a
// standby that had taken addresses over itself) translates new flows to
// the first address it holds: its assignment names that address's Elastic
// IP for its self-test.
func TestStandbyHolderSelfTestsTheFirstAddressItHolds(t *testing.T) {
	slots, nodes := egressCluster()
	// eni-1 on w5 holds eni-2's address only, its own on eni-4's...
	// the same subnet is needed: eni-2's address is on eni-1, eni-1's own
	// is on eni-2.
	slots[0].Instance, slots[0].SecondaryIPs = "i-w5", []string{"10.0.1.202"}
	slots[1].SecondaryIPs = []string{"10.0.1.201"}
	slots[0].PublicIP, slots[1].PublicIP = "198.51.100.1", "198.51.100.2"
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	w5 := byName(nodes, "w5")
	w5.Agent.Gateway, w5.Agent.SlotHeld, w5.Agent.GatewayReady = &v1.Gateway{Pool: "default", SlotID: "eni-1"}, "eni-1", true
	holds(w5, "10.0.1.202")
	holds(byName(nodes, "gw2"), "10.0.1.201")
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0})
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v", egressMovesOf(p))
	}
	g := p.Agents["agent-w5"].Gateway
	if !slices.Equal(g.EgressIPs, []string{"10.0.1.202"}) || g.EgressIP != "10.0.1.201" || v1.SNATAddress(g) != "10.0.1.202" || g.PublicIP != "198.51.100.2" {
		t.Fatalf("assignment %+v; want it to translate to 10.0.1.202 and self-test eni-2's Elastic IP", g)
	}
	if g := p.Agents["agent-gw2"].Gateway; v1.SNATAddress(g) != "10.0.1.201" || g.PublicIP != "198.51.100.1" {
		t.Fatalf("assignment %+v; want eni-2's gateway to translate to 10.0.1.201 and self-test eni-1's Elastic IP", g)
	}
}

// A gateway holding its address with the flows committed (here a standby
// that took its own address back over) fails a self-test before it
// reports ready (on EKS, the first self-test after an Elastic IP moves
// times out): its routes stay with it (settling), and are there once it
// serves.
func TestRoutesStayWithASettlingHolder(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].Instance, slots[0].SecondaryIPs = "i-w5", []string{"10.0.1.201"}
	slots[0].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "a"}}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-1", PrivateIP: "10.0.1.201"}
	slots[1].SecondaryIPs, slots[1].Routes = []string{"10.0.1.202"}, nil
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	w5 := byName(nodes, "w5")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	w5.Agent.SlotHeld = "eni-1"
	holds(w5, "10.0.1.201")
	// SelfTestFailed: neither pending nor waiting for its address.
	w5.Agent.Pending, w5.Agent.Standby, w5.Agent.GatewayReady = false, "", false
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := movesOf(p); len(got) != 0 {
		t.Fatalf("route moves %v; the gateway holding its own address with its flows keeps its routes through a failed self-test", got)
	}
	if got := egressMovesOf(p); len(got) != 0 {
		t.Fatalf("egress moves %v", got)
	}
}

// A standby takes addresses over only on an interface carrying its
// untracked group, where it can: EC2 tracks connections per interface, and
// an address arriving on a still-tracked interface has it drop the replies
// of every TCP connection the dead gateway carried until the connection's
// next retransmission after the group comes on (14 s on EKS). A standby
// without it gets it before the addresses move (Plan.UntrackedFirst),
// rather than have them wait a pass on the dead slot; one whose addition
// failed is tried again, and the move goes on whatever happens. One that
// cannot get the group (none in its VPC) is a taker all the same.
func TestStandbyTakesOverOnlyUntracked(t *testing.T) {
	setup := func() ([]cloud.Slot, []Node) {
		slots, nodes := egressCluster()
		slots[0].Instance, slots[0].SecondaryIPs, slots[0].Routes = "i-w5", nil, nil
		slots[0].Untracked, slots[0].UntrackedOn = false, nil
		slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
		slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
		byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
		w5 := byName(nodes, "w5")
		w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
		w5.Agent.Standby, w5.Agent.SlotHeld = "eni-1", "eni-1"
		byName(nodes, "gw2").Ready = false // the slot holding both dies
		return slots, nodes
	}
	both := []string{"10.0.1.201 eni-2->eni-1", "10.0.1.202 eni-2->eni-1"}
	slots, nodes := setup()
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := egressMovesOf(p); !slices.Equal(got, both) {
		t.Fatalf("moves %v; want both to the standby", got)
	}
	if !p.UntrackedFirst["eni-1"] || !slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-1" && c.On }) {
		t.Fatalf("first %v changes %+v; want eni-1's group added before the move", p.UntrackedFirst, p.UntrackedChanges)
	}
	slots[0].Untracked, slots[0].UntrackedOn = true, []string{"sg-untracked"}
	p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := egressMovesOf(p); !slices.Equal(got, both) || len(p.UntrackedFirst) != 0 {
		t.Fatalf("moves %v first %v; want both to the untracked standby, no group to add", got, p.UntrackedFirst)
	}
	// None in its VPC: no wait.
	slots, nodes = setup()
	slots[0].UntrackedGroup = ""
	p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0})
	if got := egressMovesOf(p); !slices.Equal(got, both) || len(p.UntrackedFirst) != 0 {
		t.Fatalf("moves %v first %v; a standby that cannot be untracked waited for it", got, p.UntrackedFirst)
	}
	// Its addition failed: no wait.
	slots, nodes = setup()
	p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, UntrackedFailed: map[string]time.Time{"eni-1": t0.Add(-time.Second)}})
	if got := egressMovesOf(p); !slices.Equal(got, both) || !p.UntrackedFirst["eni-1"] {
		t.Fatalf("moves %v first %v; want both, its group tried again first", got, p.UntrackedFirst)
	}
}

// A live slot is a taker on the same terms as a standby: an untracked one
// first, even holding more addresses. A serving slot can be without its
// untracked group: held, its group not on yet (it goes on last in a pass),
// or serving while its agent comes back from a restart and has not said it
// holds the slot, so the group comes off this pass. The first is a taker
// when no slot is untracked, and gets its group before the addresses move
// to it (Plan.UntrackedFirst); it is not made to wait a pass, during which
// the addresses would sit on the dead slot, which may be detached
// meanwhile, and its peers may drop its flows. The second is no taker at
// all. One that cannot get the group (a group the policy does not allow
// on it) is taken only when no slot is untracked or can be made so.
func TestLiveTakerTakesOverOnlyUntracked(t *testing.T) {
	// eni-1's gateway dies holding its own address and rtb-1's routes;
	// eni-2 and eni-5 of its subnet serve, eni-2 holding nothing extra and
	// eni-5 one address more.
	setup := func() ([]cloud.Slot, []Node) {
		slots, nodes := egressCluster()
		s5 := attached(slot("eni-5", "a"), "i-w5")
		s5.SubnetID, s5.EgressIP, s5.EgressAllocationID = "subnet-a", "10.0.1.205", "eipalloc-eni-5"
		s5.SecondaryIPs = []string{"10.0.1.205", "10.0.1.206"}
		s5.EgressAssociation = cloud.Association{Slot: "eni-5", PrivateIP: "10.0.1.205"}
		s5.Untracked, s5.UntrackedGroup, s5.UntrackedOn = true, "sg-untracked", []string{"sg-untracked"}
		slots = append(slots, s5)
		nodes[4] = serving(nodes[4], s5)
		sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
		return slots, nodes
	}
	tracked := func(s *cloud.Slot) { s.Untracked, s.UntrackedOn = false, nil }
	foreign := func(s *cloud.Slot) { tracked(s); s.ForeignGroups = []string{"sg-theirs"} }
	unheld := func(nodes []Node) {
		gw2 := byName(nodes, "gw2")
		gw2.LastServed = "eni-2"
		gw2.Agent.GatewayReady, gw2.Agent.SlotHeld, gw2.Agent.Serves = false, "", "eni-2"
	}
	toEni2 := []string{"10.0.1.201 eni-1->eni-2"}
	toEni5 := []string{"10.0.1.201 eni-1->eni-5"}
	check := func(name string, slots []cloud.Slot, nodes []Node, failed map[string]time.Time, want []string, first ...string) Plan {
		t.Helper()
		p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute, UntrackedFailed: failed})
		if got := egressMovesOf(p); !slices.Equal(got, want) {
			t.Fatalf("%s: moves %v; want %v", name, got, want)
		}
		if got := slices.Sorted(maps.Keys(p.UntrackedFirst)); !slices.Equal(got, first) {
			t.Fatalf("%s: group first on %v; want %v", name, got, first)
		}
		for _, id := range first {
			if !slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == id && c.On }) {
				t.Fatalf("%s: changes %+v; want %s's group added", name, p.UntrackedChanges, id)
			}
		}
		return p
	}
	slots, nodes := setup()
	check("both untracked", slots, nodes, nil, toEni2)

	// eni-2 is held but its group is not on yet: the untracked eni-5
	// takes over.
	slots, nodes = setup()
	tracked(&slots[1])
	check("eni-2 not untracked yet", slots, nodes, nil, toEni5)
	// With neither untracked, eni-2 takes over, its group added first; the
	// routes follow once it holds the address, remembered as eni-1's.
	tracked(&slots[4])
	p := check("both tracked", slots, nodes, nil, toEni2, "eni-2")
	if got := movesOf(p); len(got) != 0 {
		t.Fatalf("route moves %v before eni-2 holds the address", got)
	}
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = nil, []string{"10.0.1.201", "10.0.1.202"}
	slots[1].Untracked, slots[1].UntrackedOn = true, []string{"sg-untracked"}
	holds(byName(nodes, "gw2"), "10.0.1.201", "10.0.1.202")
	p = check("eni-2 holds it", slots, nodes, nil, nil)
	if got := movesOf(p); !slices.Equal(got, []string{"rtb-1 0.0.0.0/0 eni-1->eni-2", "rtb-1 64:ff9b::/96 eni-1->eni-2"}) {
		t.Fatalf("route moves %v; want rtb-1's routes with eni-1's address on eni-2", got)
	}
	if got := p.MovedRoutes["default"]; got["rtb-1 0.0.0.0/0"] != "eni-1" || got["rtb-1 64:ff9b::/96"] != "eni-1" {
		t.Fatalf("moved routes %v; want rtb-1's remembered as eni-1's", got)
	}

	// eni-2 carries its group, but its agent is back from a restart and
	// has not said it holds the slot: it serves, its group comes off this
	// pass, and it is passed over for the untracked eni-5.
	slots, nodes = setup()
	unheld(nodes)
	p = check("eni-2 losing its group", slots, nodes, nil, toEni5)
	expect(t, state(t, p, "default", "eni-2"), v1.SlotActive, "")
	if !slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-2" && !c.On }) {
		t.Fatalf("changes %+v; want eni-2's group off, its slot not held", p.UntrackedChanges)
	}
	// With no other taker it takes over all the same, tracked, and gets
	// no group until its gateway holds the slot (a failed addition
	// remembered changes nothing: none is tried while it is not held):
	// its flows then go on, the UDP ones at once, where with no taker the
	// address would stay on the dead slot, which is detached this pass.
	slots[4].SubnetID = "subnet-a2"
	tracked(&slots[1])
	p = check("not held", slots, nodes, map[string]time.Time{"eni-2": t0.Add(-time.Hour)}, toEni2)
	if slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-2" && c.On }) {
		t.Fatalf("changes %+v; eni-2 got its group while its gateway does not hold it", p.UntrackedChanges)
	}
	// A held slot with a foreign group comes before it.
	slots[4].SubnetID = "subnet-a"
	foreign(&slots[4])
	check("not held, eni-5 foreign", slots, nodes, nil, toEni5)
	// So is one carrying the group, a foreign group keeping it on: the
	// group lets anything in while no gateway namespace holds the slot,
	// and a held eni-5 that can get it is taken before it.
	slots, nodes = setup()
	unheld(nodes)
	slots[1].ForeignGroups = []string{"sg-theirs"}
	tracked(&slots[4])
	check("eni-2 untracked, foreign, not held", slots, nodes, nil, toEni5, "eni-5")

	// No group in the VPC: nothing better to be had.
	slots, nodes = setup()
	for i := range slots {
		tracked(&slots[i])
		slots[i].UntrackedGroup = ""
	}
	check("no group in the VPC", slots, nodes, nil, toEni2)
	// A foreign group keeps eni-2 tracked: passed over for an untracked
	// slot or one that can be made so, taken when there is neither.
	slots, nodes = setup()
	foreign(&slots[1])
	check("a foreign group, eni-5 untracked", slots, nodes, nil, toEni5)
	tracked(&slots[4])
	check("a foreign group, eni-5 held", slots, nodes, nil, toEni5, "eni-5")
	slots[4].SubnetID = "subnet-a2"
	check("a foreign group", slots, nodes, nil, toEni2)
	// A failed addition is tried again before the move, the slot ranked
	// after one with no failure.
	slots, nodes = setup()
	tracked(&slots[1])
	tracked(&slots[4])
	failed := map[string]time.Time{"eni-2": t0.Add(-time.Second)}
	check("its addition failed, eni-5 held", slots, nodes, failed, toEni5, "eni-5")
	slots[4].SubnetID = "subnet-a2"
	check("its addition failed", slots, nodes, failed, toEni2, "eni-2")
}

// Through the reconciler: a taker held without its untracked group gets
// it before the dead gateway's address moves to it, once, while every
// other held slot gets its group last. The address moves even when adding
// the group fails, or does not return within untrackedFirstTimeout; the
// failure is reported, remembered, and does not fail the pass (which would
// trade the plan's requeue for controller-runtime's backoff). The dead slot
// is detached in the same pass, its address no longer on it.
func TestReconcilerAddsTheTakersGroupBeforeTheMove(t *testing.T) {
	for _, mode := range []string{"added", "failed", "stalled"} {
		t.Run(mode, func(t *testing.T) {
			sc := newEgressScene(t, "rfirst"+mode, v1.StateSyncEnabled)
			sc.holdSlots()
			sc.holdOwn()
			// eni-3, in zone b, comes up and is held, its group to come
			// last.
			sc.h.cloud.slots["eni-3"] = &cloud.Slot{
				ID: "eni-3", Zone: "us-east-2b", SubnetID: "subnet-b", PublicIP: "203.0.113.3", MAC: "02:00:00:00:00:03", PrivateIP: "10.0.1.7", SubnetCIDR: "10.0.1.0/24",
				EgressIP: "10.0.1.71", EgressAllocationID: "eipalloc-eni-3", SecondaryIPs: []string{"10.0.1.71"}, Tags: map[string]string{}, UntrackedGroup: "sg-untracked",
			}
			sc.h.reconcile()
			sc.nodeOf["eni-3"] = strings.TrimPrefix(sc.h.cloud.instanceOf("eni-3"), "i-")
			if sc.nodeOf["eni-3"] == "" {
				t.Fatalf("eni-3 was not attached: ops %v", sc.h.cloud.ops)
			}
			boot := sc.h.now.Truncate(time.Second)
			sc.started("eni-3", boot)
			sc.condition("eni-3", corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage("eni-3")})
			sc.condition("eni-3", corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: "eni-3", LastTransitionTime: metav1.NewTime(boot)})
			// eni-2's group is not on (its addition to come).
			e2 := sc.h.cloud.slots["eni-2"]
			e2.Untracked, e2.UntrackedOn = false, nil
			switch mode {
			case "failed":
				sc.h.cloud.failUntracked = errors.New("RequestLimitExceeded")
			case "stalled":
				sc.h.cloud.stallUntracked = map[string]bool{"eni-2": true}
			}
			n := &corev1.Node{}
			if err := k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.nodeOf["eni-1"]}, n); err != nil {
				t.Fatal(err)
			}
			n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
			if err := k8s.Status().Update(sc.h.ctx, n); err != nil {
				t.Fatal(err)
			}
			sc.h.cloud.ops = nil
			rec := events.NewFakeRecorder(1000)
			sc.h.r.Recorder = rec
			began := time.Now()
			res, err := sc.h.r.Reconcile(sc.h.ctx, request)
			took := time.Since(began)
			if err != nil {
				t.Fatalf("the pass failed: %v", err)
			}
			if res.RequeueAfter <= 0 || res.RequeueAfter > time.Second {
				t.Fatalf("requeue %v; want the plan's, within a second, while the routes wait for the taker", res.RequeueAfter)
			}
			ops := sc.h.cloud.ops
			on, move := slices.Index(ops, "untracked eni-2 on"), slices.Index(ops, "move 10.0.0.51 eni-2")
			if move < 0 {
				t.Fatalf("ops %v; want eni-1's address moved to eni-2", ops)
			}
			if det := slices.Index(ops, "detach eni-1"); det < move {
				t.Fatalf("ops %v; want eni-1 detached after its address left it", ops)
			}
			switch mode {
			case "added":
				if on < 0 || on > move || slices.Index(ops[on+1:], "untracked eni-2 on") >= 0 {
					t.Fatalf("ops %v; want eni-2's group on once, before the move", ops)
				}
				if on3 := slices.Index(ops, "untracked eni-3 on"); on3 < move {
					t.Fatalf("ops %v; want eni-3's group on after the move, last", ops)
				}
			default:
				if sc.h.cloud.slots["eni-2"].Untracked {
					t.Fatal("eni-2 got its group though its addition failed")
				}
				if drainEvents(rec, "UntrackedGroupFailed") == 0 {
					t.Fatal("no UntrackedGroupFailed Warning for eni-2's failed addition")
				}
				sc.h.r.mu.Lock()
				_, remembered := sc.h.r.untrackedFailed["eni-2"]
				sc.h.r.mu.Unlock()
				if !remembered {
					t.Fatal("eni-2's failed addition was not remembered")
				}
			}
			if mode == "stalled" && (took < untrackedFirstTimeout || took > untrackedFirstTimeout+5*time.Second) {
				t.Fatalf("the pass took %v; want the stalled addition given up after %v", took, untrackedFirstTimeout)
			}
		})
	}
}

// A gateway coming up on a slot (its data path up, waiting for its
// address) does not answer the agents' probes yet: on EKS every agent saw it
// down for 10 s. It holds the slot all the same, so the group stays on;
// before, it came off a second after it went on, and on again once the
// probes answered, and the address came home that much later. A gateway
// that served and stopped answering still loses it.
func TestUntrackedGroupStaysOnAGatewayComingUp(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].Instance, slots[0].SecondaryIPs, slots[0].Routes = "i-w5", nil, nil
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	w5 := byName(nodes, "w5")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	w5.Agent.Standby, w5.Agent.SlotHeld = "eni-1", "eni-1"
	sees(nodes, w5.Addr, "gw2", "gw3", "gw4", "w6")
	off := func(p Plan) bool {
		return slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-1" && !c.On })
	}
	if p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0}); off(p) {
		t.Fatalf("changes %+v; the group came off a slot its gateway holds while coming up", p.UntrackedChanges)
	}
	// Serving, then not answering: off.
	w5.Agent.Standby, w5.Agent.GatewayReady = "", true
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = []string{"10.0.1.201"}, []string{"10.0.1.202"}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-1", PrivateIP: "10.0.1.201"}
	if p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0}); !off(p) {
		t.Fatalf("changes %+v; want the group off a serving gateway the agents see down", p.UntrackedChanges)
	}
}

// A slot whose gateway is attached but has not said it waits for its
// address (an older agent, or one not up yet) does not get it back: the
// stand-in keeps carrying the flows. Its status says where the address is.
func TestEgressWaitsForTheGatewayToBeUp(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].Instance, slots[0].SecondaryIPs = "i-w5", nil
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	byName(nodes, "w5").Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v; want none", egressMovesOf(p))
	}
	expect(t, state(t, p, "default", "eni-1"), v1.SlotAttaching, "egress address 10.0.1.201 is on slot eni-2")
	if got := held(p, "agent-w5"); len(got) != 0 {
		t.Fatalf("eni-1's gateway holds %v; want nothing", got)
	}
}

// A state sync pool names the slots whose egress address cannot be used.
func TestEgressMissing(t *testing.T) {
	slots, nodes := egressCluster()
	slots[2].EgressIP = ""
	slots[3].SecondaryIPs = nil
	p := runEgress(syncSpec, slots, nodes...)
	want := []string{"eni-3: no natterjack.io/egress-ip and natterjack.io/egress-eip tags", "eni-4: its egress address 10.0.9.204 is on no slot of the pool; assigning it back to the slot"}
	if got := p.EgressMissing["default"]; !slices.Equal(got, want) {
		t.Fatalf("missing %v, want %v", got, want)
	}
}

// Behind a load balancer, a dead gateway's target address goes wherever
// its egress address goes, and comes home with it.
func TestTargetFollowsEgress(t *testing.T) {
	slots, nodes := egressCluster()
	for i, ip := range []string{"10.0.1.101", "10.0.1.102", "10.0.2.103", "10.0.9.104"} {
		slots[i].TargetIP = ip
		slots[i].SecondaryIPs = append(slots[i].SecondaryIPs, ip)
		slots[i].Routes, slots[i].RouteTarget = nil, false
	}
	// eni-2 holds two addresses, so the target planner alone would pick
	// the lighter eni-4 for... nothing: it is in another subnet. Add a
	// lighter slot of subnet-a, eni-5, whose egress address is away, to
	// tell the planners apart: the egress planner prefers it too.
	spec := lbSpec
	spec.StateSync = v1.StateSyncEnabled
	st := cloud.LoadBalancerState{Registered: map[string]string{"10.0.1.101": "healthy", "10.0.1.102": "healthy", "10.0.2.103": "healthy", "10.0.9.104": "healthy"}, Sources: map[string][]string{"a": {"10.0.1.5"}, "b": {"10.0.2.5"}}}
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p := Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-1->eni-2"}) {
		t.Fatalf("egress moves %v", got)
	}
	// The target address waits for the taker to hold the egress address,
	// registered meanwhile.
	if got := movesOfTargets(p); len(got) != 0 {
		t.Fatalf("target moves %v before the taker holds the egress address", got)
	}
	for _, c := range p.TargetChanges {
		if !c.Register && slices.Contains(c.IPs, "10.0.1.101") {
			t.Fatalf("a target waiting for its egress address's taker is deregistered: %+v", c)
		}
	}
	// The taker takes the target address already, so it takes the load
	// balancer's traffic the moment EC2 moves the address, without
	// waiting for the assignment written after the move.
	if lb := p.Agents["agent-gw2"].Gateway.LoadBalancer; lb == nil || !slices.Equal(lb.TargetIPs, []string{"10.0.1.101", "10.0.1.102"}) {
		t.Fatalf("the taker of eni-1's egress address takes %+v before the target address moves", lb)
	}
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = []string{"10.0.1.101"}, []string{"10.0.1.102", "10.0.1.201", "10.0.1.202"}
	holds(byName(nodes, "gw2"), "10.0.1.201", "10.0.1.202")
	p = Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if got := movesOfTargets(p); !slices.Equal(got, []string{"10.0.1.101 eni-1->eni-2"}) || !strings.Contains(p.TargetMoves[0].Reason, "egress address") {
		t.Fatalf("target moves %v (%+v)", got, p.TargetMoves)
	}
	if len(p.MovedRoutes["default"]) != 0 {
		t.Fatalf("a load balancer pool remembers routes: %v", p.MovedRoutes)
	}
	// eni-1 back on w5 stands by: its egress and target addresses stay
	// on eni-2, which carries their flows.
	slots[0].Instance = "i-w5"
	slots[0].SecondaryIPs = nil
	slots[1].SecondaryIPs = []string{"10.0.1.101", "10.0.1.102", "10.0.1.201", "10.0.1.202"}
	slots[0].EgressAssociation = cloud.Association{Slot: "eni-2", PrivateIP: "10.0.1.201"}
	_, nodes = egressCluster()
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	gw2, w5 := byName(nodes, "gw2"), byName(nodes, "w5")
	holds(gw2, "10.0.1.201", "10.0.1.202")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	w5.Agent.Standby, w5.Agent.SlotHeld = "eni-1", "eni-1"
	p = Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if got, tm := egressMovesOf(p), movesOfTargets(p); len(got) != 0 || len(tm) != 0 {
		t.Fatalf("egress moves %v target moves %v; a standby gets nothing back", got, tm)
	}
	expect(t, state(t, p, "default", "eni-1"), v1.SlotStandby, "which took it over")
	// gw2 dies: both egress addresses go to the standby, which holds none,
	// and the targets follow once it holds them, staying registered while
	// it tests its slot with them.
	gw2.Ready = false
	p = Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-1", "10.0.1.202 eni-2->eni-1"}) {
		t.Fatalf("egress moves %v; want both to the standby", got)
	}
	slots[0].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	slots[1].SecondaryIPs = []string{"10.0.1.101", "10.0.1.102"}
	w5.Agent.Standby, w5.Agent.Pending = "", true
	w5.Agent.GatewayRaw = `{"slotID":"eni-1"}`
	holds(w5, "10.0.1.201", "10.0.1.202")
	p = Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	if got := movesOfTargets(p); !slices.Equal(got, []string{"10.0.1.101 eni-2->eni-1", "10.0.1.102 eni-2->eni-1"}) {
		t.Fatalf("target moves %v; want both with their egress addresses", got)
	}
	for _, c := range p.TargetChanges {
		if !c.Register && (slices.Contains(c.IPs, "10.0.1.101") || slices.Contains(c.IPs, "10.0.1.102")) {
			t.Fatalf("a target that followed its egress address to a settling standby is deregistered: %+v", c)
		}
	}
	if lb := p.Agents["agent-w5"].Gateway.LoadBalancer; lb == nil || !slices.Equal(lb.TargetIPs, []string{"10.0.1.101", "10.0.1.102"}) {
		t.Fatalf("eni-1's gateway takes %+v", lb)
	}
}

// The reconciler moves a dead gateway's egress address before it tells the
// taker's agent, and associates the Elastic IP only once the agent's
// assignment holds the address: the order the prototype measured. The
// routes moved with it are remembered on the pool, and a failed move keeps
// the Elastic IP where it was.
func TestReconcilerMovesEgressInOrder(t *testing.T) {
	h := newHarness(t, "egress")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "egress"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	addr := map[string]string{"eg-1": "10.0.0.1", "eg-2": "10.0.0.2", "eg-3": "10.0.0.3", "eg-4": "10.0.0.4"}
	for name, zone := range map[string]string{"eg-1": "us-east-2a", "eg-2": "us-east-2a", "eg-3": "us-east-2b", "eg-4": "us-east-2b"} {
		h.node(name, zone)
		n := &corev1.Node{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, n); err != nil {
			t.Fatal(err)
		}
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr[name]}}
		if err := k8s.Status().Update(h.ctx, n); err != nil {
			t.Fatal(err)
		}
		h.agent("egress", name)
	}
	route := cloud.Route{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "us-east-2a"}
	mk := func(id, mac, priv, egress string) *cloud.Slot {
		return &cloud.Slot{
			ID: id, Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113." + id[4:], MAC: mac, PrivateIP: priv, SubnetCIDR: "10.0.0.0/24",
			EgressIP: egress, EgressAllocationID: "eipalloc-" + id, SecondaryIPs: []string{egress}, Tags: map[string]string{}, UntrackedGroup: "sg-untracked",
		}
	}
	h.cloud.slots["eni-1"] = mk("eni-1", "02:00:00:00:00:01", "10.0.0.5", "10.0.0.51")
	h.cloud.slots["eni-1"].RouteTarget, h.cloud.slots["eni-1"].Routes = true, []cloud.Route{route}
	h.cloud.slots["eni-2"] = mk("eni-2", "02:00:00:00:00:02", "10.0.0.6", "10.0.0.61")
	h.reconcile()
	// The Terraform module leaves the Elastic IPs unassociated.
	if !slices.Contains(h.cloud.ops, "associate eipalloc-eni-1 10.0.0.51 eni-1") || !slices.Contains(h.cloud.ops, "associate eipalloc-eni-2 10.0.0.61 eni-2") {
		t.Fatalf("ops %v; want both Elastic IPs associated on their own slots", h.cloud.ops)
	}
	nodeOf := map[string]string{}
	for _, slot := range []string{"eni-1", "eni-2"} {
		nodeOf[slot] = strings.TrimPrefix(h.cloud.instanceOf(slot), "i-")
		p := h.pod("agent-" + nodeOf[slot])
		holdSlot(t, h, p, slot)
	}
	h.reconcile()
	h.cloud.ops = nil
	taker := "agent-" + nodeOf["eni-2"]
	var heldAtAssociation []string
	h.cloud.onAssociate = func(_, _, _ string) {
		var g v1.Gateway
		_ = json.Unmarshal([]byte(h.pod(taker).Annotations[v1.AnnotationGateway]), &g)
		heldAtAssociation = g.EgressIPs
	}
	report := func(node, down string) {
		t.Helper()
		p := h.pod("agent-" + node)
		reason, msg := v1.FormatGatewaysDown([]netip.Addr{netip.MustParseAddr(down)}, 2)
		p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewaysDown, Status: corev1.ConditionTrue, Reason: reason, Message: msg})
		if err := k8s.Status().Update(h.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	// A failed move: nothing is associated, the taker is not told.
	h.cloud.failMoveEgress = errors.New("RequestLimitExceeded")
	report(nodeOf["eni-2"], addr[nodeOf["eni-1"]])
	report("eg-3", addr[nodeOf["eni-1"]])
	if _, err := h.r.Reconcile(h.ctx, request); err == nil {
		t.Fatalf("a failed egress move was not reported: ops %v routes %v status %+v", h.cloud.ops, h.cloud.routes, h.pool2("egress"))
	}
	if slices.ContainsFunc(h.cloud.ops, func(o string) bool { return strings.HasPrefix(o, "associate eipalloc-eni-1") }) {
		t.Fatalf("ops %v; the Elastic IP followed an address that did not move", h.cloud.ops)
	}
	var g v1.Gateway
	if err := json.Unmarshal([]byte(h.pod(taker).Annotations[v1.AnnotationGateway]), &g); err != nil || !slices.Equal(g.EgressIPs, []string{"10.0.0.61"}) {
		t.Fatalf("after a failed move the taker holds %v (%v); want only its own", g.EgressIPs, err)
	}
	h.cloud.failMoveEgress = nil
	h.cloud.ops = nil
	h.reconcile()
	if want := []string{"move 10.0.0.51 eni-2", "associate eipalloc-eni-1 10.0.0.51 eni-2"}; !slices.Equal(h.cloud.ops, want) {
		t.Fatalf("ops %v, want %v", h.cloud.ops, want)
	}
	if !slices.Equal(heldAtAssociation, []string{"10.0.0.51", "10.0.0.61"}) {
		t.Fatalf("at the association the taker's assignment held %v; want both addresses already", heldAtAssociation)
	}
	if slices.Contains(h.cloud.routes, "rtb-1 0.0.0.0/0 eni-2") {
		t.Fatalf("routes %v: the route moved before the taker held the address", h.cloud.routes)
	}
	// The taker's agent says it holds both: the route follows.
	tp := h.pod(taker)
	tp.Status.Conditions = append(tp.Status.Conditions, corev1.PodCondition{Type: v1.ConditionEgressHeld, Status: corev1.ConditionTrue, Reason: v1.EgressHeldReason(tp.Annotations[v1.AnnotationGateway]), Message: "10.0.0.51,10.0.0.61"})
	if err := k8s.Status().Update(h.ctx, tp); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if !slices.Contains(h.cloud.routes, "rtb-1 0.0.0.0/0 eni-2") {
		t.Fatalf("routes %v; want rtb-1 on the taker", h.cloud.routes)
	}
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "egress"}, p); err != nil {
		t.Fatal(err)
	}
	if got := p.Annotations[AnnotationMovedRoutes]; got != `{"rtb-1 0.0.0.0/0":"eni-1"}` {
		t.Fatalf("moved routes %q", got)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionEgressAddressMissing); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("EgressAddressMissing %+v", c)
	}
	// Steady again: nothing more moves.
	h.cloud.ops = nil
	h.reconcile()
	if len(h.cloud.ops) != 0 {
		t.Fatalf("ops %v on a settled pass", h.cloud.ops)
	}
}

func (h *harness) pool2(name string) v1.EgressPoolStatus {
	p := &v1.EgressPool{}
	_ = k8s.Get(h.ctx, client.ObjectKey{Name: name}, p)
	return p.Status
}

// Each gateway of a state sync pool lists the other gateways of its pool
// and slot subnet (only those can take its addresses over, and an agent
// refuses a peer address outside its subnet), with the addresses each holds
// after this pass's moves; a pool without state sync lists none.
func TestSyncPeers(t *testing.T) {
	slots, nodes := egressCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p := runEgress(syncSpec, slots, nodes...)
	peers := func(pod string) []string {
		t.Helper()
		ss := p.Agents[pod].Gateway.StateSync
		if ss == nil {
			t.Fatalf("%s has no state sync", pod)
		}
		var out []string
		for _, x := range ss.Peers {
			out = append(out, x.Node+"@"+x.Address+"="+strings.Join(x.EgressIPs, ","))
		}
		return out
	}
	// gw1 is seen down but its node is ready: it keeps its assignment,
	// now holding nothing; gw2 holds both subnet-a addresses. gw4, in
	// another subnet of zone a, is no one's peer.
	if got, want := peers("agent-gw2"), []string{"gw1@10.0.0.1="}; !slices.Equal(got, want) {
		t.Fatalf("gw2's peers %v, want %v", got, want)
	}
	if got, want := peers("agent-gw1"), []string{"gw2@10.0.0.2=10.0.1.201,10.0.1.202"}; !slices.Equal(got, want) {
		t.Fatalf("gw1's peers %v, want %v", got, want)
	}
	for _, pod := range []string{"agent-gw3", "agent-gw4"} {
		if got := peers(pod); len(got) != 0 {
			t.Fatalf("%s, alone in its subnet, has peers %v", pod, got)
		}
	}
	spec := syncSpec
	spec.StateSync = v1.StateSyncDisabled
	if q := runEgress(spec, slots, nodes...); q.Agents["agent-gw2"].Gateway.StateSync != nil {
		t.Fatal("a pool without state sync has peers")
	}
	// A move that fails gives the address back to its holder, in the peers'
	// lists too.
	p.keepUnmoved(map[string]bool{"10.0.1.201": true})
	if got, want := peers("agent-gw2"), []string{"gw1@10.0.0.1=10.0.1.201"}; !slices.Equal(got, want) {
		t.Fatalf("after a failed move gw2's peers %v, want %v", got, want)
	}
}

// A gateway whose agent is restarting keeps its slot and its address, so it
// stays its peers' peer: they keep its flows, for a takeover if its node
// then dies.
func TestRestartingGatewayStaysAPeer(t *testing.T) {
	slots, nodes := egressCluster()
	gw1 := byName(nodes, "gw1")
	gw1.Agent, gw1.AgentGone, gw1.LastServed = nil, t0.Add(-5*time.Second), "eni-1"
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v while an agent restarts", egressMovesOf(p))
	}
	var got []string
	for _, x := range p.Agents["agent-gw2"].Gateway.StateSync.Peers {
		got = append(got, x.Node+"="+strings.Join(x.EgressIPs, ","))
	}
	if want := []string{"gw1=10.0.1.201"}; !slices.Equal(got, want) {
		t.Fatalf("gw2's peers %v, want %v", got, want)
	}
}

// Only a gateway that died gives its address up. One coming up keeps its
// own: a new slot attaching, or one holding its address whose self-test
// has not passed yet; so does a slot on no node.
func TestEgressStaysWithAGatewayComingUp(t *testing.T) {
	// Holding its address, with its routes, self-testing on its new node
	// (a standby that took it back over). Its routes stay on it: it
	// carries its address's flows.
	slots, nodes := egressCluster()
	slots[0].Instance = "i-w5"
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	w5 := byName(nodes, "w5")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1", EgressIP: "10.0.1.201", EgressIPs: []string{"10.0.1.201"}}
	w5.Agent.Pending = true
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("an address moved away from a gateway self-testing it: %v", egressMovesOf(p))
	}
	if len(p.Routes) != 0 {
		t.Fatalf("routes moved off a slot self-testing its address: %v", movesOf(p))
	}
	expect(t, state(t, p, "default", "eni-1"), v1.SlotAttaching, "waiting for the gateway to report ready")
	// The pass before: its agent has not applied the address yet, and still
	// stands by: it says nothing of holding it, so nothing moves to it.
	w5.Agent.Pending, w5.Agent.Standby = false, "eni-1"
	if p := runEgress(syncSpec, slots, nodes...); len(p.EgressMoves) != 0 {
		t.Fatalf("egress moves %v; want none", egressMovesOf(p))
	}
	w5.Agent.Standby = ""
	// Its self-test fails: its routes go, as before.
	w5.Agent.Pending = false
	if p := runEgress(syncSpec, slots, nodes...); len(p.Routes) != 2 || len(p.EgressMoves) != 0 {
		t.Fatalf("a slot whose self-test fails: route moves %v, egress moves %v; want the routes moved and the address kept", movesOf(p), egressMovesOf(p))
	}

	// A new slot: unattached, then attaching.
	slots, nodes = egressCluster()
	s5 := slot("eni-5", "a")
	s5.SubnetID, s5.EgressIP, s5.EgressAllocationID = "subnet-a", "10.0.1.205", "eipalloc-eni-5"
	s5.SecondaryIPs = []string{"10.0.1.205"}
	s5.EgressAssociation = cloud.Association{Slot: "eni-5", PrivateIP: "10.0.1.205"}
	slots = append(slots, s5)
	if p := runEgress(syncSpec, slots, nodes...); len(p.EgressMoves) != 0 {
		t.Fatalf("a new slot's address was taken over: %v", egressMovesOf(p))
	}
	slots[4] = attached(slots[4], "i-w5")
	byName(nodes, "w5").Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-5"}
	byName(nodes, "w5").Agent.Pending = true
	if p := runEgress(syncSpec, slots, nodes...); len(p.EgressMoves) != 0 {
		t.Fatalf("an attaching slot's address was taken over: %v", egressMovesOf(p))
	}

	// A slot on no node keeps its own address, and gives up one it took
	// over.
	slots, nodes = egressCluster()
	slots[0].Instance, slots[0].Routes = "", nil
	slots[0].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	slots[1].SecondaryIPs = nil
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	s5 = attached(slot("eni-5", "a"), "i-w5")
	s5.SubnetID = "subnet-a"
	slots = append(slots, s5)
	nodes[4] = serving(nodes[4], s5)
	p = runEgress(syncSpec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.202 eni-1->eni-2"}) {
		t.Fatalf("moves %v; want only the taken-over address to leave the slot on no node, back to its own live slot", got)
	}
}

// What an agent said it held under an older assignment is not held now:
// the route waits for it to say so of the one that gives it the address.
func TestStaleHeldIsNotHeld(t *testing.T) {
	slots, nodes := egressCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	gw2 := byName(nodes, "gw2")
	holds(gw2, "10.0.1.201", "10.0.1.202")
	gw2.Agent.GatewayRaw = `{"slotID":"eni-2","egressIPs":["10.0.1.202"]}` // rewritten since
	p := runEgress(syncSpec, slots, nodes...)
	if got := movesOf(p); len(got) != 0 {
		t.Fatalf("route moves %v on a held condition from an older assignment", got)
	}
}

// A taker is a slot whose agent runs and that passes its safety checks: one
// whose agent restarts, or one in Warn mode with a problem, is not chosen
// while another live slot is.
func TestTakerIsALiveUsableSlotWithItsAgent(t *testing.T) {
	slots, nodes := egressCluster()
	s5 := attached(slot("eni-5", "a"), "i-w5")
	s5.SubnetID, s5.EgressIP, s5.EgressAllocationID = "subnet-a", "10.0.1.205", "eipalloc-eni-5"
	s5.SecondaryIPs = []string{"10.0.1.205"}
	s5.EgressAssociation = cloud.Association{Slot: "eni-5", PrivateIP: "10.0.1.205"}
	slots = append(slots, s5)
	nodes[4] = serving(nodes[4], s5)
	// eni-2 would win (lower ID, same load); its agent restarts.
	gw2 := byName(nodes, "gw2")
	gw2.Agent, gw2.AgentGone, gw2.LastServed = nil, t0.Add(-5*time.Second), "eni-2"
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-1->eni-5"}) {
		t.Fatalf("moves %v; want the taker with a running agent", got)
	}
	// In Warn mode a slot with a problem serves, but is no taker.
	slots, nodes = egressCluster()
	slots = append(slots, s5)
	nodes[4] = serving(nodes[4], s5)
	slots[1].Problems = []string{"the ENI has no security group"}
	spec := syncSpec
	spec.SafetyChecks = v1.SafetyChecksWarn
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p = runEgress(spec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-1->eni-5"}) {
		t.Fatalf("moves %v; want the usable taker", got)
	}
}

// holdSlot makes the agent pod p say its gateway is ready and its gateway
// namespace holds slot, as a serving gateway's does: the slot gets its
// untracked group, and may take another slot's addresses over.
func holdSlot(t *testing.T, h *harness, p *corev1.Pod, slot string) {
	t.Helper()
	boot := metav1.NewTime(h.now.Truncate(time.Second))
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: v1.AgentContainer, Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: boot}}}}
	p.Status.Conditions = append(p.Status.Conditions,
		corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage(slot)},
		corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: slot, LastTransitionTime: boot})
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
}

// Behind a load balancer with state sync, a target whose gateway is gone
// and whose egress address has nowhere to go is deregistered, as without
// state sync; only one waiting for its taker stays registered.
func TestLoadBalancerTargetWithNoTakerIsDeregistered(t *testing.T) {
	slots, nodes := egressCluster()
	for i, ip := range []string{"10.0.1.101", "10.0.1.102", "10.0.2.103", "10.0.9.104"} {
		slots[i].TargetIP = ip
		slots[i].SecondaryIPs = append(slots[i].SecondaryIPs, ip)
		slots[i].Routes, slots[i].RouteTarget = nil, false
	}
	spec := lbSpec
	spec.StateSync = v1.StateSyncEnabled
	st := cloud.LoadBalancerState{Registered: map[string]string{"10.0.1.101": "healthy", "10.0.1.102": "healthy", "10.0.2.103": "healthy", "10.0.9.104": "healthy"}, Sources: map[string][]string{"a": {"10.0.1.5"}, "b": {"10.0.2.5"}}}
	byName(nodes, "gw3").Ready = false // zone b's only gateway
	p := Compute(Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}})
	dereg := false
	for _, c := range p.TargetChanges {
		if !c.Register && slices.Contains(c.IPs, "10.0.2.103") {
			dereg = true
		}
		if c.Register && slices.Contains(c.IPs, "10.0.2.103") {
			t.Fatalf("a target with no gateway is registered: %+v", c)
		}
	}
	if !dereg {
		t.Fatalf("changes %+v; want 10.0.2.103 deregistered", p.TargetChanges)
	}
}

// A detach waits until the cloud lets the interface go (some 20 s on EKS
// for a terminating instance's slot): the taker of the dead slot's
// address is told before it, so it commits, says it holds the address and
// has the routes follow without waiting for the detach.
func TestTakerIsToldBeforeTheDeadSlotIsDetached(t *testing.T) {
	h := newHarness(t, "taker")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "taker"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	addr := map[string]string{"tk-1": "10.0.0.1", "tk-2": "10.0.0.2", "tk-3": "10.0.0.3"}
	for name, zone := range map[string]string{"tk-1": "us-east-2a", "tk-2": "us-east-2a", "tk-3": "us-east-2b"} {
		h.node(name, zone)
		n := &corev1.Node{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, n); err != nil {
			t.Fatal(err)
		}
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr[name]}}
		if err := k8s.Status().Update(h.ctx, n); err != nil {
			t.Fatal(err)
		}
		h.agent("taker", name)
	}
	mk := func(id, mac, priv, egress string) *cloud.Slot {
		return &cloud.Slot{
			ID: id, Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113." + id[4:], MAC: mac, PrivateIP: priv, SubnetCIDR: "10.0.0.0/24",
			EgressIP: egress, EgressAllocationID: "eipalloc-" + id, SecondaryIPs: []string{egress}, Tags: map[string]string{}, UntrackedGroup: "sg-untracked",
		}
	}
	h.cloud.slots["eni-1"] = mk("eni-1", "02:00:00:00:00:01", "10.0.0.5", "10.0.0.51")
	h.cloud.slots["eni-2"] = mk("eni-2", "02:00:00:00:00:02", "10.0.0.6", "10.0.0.61")
	h.reconcile()
	nodeOf := map[string]string{}
	for _, slot := range []string{"eni-1", "eni-2"} {
		nodeOf[slot] = strings.TrimPrefix(h.cloud.instanceOf(slot), "i-")
		p := h.pod("agent-" + nodeOf[slot])
		holdSlot(t, h, p, slot)
	}
	h.reconcile()
	taker := "agent-" + nodeOf["eni-2"]
	var toldAtDetach, opsAtDetach []string
	detached := false
	h.cloud.onDetach = func(slot string) {
		if slot != "eni-1" {
			return
		}
		detached = true
		opsAtDetach = slices.Clone(h.cloud.ops)
		var g v1.Gateway
		_ = json.Unmarshal([]byte(h.pod(taker).Annotations[v1.AnnotationGateway]), &g)
		toldAtDetach = g.EgressIPs
	}
	// eni-1's node goes not ready (an instance shutting down): its slot is
	// detached and its address goes to eni-2 in the same pass.
	n := &corev1.Node{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: nodeOf["eni-1"]}, n); err != nil {
		t.Fatal(err)
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady", Message: "node is shutting down", LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()}}
	if err := k8s.Status().Update(h.ctx, n); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if !detached {
		t.Fatalf("eni-1 was not detached: ops %v", h.cloud.ops)
	}
	if !slices.Equal(toldAtDetach, []string{"10.0.0.51", "10.0.0.61"}) {
		t.Fatalf("at eni-1's detach the taker was told %v; want both addresses already", toldAtDetach)
	}
	// Its Elastic IP follows the address there before the detach too.
	if !slices.Contains(opsAtDetach, "associate eipalloc-eni-1 10.0.0.51 eni-2") {
		t.Fatalf("ops at eni-1's detach %v; want its Elastic IP already on eni-2", opsAtDetach)
	}
}

// A detach the cloud is slow to finish (20 s for a terminating instance's
// slot on EKS) does not hold the pass up: the next pass, which moves the
// routes to the taker once it holds the address, comes within seconds, and
// the slot is detached and attached elsewhere once it is free.
func TestSlowDetachDoesNotHoldThePassUp(t *testing.T) {
	h := newHarness(t, "slowdetach")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "slowdetach"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	for name, zone := range map[string]string{"sd-1": "us-east-2a", "sd-2": "us-east-2a", "sd-3": "us-east-2a"} {
		h.node(name, zone)
		h.agent("slowdetach", name)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	gw := strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-")
	if gw == "" {
		t.Fatal("eni-1 was not attached")
	}
	n := &corev1.Node{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: gw}, n); err != nil {
		t.Fatal(err)
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady", Message: "node is shutting down", LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()}}
	if err := k8s.Status().Update(h.ctx, n); err != nil {
		t.Fatal(err)
	}
	h.cloud.slowDetach = map[string]int{"eni-1": 1}
	h.cloud.ops = nil
	res, err := h.r.Reconcile(h.ctx, request)
	if err != nil {
		t.Fatalf("a detach still in progress failed the pass: %v", err)
	}
	if res.RequeueAfter == 0 || res.RequeueAfter > time.Second {
		t.Fatalf("requeue %s; want the pass back within a second to attach the slot once free", res.RequeueAfter)
	}
	if slices.ContainsFunc(h.cloud.ops, func(o string) bool { return strings.HasPrefix(o, "attach ") }) {
		t.Fatalf("ops %v: attached while still detaching", h.cloud.ops)
	}
	for _, name := range []string{"sd-1", "sd-2", "sd-3"} {
		p := h.pod("agent-" + name)
		if name != gw && p.Annotations[v1.AnnotationGateway] != "" {
			t.Fatalf("%s was told eni-1 before it is free", name)
		}
	}
	h.cloud.ops = nil
	h.reconcile() // free now: detached
	h.reconcile() // attached elsewhere
	if to := strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-"); to == "" || to == gw {
		t.Fatalf("eni-1 on %q once free (ops %v); want another node", to, h.cloud.ops)
	}
}

// The additions before the moves run at once, each with its own deadline:
// one that stalls neither starves another (its slot gets the group) nor
// makes the moves wait longer than one deadline. The stalled one is
// reported as given up on, not as an access problem, and counted.
func TestUntrackedFirstAdditionsRunAtOnce(t *testing.T) {
	h := newHarness(t, "rfirstmany")
	for _, id := range []string{"eni-1", "eni-2", "eni-3"} {
		h.cloud.slots[id] = &cloud.Slot{ID: id, Zone: "us-east-2a", Tags: map[string]string{}, UntrackedGroup: "sg-untracked"}
	}
	h.cloud.stallUntracked = map[string]bool{"eni-1": true, "eni-2": true}
	var p Plan
	for _, id := range []string{"eni-1", "eni-2", "eni-3"} {
		p.UntrackedChanges = append(p.UntrackedChanges, UntrackedChange{Pool: "rfirstmany", Slot: id, Add: []string{"sg-untracked"}, On: true})
	}
	before := testutil.ToFloat64(cloudErrors.WithLabelValues("set"))
	began := time.Now()
	errs := h.r.addUntrackedFirst(h.ctx, p, nil)
	took := time.Since(began)
	if took < untrackedFirstTimeout || took > untrackedFirstTimeout+time.Second {
		t.Fatalf("took %v; want the two stalled additions given up on together, after one deadline of %v", took, untrackedFirstTimeout)
	}
	if !h.cloud.slots["eni-3"].Untracked {
		t.Fatal("eni-3's addition was starved by the stalled ones")
	}
	if len(errs) != 2 {
		t.Fatalf("errors %v; want the two stalled additions", errs)
	}
	for _, err := range errs {
		if !strings.Contains(err.Error(), "not answered within "+untrackedFirstTimeout.String()) || strings.Contains(err.Error(), "authenticates as") {
			t.Fatalf("error %q; want it given up on, without the access hint", err)
		}
	}
	if got := testutil.ToFloat64(cloudErrors.WithLabelValues("set")) - before; got != 2 {
		t.Fatalf("cloud errors counted %v; want 2", got)
	}
	h.r.mu.Lock()
	_, one := h.r.untrackedFailed["eni-1"]
	_, three := h.r.untrackedFailed["eni-3"]
	h.r.mu.Unlock()
	if !one || three {
		t.Fatalf("failed additions remembered: eni-1 %v, eni-3 %v; want eni-1 only", one, three)
	}
}
