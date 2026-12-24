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

// Regression tests for the second review of the state sync controller.

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// C1: an egress address on no slot (its holder's interface was deleted)
// is assigned back to its own slot, with or without state sync, and its
// gateway is told it holds it, rather than wait for it forever; the
// pool's EgressAddressMissing condition says so either way.
func TestReviewVanishedEgressAddressIsAssignedBack(t *testing.T) {
	for _, mode := range []v1.StateSync{v1.StateSyncEnabled, v1.StateSyncDisabled} {
		t.Run(string(mode), func(t *testing.T) {
			slots, nodes := egressCluster()
			slots[0].SecondaryIPs, slots[0].PrivateIP = nil, "10.0.1.10"
			spec := syncSpec
			spec.StateSync = mode
			for i := range slots {
				slots[i].Untracked = mode == v1.StateSyncEnabled
				if mode != v1.StateSyncEnabled {
					slots[i].UntrackedGroup = ""
				}
			}
			p := runEgress(spec, slots, nodes...)
			if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 ->eni-1"}) {
				t.Fatalf("moves %v; want 10.0.1.201 assigned back to eni-1", got)
			}
			g := p.Agents["agent-gw1"].Gateway
			if g.EgressIP != "10.0.1.201" || !slices.Equal(g.EgressIPs, []string{"10.0.1.201"}) {
				t.Fatalf("gw1 told egress %q holding %v", g.EgressIP, g.EgressIPs)
			}
			st := v1.EgressPoolStatus{}
			egressConditions(&st, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "default"}, Spec: spec}, p)
			if c := meta.FindStatusCondition(st.Conditions, v1.ConditionEgressAddressMissing); c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "on no slot") {
				t.Fatalf("EgressAddressMissing %+v", c)
			}
			// AWS refuses it (something else in the subnet uses the
			// address now): the gateway serves from its primary address,
			// with the Elastic IP there, instead of idling.
			p.keepUnmoved(map[string]bool{"10.0.1.201": true})
			g = p.Agents["agent-gw1"].Gateway
			if g.EgressIP != "" || len(g.EgressIPs) != 0 {
				t.Fatalf("after a refused assignment gw1 told egress %q holding %v; want its primary address", g.EgressIP, g.EgressIPs)
			}
			if got := associationsOf(p); !slices.Contains(got, "eipalloc-eni-1 "+slots[0].PrivateIP+"@eni-1") {
				t.Fatalf("associations %v; want the Elastic IP on eni-1's primary address", got)
			}
		})
	}
}

// C1, through the reconciler: the address is assigned without taking it
// from anything (AssignEgressIP), and a refusal leaves the gateway on its
// primary address, the Elastic IP there, the pool's condition saying why.
func TestReviewReconcilerAssignsVanishedAddressBack(t *testing.T) {
	sc := newEgressScene(t, "rvanish", v1.StateSyncDisabled)
	sc.h.cloud.slots["eni-1"].SecondaryIPs = nil
	sc.h.cloud.ops = nil
	sc.h.cloud.failAssignEgress = errors.New("InvalidParameterValue: [10.0.0.51] assigned, but move is not allowed")
	if _, err := sc.h.r.Reconcile(sc.h.ctx, request); err == nil {
		t.Fatal("a refused assignment was not reported")
	}
	g := sc.gateway("eni-1")
	if g.EgressIP != "" || len(g.EgressIPs) != 0 {
		t.Fatalf("gateway told egress %q holding %v; want its primary address", g.EgressIP, g.EgressIPs)
	}
	if !slices.Contains(sc.h.cloud.ops, "associate eipalloc-eni-1 10.0.0.5 eni-1") {
		t.Fatalf("ops %v; want the Elastic IP on the primary address", sc.h.cloud.ops)
	}
	if c := meta.FindStatusCondition(sc.h.pool2(sc.pool).Conditions, v1.ConditionEgressAddressMissing); c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "could not be assigned back") {
		t.Fatalf("EgressAddressMissing %+v", c)
	}
	sc.h.cloud.failAssignEgress = nil
	sc.h.cloud.ops = nil
	sc.h.reconcile()
	if want := []string{"assign 10.0.0.51 eni-1", "associate eipalloc-eni-1 10.0.0.51 eni-1"}; !slices.Equal(sc.h.cloud.ops, want) {
		t.Fatalf("ops %v, want %v", sc.h.cloud.ops, want)
	}
	if g := sc.gateway("eni-1"); g.EgressIP != "10.0.0.51" || !slices.Equal(g.EgressIPs, []string{"10.0.0.51"}) {
		t.Fatalf("gateway told egress %q holding %v", g.EgressIP, g.EgressIPs)
	}
}

// C2: a route going home is forgotten only once it is home. A failed
// ReplaceRoute leaves it remembered, so the next pass brings it home.
func TestReviewFailedReturnKeepsTheRouteRemembered(t *testing.T) {
	sc := newEgressScene(t, "rreturn", v1.StateSyncEnabled)
	sc.holdOwn()
	sc.h.cloud.slots["eni-1"].Routes = nil
	sc.h.cloud.slots["eni-2"].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "us-east-2a"}}
	sc.annotate(`{"rtb-1 0.0.0.0/0":"eni-1"}`)
	sc.h.cloud.failRoute = errors.New("RequestLimitExceeded")
	if _, err := sc.h.r.Reconcile(sc.h.ctx, request); err == nil {
		t.Fatal("a failed route move was not reported")
	}
	if got := sc.movedRoutes(); got != `{"rtb-1 0.0.0.0/0":"eni-1"}` {
		t.Fatalf("after a failed return the pool remembers %q; want the route still remembered", got)
	}
	sc.h.cloud.failRoute = nil
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.routes, "rtb-1 0.0.0.0/0 eni-1") {
		t.Fatalf("routes %v; want rtb-1 home on the next pass", sc.h.cloud.routes)
	}
	if got := sc.movedRoutes(); got != "" {
		t.Fatalf("moved routes %q once home", got)
	}
}

// C2: a route that moves with a dead slot's address is recorded on the
// pool before it moves, so a controller that dies right after the move
// still brings it home later.
func TestReviewMovedRouteIsRecordedBeforeItMoves(t *testing.T) {
	sc := newEgressScene(t, "rrecord", v1.StateSyncEnabled)
	sc.holdOwn()
	var atMove []string
	sc.h.cloud.onRoute = func() { atMove = append(atMove, sc.movedRoutes()) }
	sc.killAndTakeOver()
	if len(atMove) == 0 {
		t.Fatalf("routes %v; the route never moved", sc.h.cloud.routes)
	}
	if atMove[0] != `{"rtb-1 0.0.0.0/0":"eni-1"}` {
		t.Fatalf("when the route moved the pool remembered %q; want it recorded first", atMove[0])
	}
}

// C3: a dead slot's routes stop waiting for the taker of its egress
// address once the takeover timeout has passed.
func TestReviewRoutesStopWaitingForASilentTaker(t *testing.T) {
	sc := newEgressScene(t, "rsilent", v1.StateSyncEnabled)
	sc.holdOwn()
	sc.kill()
	sc.h.reconcile() // the address moves; the route waits
	sc.h.reconcile()
	if slices.ContainsFunc(sc.h.cloud.routes, func(r string) bool { return strings.HasPrefix(r, "rtb-1 ") }) {
		t.Fatalf("routes %v; the route moved before the taker held the address or the timeout", sc.h.cloud.routes)
	}
	sc.h.now = sc.h.now.Add(DefaultTakeoverTimeout + time.Second)
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.routes, "rtb-1 0.0.0.0/0 eni-2") {
		t.Fatalf("routes %v; want rtb-1 moved off the dead slot once the taker kept silent past the timeout", sc.h.cloud.routes)
	}
}

// C3: a route does not wait for a taker that can no longer take: one that
// failed its safety checks keeps the address (it is not dead) but is no
// route target. The route goes where it would without state sync.
func TestReviewRoutesDoNotWaitForATakerThatCannotTake(t *testing.T) {
	slots, nodes := egressCluster()
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	slots[0].SecondaryIPs = nil
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	slots[1].Problems = []string{"source/destination check is enabled"}
	spec := syncSpec
	spec.SafetyChecks = v1.SafetyChecksWarn
	p := runEgress(spec, slots, nodes...)
	var off []RouteMove
	for _, m := range p.Routes {
		if m.From == "eni-1" {
			off = append(off, m)
		}
	}
	if len(off) != 2 {
		t.Fatalf("route moves %v; want both of rtb-1's routes off the dead eni-1, not waiting on a taker that cannot take", movesOf(p))
	}
	for _, m := range off {
		if !m.GaveUp || !strings.Contains(m.Reason, "no longer waiting") {
			t.Fatalf("move %+v; want it marked as given up", m)
		}
	}
}

// C4: a read that still shows an address where it was right after the
// controller brought it home is not acted on, while the slot's new gateway
// self-tests: the address is not handed back to the stand-in, nor its
// Elastic IP. After RecentEgressFor the read is believed again.
func TestReviewStaleReadAfterComingHome(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].Instance, slots[0].Routes = "i-w5", nil
	// The read is stale: eni-1's address still shows on eni-2, its Elastic
	// IP where it was.
	slots[0].SecondaryIPs = nil
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	w5 := byName(nodes, "w5")
	w5.Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"}
	w5.Agent.Pending = true // told its address is home last pass; self-testing
	recent := map[string]RecentEgress{"10.0.1.201": {To: "eni-1", At: t0.Add(-2 * time.Second)}}
	p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, RecentEgress: recent})
	if slices.Contains(held(p, "agent-gw2"), "10.0.1.201") || len(p.EgressMoves) != 0 {
		t.Fatalf("stale read: gw2 told it holds %v, moves %v", held(p, "agent-gw2"), egressMovesOf(p))
	}
	if got := held(p, "agent-w5"); !slices.Equal(got, []string{"10.0.1.201"}) {
		t.Fatalf("eni-1's gateway holds %v; want its address, moved home a moment ago", got)
	}
	if got := associationsOf(p); len(got) != 0 {
		t.Fatalf("associations %v; want the Elastic IP left on eni-1", got)
	}
	// Long after the move, the read is the truth.
	p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0.Add(RecentEgressFor), RecentEgress: recent})
	if !slices.Contains(held(p, "agent-gw2"), "10.0.1.201") {
		t.Fatalf("an old move still overrides the read: gw2 holds %v", held(p, "agent-gw2"))
	}
}

// C4, through the reconciler: it remembers its own moves. A stale read
// right after a takeover does not make it move the address again.
func TestReviewReconcilerRemembersItsMoves(t *testing.T) {
	sc := newEgressScene(t, "rremember", v1.StateSyncEnabled)
	sc.holdOwn()
	sc.kill()
	sc.h.cloud.ops = nil
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.ops, "move 10.0.0.51 eni-2") {
		t.Fatalf("ops %v; want the takeover", sc.h.cloud.ops)
	}
	sc.h.cloud.ops = nil
	sc.h.cloud.staleSecondary = map[string][]string{"eni-1": {"10.0.0.51"}, "eni-2": {"10.0.0.61"}}
	sc.h.reconcile()
	if len(sc.h.cloud.ops) != 0 {
		t.Fatalf("ops %v on a stale read right after the move", sc.h.cloud.ops)
	}
}

// C5: only the agent serving a slot says its gateway stands by; another
// node's agent naming the slot makes it neither a standby nor a taker.
func TestReviewStandbyOnlyFromTheSlotsOwnAgent(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].Instance, slots[0].SecondaryIPs = "i-w5", nil
	slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
	byName(nodes, "gw1").Agent = &Agent{Pod: "agent-gw1", Ready: true, Reported: true, Probed: 4}
	byName(nodes, "gw2").Ready = false                                                // the holder dies
	byName(nodes, "w5").Agent.Gateway = &v1.Gateway{Pool: "default", SlotID: "eni-1"} // still waiting for flows
	byName(nodes, "w6").Agent.Standby = "eni-1"                                       // stale or forged
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressMoves) != 0 {
		t.Fatalf("moves %v; another node's word made eni-1 a taker", egressMovesOf(p))
	}
	if st := state(t, p, "default", "eni-1"); st.State == v1.SlotStandby {
		t.Fatalf("eni-1 %+v; another node's word made it a standby", st)
	}
	byName(nodes, "w5").Agent.Standby, byName(nodes, "w5").Agent.SlotHeld = "eni-1", "eni-1"
	p = runEgress(syncSpec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-2->eni-1", "10.0.1.202 eni-2->eni-1"}) {
		t.Fatalf("moves %v; its own agent's word makes it the taker", got)
	}
}

// C8: an egress address or Elastic IP tagged on two slots is not moved or
// associated; the condition names both slots, and the slot that does not
// hold the address serves from its primary address.
func TestReviewDuplicateEgressTagsAreRefused(t *testing.T) {
	for name, dup := range map[string]func(s []cloud.Slot){
		"address":     func(s []cloud.Slot) { s[1].EgressIP = s[0].EgressIP },
		"Elastic IP":  func(s []cloud.Slot) { s[1].EgressAllocationID = s[0].EgressAllocationID },
		"address, gw": func(s []cloud.Slot) { s[1].EgressIP = s[0].EgressIP; s[1].SecondaryIPs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			slots, nodes := egressCluster()
			dup(slots)
			slots[0].EgressAssociation, slots[1].EgressAssociation = cloud.Association{}, cloud.Association{}
			p := runEgress(syncSpec, slots, nodes...)
			if len(p.EgressMoves) != 0 || slices.ContainsFunc(p.EgressAssociations, func(a EgressAssociation) bool { return a.Owner == "eni-1" || a.Owner == "eni-2" }) {
				t.Fatalf("moves %v associations %v for duplicated tags", egressMovesOf(p), associationsOf(p))
			}
			m := strings.Join(p.EgressMissing["default"], "; ")
			if !strings.Contains(m, "eni-1: its") || !strings.Contains(m, "eni-2: its") || !strings.Contains(m, "same address or Elastic IP") {
				t.Fatalf("missing %q", m)
			}
			for _, pod := range []string{"agent-gw1", "agent-gw2"} {
				g := p.Agents[pod].Gateway
				if g.EgressIP != "" && !slices.Contains(g.EgressIPs, g.EgressIP) {
					t.Fatalf("%s told egress %q holding %v: it would wait forever", pod, g.EgressIP, g.EgressIPs)
				}
			}
			// Repeatable: a second pass plans the same nothing.
			if q := runEgress(syncSpec, slots, nodes...); len(q.EgressMoves) != 0 {
				t.Fatalf("second pass moves %v", egressMovesOf(q))
			}
		})
	}
}

// C6: a slot whose Elastic IP could not be read is not re-associated (where
// it is now is not known), unless its address moves.
func TestReviewUnknownElasticIPIsLeftAlone(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].EgressUnknown, slots[0].EgressAssociation = "describe addresses: throttled", cloud.Association{}
	p := runEgress(syncSpec, slots, nodes...)
	if len(p.EgressAssociations) != 0 {
		t.Fatalf("associations %v for an Elastic IP that could not be read", associationsOf(p))
	}
	if m := strings.Join(p.EgressMissing["default"], "; "); !strings.Contains(m, "could not be read") {
		t.Fatalf("missing %q", m)
	}
	// Its gateway still serves: nothing fails over for a failed read.
	if g := p.Agents["agent-gw1"].Gateway; g.EgressIP != "10.0.1.201" || !slices.Equal(g.EgressIPs, []string{"10.0.1.201"}) {
		t.Fatalf("gw1 told egress %q holding %v", g.EgressIP, g.EgressIPs)
	}
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	p = runEgress(syncSpec, slots, nodes...)
	if got := associationsOf(p); !slices.Equal(got, []string{"eipalloc-eni-1 10.0.1.201@eni-2"}) {
		t.Fatalf("associations %v; a moved address takes its Elastic IP along", got)
	}
}

// Verify: a dead peer whose node is not ready has no assignment; when the
// move of its address fails, it must stay in its peers' lists with that
// address, or they drop its flows within a second.
func TestReviewDeadHolderStaysAPeerWhileItsAddressIsUnmoved(t *testing.T) {
	slots, nodes := egressCluster()
	byName(nodes, "gw1").Ready = false
	p := runEgress(syncSpec, slots, nodes...)
	if got := egressMovesOf(p); !slices.Equal(got, []string{"10.0.1.201 eni-1->eni-2"}) {
		t.Fatalf("moves %v", got)
	}
	p.keepUnmoved(map[string]bool{"10.0.1.201": true})
	var got []string
	for _, x := range p.Agents["agent-gw2"].Gateway.StateSync.Peers {
		got = append(got, x.Node+"="+strings.Join(x.EgressIPs, ","))
	}
	if want := []string{"gw1=10.0.1.201"}; !slices.Equal(got, want) {
		t.Fatalf("after a failed move gw2's peers %v, want %v: its flows of the address would be dropped", got, want)
	}
}

// egressScene is a state sync pool in a real API server: eni-1 (route
// rtb-1, homed in zone a) and eni-2 in one subnet of zone a, each on a
// node with a ready agent; egress addresses 10.0.0.51 and 10.0.0.61.
type egressScene struct {
	h      *harness
	pool   string
	addr   map[string]string // node -> address
	nodeOf map[string]string // slot -> node
}

func newEgressScene(t *testing.T, prefix string, mode v1.StateSync) *egressScene {
	t.Helper()
	h := newHarness(t, prefix)
	sc := &egressScene{h: h, pool: prefix, addr: map[string]string{}, nodeOf: map[string]string{}}
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: prefix}, Spec: v1.EgressPoolSpec{StateSync: mode}})
	for i, zone := range []string{"us-east-2a", "us-east-2a", "us-east-2b", "us-east-2b"} {
		name := prefix + "-" + string(rune('1'+i))
		sc.addr[name] = "10.0.0." + string(rune('1'+i))
		h.node(name, zone)
		n := &corev1.Node{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, n); err != nil {
			t.Fatal(err)
		}
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: sc.addr[name]}}
		if err := k8s.Status().Update(h.ctx, n); err != nil {
			t.Fatal(err)
		}
		h.agent(prefix, name)
	}
	mk := func(id, mac, priv, egress string) *cloud.Slot {
		return &cloud.Slot{
			ID: id, Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113." + id[4:], MAC: mac, PrivateIP: priv, SubnetCIDR: "10.0.0.0/24",
			EgressIP: egress, EgressAllocationID: "eipalloc-" + id, SecondaryIPs: []string{egress}, Tags: map[string]string{}, UntrackedGroup: "sg-untracked",
		}
	}
	h.cloud.slots["eni-1"] = mk("eni-1", "02:00:00:00:00:01", "10.0.0.5", "10.0.0.51")
	h.cloud.slots["eni-1"].RouteTarget = true
	h.cloud.slots["eni-1"].Routes = []cloud.Route{{Table: "rtb-1", Destination: "0.0.0.0/0", Zone: "us-east-2a"}}
	h.cloud.slots["eni-2"] = mk("eni-2", "02:00:00:00:00:02", "10.0.0.6", "10.0.0.61")
	h.reconcile()
	for _, slot := range []string{"eni-1", "eni-2"} {
		sc.nodeOf[slot] = strings.TrimPrefix(h.cloud.instanceOf(slot), "i-")
		sc.condition(slot, corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage(slot)})
	}
	h.reconcile()
	return sc
}

// condition sets a condition on the agent pod serving slot.
func (sc *egressScene) condition(slot string, c corev1.PodCondition) {
	sc.h.t.Helper()
	p := sc.h.pod("agent-" + sc.nodeOf[slot])
	p.Status.Conditions = slices.DeleteFunc(p.Status.Conditions, func(x corev1.PodCondition) bool { return x.Type == c.Type })
	p.Status.Conditions = append(p.Status.Conditions, c)
	if err := k8s.Status().Update(sc.h.ctx, p); err != nil {
		sc.h.t.Fatal(err)
	}
}

// slotStatus is slot's status in the scene's pool.
func (sc *egressScene) slotStatus(slot string) v1.SlotStatus {
	sc.h.t.Helper()
	p := &v1.EgressPool{}
	if err := k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.pool}, p); err != nil {
		sc.h.t.Fatal(err)
	}
	for _, st := range p.Status.Slots {
		if st.ID == slot {
			return st
		}
	}
	sc.h.t.Fatalf("no status for %s", slot)
	return v1.SlotStatus{}
}

// started records that the agent container of slot's node started at at.
func (sc *egressScene) started(slot string, at time.Time) {
	sc.h.t.Helper()
	p := sc.h.pod("agent-" + sc.nodeOf[slot])
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: v1.AgentContainer, Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(at)}}}}
	if err := k8s.Status().Update(sc.h.ctx, p); err != nil {
		sc.h.t.Fatal(err)
	}
}

// holdOwn makes each slot's agent say it holds the addresses its
// assignment names.
func (sc *egressScene) holdOwn() {
	sc.h.t.Helper()
	for _, slot := range []string{"eni-1", "eni-2"} {
		raw := sc.h.pod("agent-" + sc.nodeOf[slot]).Annotations[v1.AnnotationGateway]
		var g v1.Gateway
		_ = json.Unmarshal([]byte(raw), &g)
		sc.condition(slot, corev1.PodCondition{Type: v1.ConditionEgressHeld, Status: corev1.ConditionTrue, Reason: v1.EgressHeldReason(raw), Message: strings.Join(g.EgressIPs, ",")})
	}
}

func (sc *egressScene) gateway(slot string) v1.Gateway {
	sc.h.t.Helper()
	var g v1.Gateway
	if err := json.Unmarshal([]byte(sc.h.pod("agent-" + sc.nodeOf[slot]).Annotations[v1.AnnotationGateway]), &g); err != nil {
		sc.h.t.Fatalf("gateway of %s: %v", slot, err)
	}
	return g
}

func (sc *egressScene) annotate(v string) {
	sc.h.t.Helper()
	p := &v1.EgressPool{}
	if err := k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.pool}, p); err != nil {
		sc.h.t.Fatal(err)
	}
	if p.Annotations == nil {
		p.Annotations = map[string]string{}
	}
	p.Annotations[AnnotationMovedRoutes] = v
	if err := k8s.Update(sc.h.ctx, p); err != nil {
		sc.h.t.Fatal(err)
	}
}

func (sc *egressScene) movedRoutes() string {
	p := &v1.EgressPool{}
	_ = k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.pool}, p)
	return p.Annotations[AnnotationMovedRoutes]
}

// kill makes agents on two zones see eni-1's gateway down.
func (sc *egressScene) kill() {
	sc.h.t.Helper()
	down := netip.MustParseAddr(sc.addr[sc.nodeOf["eni-1"]])
	for _, node := range []string{sc.nodeOf["eni-2"], sc.pool + "-3"} {
		p := sc.h.pod("agent-" + node)
		reason, msg := v1.FormatGatewaysDown([]netip.Addr{down}, 2)
		p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewaysDown, Status: corev1.ConditionTrue, Reason: reason, Message: msg})
		if err := k8s.Status().Update(sc.h.ctx, p); err != nil {
			sc.h.t.Fatal(err)
		}
	}
}

// killAndTakeOver kills eni-1's gateway, lets eni-2 take its address and
// say it holds both, and reconciles until the route has followed.
func (sc *egressScene) killAndTakeOver() {
	sc.h.t.Helper()
	sc.kill()
	sc.h.reconcile()
	sc.holdOwn()
	sc.h.reconcile()
}

// C3, behind a load balancer: a dead slot's target address waits for the
// taker of its egress address, recorded as waiting, and moves without it
// once the takeover timeout has passed.
func TestReviewTargetStopsWaitingForASilentTaker(t *testing.T) {
	slots, nodes := egressCluster()
	for i, ip := range []string{"10.0.1.101", "10.0.1.102", "10.0.2.103", "10.0.9.104"} {
		slots[i].TargetIP = ip
		slots[i].SecondaryIPs = append(slots[i].SecondaryIPs, ip)
		slots[i].Routes, slots[i].RouteTarget = nil, false
	}
	spec := lbSpec
	spec.StateSync = v1.StateSyncEnabled
	st := cloud.LoadBalancerState{Registered: map[string]string{"10.0.1.101": "healthy", "10.0.1.102": "healthy", "10.0.2.103": "healthy", "10.0.9.104": "healthy"}, Sources: map[string][]string{"a": {"10.0.1.5"}, "b": {"10.0.2.5"}}}
	sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
	slots[0].SecondaryIPs, slots[1].SecondaryIPs = []string{"10.0.1.101"}, []string{"10.0.1.102", "10.0.1.201", "10.0.1.202"}
	in := Input{Pools: pool(spec), Slots: slots, Nodes: nodes, Now: t0, LoadBalancers: map[string]cloud.LoadBalancerState{tg: st}}
	p := Compute(in)
	if got := movesOfTargets(p); len(got) != 0 || !p.FollowWaiting["eni-1"] {
		t.Fatalf("target moves %v, waiting %v; want the target to wait for the taker", got, p.FollowWaiting)
	}
	in.FollowSince = map[string]time.Time{"eni-1": t0.Add(-DefaultTakeoverTimeout)}
	p = Compute(in)
	if len(p.TargetMoves) != 1 || p.TargetMoves[0].From != "eni-1" || !p.TargetMoves[0].GaveUp || !strings.Contains(p.TargetMoves[0].Reason, "no longer waiting") {
		t.Fatalf("target moves %+v; want 10.0.1.101 off the dead eni-1, given up", p.TargetMoves)
	}
}

// Third review, 3: after a dead slot's route gave up waiting, a failed
// route move is retried on the next pass, not after another timeout.
func TestReviewGivenUpRouteRetriesEveryPass(t *testing.T) {
	sc := newEgressScene(t, "rretry", v1.StateSyncEnabled)
	sc.holdOwn()
	sc.kill()
	sc.h.reconcile() // the address moves; the route waits
	sc.h.reconcile()
	sc.h.now = sc.h.now.Add(DefaultTakeoverTimeout + time.Second)
	sc.h.cloud.failRoute = errors.New("RequestLimitExceeded")
	if _, err := sc.h.r.Reconcile(sc.h.ctx, request); err == nil {
		t.Fatal("a failed route move was not reported")
	}
	sc.h.cloud.failRoute = nil
	sc.h.now = sc.h.now.Add(time.Second)
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.routes, "rtb-1 0.0.0.0/0 eni-2") {
		t.Fatalf("routes %v; a route that gave up waiting and failed to move waits a whole timeout again", sc.h.cloud.routes)
	}
}

// Third review, 4: a taker whose agent restarts within the restart grace
// is still a taker: the route waits for it (bounded by the takeover
// timeout), rather than giving its flows up at once. One whose container
// is not ready for a moment waits the same way.
func TestReviewTakerRestartingWithinGraceIsWaitedFor(t *testing.T) {
	for name, set := range map[string]func(n *Node){
		"agent restarting":    func(n *Node) { n.Agent, n.AgentGone, n.LastServed = nil, t0.Add(-5*time.Second), "eni-2" },
		"container not ready": func(n *Node) { n.Agent.Ready = false },
	} {
		t.Run(name, func(t *testing.T) {
			slots, nodes := egressCluster()
			sees(nodes, byName(nodes, "gw1").Addr, "w5", "w6")
			slots[0].SecondaryIPs = nil
			slots[1].SecondaryIPs = []string{"10.0.1.201", "10.0.1.202"}
			set(byName(nodes, "gw2"))
			p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
			for _, m := range p.Routes {
				if m.From == "eni-1" {
					t.Fatalf("route moves %v while the taker's agent restarts within its grace", movesOf(p))
				}
			}
			if !p.FollowWaiting["eni-1"] {
				t.Fatal("the route does not wait for the taker")
			}
		})
	}
}

// Third review, 5: an Elastic IP read refused for lack of permission is a
// configuration fault: the controller's readiness says so, with the
// identity it uses, while the slots degrade.
func TestReviewDeniedElasticIPReadFailsReadiness(t *testing.T) {
	sc := newEgressScene(t, "rdenied", v1.StateSyncEnabled)
	for _, id := range []string{"eni-1", "eni-2"} {
		sc.h.cloud.slots[id].EgressUnknown = "describe addresses: UnauthorizedOperation"
		sc.h.cloud.slots[id].EgressDenied = true
	}
	sc.h.reconcile()
	err := sc.h.r.Health.Check(nil)
	if err == nil || !strings.Contains(err.Error(), "UnauthorizedOperation") || !strings.Contains(err.Error(), "system:serviceaccount:") {
		t.Fatalf("readiness %v; want the refused read, with the identity", err)
	}
	if strings.Contains(err.Error(), "describe addresses: describe addresses") {
		t.Fatalf("readiness %q says it twice", err)
	}
	if c := meta.FindStatusCondition(sc.h.pool2(sc.pool).Conditions, v1.ConditionEgressAddressMissing); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("EgressAddressMissing %+v", c)
	}
	// Another failure degrades the slots without failing readiness.
	for _, id := range []string{"eni-1", "eni-2"} {
		sc.h.cloud.slots[id].EgressDenied = false
		sc.h.cloud.slots[id].EgressUnknown = "describe addresses: RequestLimitExceeded"
	}
	sc.h.reconcile()
	if err := sc.h.r.Health.Check(nil); err != nil {
		t.Fatalf("readiness %v for a throttled read", err)
	}
}

// Third review, 6: a slot refused for duplicate tags whose address is on
// the other slot serves from its primary address, its own Elastic IP
// moved there; one whose Elastic IP is the shared one is left alone.
func TestReviewRefusedSlotGetsItsElasticIPOnItsPrimary(t *testing.T) {
	slots, nodes := egressCluster()
	slots[1].PrivateIP = "10.0.1.20"
	slots[1].EgressIP, slots[1].SecondaryIPs = slots[0].EgressIP, nil
	p := runEgress(syncSpec, slots, nodes...)
	if got := associationsOf(p); !slices.Equal(got, []string{"eipalloc-eni-2 10.0.1.20@eni-2"}) {
		t.Fatalf("associations %v; want eni-2's own Elastic IP on its primary address", got)
	}
	slots, nodes = egressCluster()
	slots[1].PrivateIP = "10.0.1.20"
	slots[1].EgressAllocationID = slots[0].EgressAllocationID
	slots[1].EgressIP, slots[1].SecondaryIPs = slots[0].EgressIP, nil
	if p = runEgress(syncSpec, slots, nodes...); len(p.EgressAssociations) != 0 {
		t.Fatalf("associations %v of a shared Elastic IP", associationsOf(p))
	}
}

// Third review, 8: a slot whose address could not be assigned back is
// named once in EgressAddressMissing.
func TestReviewUnassignableAddressNamedOnce(t *testing.T) {
	slots, nodes := egressCluster()
	slots[0].SecondaryIPs, slots[0].PrivateIP = nil, "10.0.1.10"
	p := runEgress(syncSpec, slots, nodes...)
	p.keepUnmoved(map[string]bool{"10.0.1.201": true})
	n := 0
	for _, m := range p.EgressMissing["default"] {
		if strings.HasPrefix(m, "eni-1:") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("eni-1 named %d times: %v", n, p.EgressMissing["default"])
	}
}

// Fourth review, F4: a holder whose node is not ready, or that agents see
// down, may still be up and resync: it stays an ordinary peer, waited for
// (at most stateSyncWait), and is not marked as unable to resync.
func TestReviewNotReadyHolderIsWaitedFor(t *testing.T) {
	slots, nodes := egressCluster()
	byName(nodes, "gw1").Ready = false
	p := runEgress(syncSpec, slots, nodes...)
	p.keepUnmoved(map[string]bool{"10.0.1.201": true})
	raw, err := json.Marshal(p.Agents["agent-gw2"].Gateway.StateSync)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"node":"gw1"`) || strings.Contains(string(raw), `"down"`) {
		t.Fatalf("gw2's peers %s; want gw1 an ordinary peer holding its address", raw)
	}
	// A holder whose node is gone is no peer: there is no one to wait for.
	slots, nodes = egressCluster()
	nodes = slices.DeleteFunc(nodes, func(n Node) bool { return n.Name == "gw1" })
	p = runEgress(syncSpec, slots, nodes...)
	p.keepUnmoved(map[string]bool{"10.0.1.201": true})
	for _, x := range p.Agents["agent-gw2"].Gateway.StateSync.Peers {
		if x.Node == "gw1" {
			t.Fatalf("a holder whose node is gone is a peer: %+v", x)
		}
	}
}

// Untracked security groups: a state sync slot gets its pool's untracked
// group only while its gateway holds it in its gateway namespace, and
// loses it otherwise (its node not ready or seen down, its agent not
// running or not holding it, the slot leaving); a slot of a pool without
// stateSync loses it and is named, not quarantined; a state sync slot in a
// VPC without the group is named.
func TestUntrackedGroupOnlyWhileHeld(t *testing.T) {
	changes := func(p Plan) []string {
		var out []string
		for _, c := range p.UntrackedChanges {
			out = append(out, c.Slot+"="+onOff(c.On))
		}
		slices.Sort(out)
		return out
	}
	// Steady: every slot held and carrying it, nothing changes.
	slots, nodes := egressCluster()
	if p := runEgress(syncSpec, slots, nodes...); len(changes(p)) != 0 || len(p.UntrackedUnheld) != 0 {
		t.Fatalf("changes %v, unheld %v in the steady state", changes(p), p.UntrackedUnheld)
	}
	// Held, without it yet: added.
	slots[0].Untracked = false
	if got := changes(runEgress(syncSpec, slots, nodes...)); !slices.Equal(got, []string{"eni-1=on"}) {
		t.Fatalf("changes %v; want eni-1's group added", got)
	}
	for name, set := range map[string]func(n []Node){
		// Not ready with a public address of its own: nothing keeps it.
		"its node not ready, a public address its own": func(n []Node) { byName(n, "gw1").Ready = false },
		"agents see it down":                           func(n []Node) { sees(n, byName(n, "gw1").Addr, "w5", "w6") },
		"its agent not running":                        func(n []Node) { byName(n, "gw1").Agent.Ready = false },
		"its agent restarting": func(n []Node) {
			g := byName(n, "gw1")
			g.Agent, g.AgentGone, g.LastServed = nil, t0.Add(-time.Second), "eni-1"
		},
		"the gateway does not hold it":  func(n []Node) { byName(n, "gw1").Agent.SlotHeld = "" },
		"the gateway holds another one": func(n []Node) { byName(n, "gw1").Agent.SlotHeld = "eni-9" },
	} {
		t.Run(name, func(t *testing.T) {
			slots, nodes := egressCluster()
			slots[0].FixedPublic = true
			set(nodes)
			p := Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
			if got := changes(p); !slices.Equal(got, []string{"eni-1=off"}) {
				t.Fatalf("changes %v; want eni-1's group taken off at once", got)
			}
			// Counted as exposed until it is off.
			if got := p.UntrackedUnheld; len(got) != 1 || got["default"] != 1 {
				t.Fatalf("unheld %v; want 1 slot of pool default", got)
			}
			slots[0].Untracked = false
			p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
			if got := changes(p); len(got) != 0 {
				t.Fatalf("changes %v; a slot not held must not get the group", got)
			}
			if len(p.UntrackedUnheld) != 0 {
				t.Fatalf("unheld %v once the group is off; want none", p.UntrackedUnheld)
			}
		})
	}
	// A pool without stateSync: taken off, named, not quarantined.
	spec := syncSpec
	spec.StateSync = v1.StateSyncDisabled
	slots, nodes = egressCluster()
	p := runEgress(spec, slots, nodes...)
	if got := changes(p); len(got) != 4 {
		t.Fatalf("changes %v; want every slot's group taken off", got)
	}
	if st := state(t, p, "default", "eni-1"); st.State == v1.SlotQuarantined {
		t.Fatalf("eni-1 quarantined for its untracked group: %q", st.Reason)
	}
	if m := strings.Join(p.EgressMissing["default"], "; "); !strings.Contains(m, "eni-1: it carries the untracked security group") {
		t.Fatalf("missing %q", m)
	}
	// No group in the VPC: named.
	slots, nodes = egressCluster()
	slots[0].Untracked, slots[0].UntrackedGroup = false, ""
	p = runEgress(syncSpec, slots, nodes...)
	if m := strings.Join(p.EgressMissing["default"], "; "); !strings.Contains(m, "eni-1: no untracked security group") || strings.Contains(m, "eni-2:") {
		t.Fatalf("missing %q; want eni-1 named, and only it", m)
	}
	// Carrying another of the cluster's untracked groups (another zone's
	// stack's, whose deletion would wait on it) than its own: held, the
	// other is swapped for its own in one change, never leaving it
	// without one; not held, every one it carries comes off.
	for _, on := range [][]string{{"sg-other"}, {"sg-other", "sg-untracked"}} {
		slots, nodes = egressCluster()
		slots[0].UntrackedOn = on
		p = runEgress(syncSpec, slots, nodes...)
		if len(p.UntrackedChanges) != 1 || !p.UntrackedChanges[0].On || !slices.Equal(p.UntrackedChanges[0].Add, []string{"sg-untracked"}) || !slices.Equal(p.UntrackedChanges[0].Remove, []string{"sg-other"}) {
			t.Fatalf("carrying %v, changes %+v; want sg-other swapped for sg-untracked", on, p.UntrackedChanges)
		}
	}
	slots, nodes = egressCluster()
	slots[0].UntrackedOn = []string{"sg-other", "sg-untracked"}
	slots[0].FixedPublic = true
	byName(nodes, "gw1").Ready = false
	p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
	if len(p.UntrackedChanges) != 1 || !slices.Equal(p.UntrackedChanges[0].Remove, []string{"sg-other", "sg-untracked"}) || p.UntrackedChanges[0].On {
		t.Fatalf("changes %+v; want both of eni-1's untracked groups taken off", p.UntrackedChanges)
	}
	// A group not tagged for the cluster on a slot keeps the controller
	// from writing its groups (its policy): named, so it can be taken off.
	slots, nodes = egressCluster()
	slots[0].ForeignGroups = []string{"sg-added-by-hand"}
	p = runEgress(syncSpec, slots, nodes...)
	if m := strings.Join(p.EgressMissing["default"], "; "); !strings.Contains(m, "eni-1: it carries security groups not tagged") || !strings.Contains(m, "sg-added-by-hand") ||
		!strings.Contains(m, "tag the slot's own group") || !strings.Contains(m, "take any other off the slot") {
		t.Fatalf("missing %q; want eni-1's untagged group named", m)
	}
	// With such a group, every change would fail the policy, every pass:
	// none is planned (not a swap for a held slot, nor taking it off one
	// not held), and the condition says what to fix.
	for name, set := range map[string]func(n []Node){"held": func([]Node) {}, "not held": func(n []Node) { byName(n, "gw1").Ready = false }} {
		slots, nodes = egressCluster()
		slots[0].UntrackedOn, slots[0].ForeignGroups = []string{"sg-other"}, []string{"sg-added-by-hand"}
		set(nodes)
		p = Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
		if slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == "eni-1" }) {
			t.Fatalf("%s: changes %+v; a change that cannot pass the policy was planned", name, p.UntrackedChanges)
		}
		if m := strings.Join(p.EgressMissing["default"], "; "); !strings.Contains(m, "eni-1: it carries security groups not tagged") {
			t.Fatalf("%s: missing %q", name, m)
		}
		// Not held and its group cannot come off: counted, so the exposure
		// shows while the condition waits for someone.
		if want := map[bool]int{true: 1, false: 0}[name == "not held"]; p.UntrackedUnheld["default"] != want {
			t.Fatalf("%s: unheld %v; want %d for pool default", name, p.UntrackedUnheld, want)
		}
	}
	// A pool without state sync: the same advice when the slot carries the
	// untracked group (it must come off); none when it does not, as its
	// own group may be untagged and it needs no change.
	spec = syncSpec
	spec.StateSync = v1.StateSyncDisabled
	slots, nodes = egressCluster()
	slots[0].ForeignGroups = []string{"sg-added-by-hand"}
	slots[1].ForeignGroups, slots[1].Untracked, slots[1].UntrackedOn = []string{"sg-slot"}, false, nil
	p = runEgress(spec, slots, nodes...)
	m := strings.Join(p.EgressMissing["default"], "; ")
	if !strings.Contains(m, "eni-1: it carries security groups not tagged") || !strings.Contains(m, "tag the slot's own group") {
		t.Fatalf("missing %q; want eni-1's untagged group named, with the advice", m)
	}
	if strings.Contains(m, "eni-1: it carries the untracked security group") {
		t.Fatalf("missing %q; eni-1's group cannot come off, so it is not said to be taken off", m)
	}
	if strings.Contains(m, "eni-2: it carries security groups not tagged") {
		t.Fatalf("missing %q; eni-2 carries no untracked group and needs no change", m)
	}
}

// Every slot's status carries its MAC, for the agents' host namespace
// guard.
func TestSlotStatusCarriesItsMAC(t *testing.T) {
	slots, nodes := egressCluster()
	p := runEgress(syncSpec, slots, nodes...)
	for _, st := range p.Pools["default"] {
		if st.MAC == "" {
			t.Fatalf("slot %s's status has no MAC", st.ID)
		}
	}
	if got := state(t, p, "default", "eni-1").MAC; got != slots[0].MAC {
		t.Fatalf("eni-1's MAC %q, want %q", got, slots[0].MAC)
	}
}

// The reconciler gives a held state sync slot its untracked group, takes it
// off before the slot is detached when its node fails, and still detaches
// it when taking it off fails (retried later, with a Warning).
func TestReconcilerUntrackedGroupFollowsTheHold(t *testing.T) {
	sc := newEgressScene(t, "runtracked", v1.StateSyncEnabled)
	for _, id := range []string{"eni-1", "eni-2"} {
		sc.h.cloud.slots[id].UntrackedGroup = "sg-untracked"
	}
	sc.h.cloud.ops = nil
	sc.h.reconcile()
	if slices.ContainsFunc(sc.h.cloud.ops, func(o string) bool { return strings.HasPrefix(o, "untracked") }) {
		t.Fatalf("ops %v; a slot whose gateway does not say it holds it got the group", sc.h.cloud.ops)
	}
	// A claim older than the agent's container (made before the node
	// rebooted, say) is not believed.
	boot := time.Now().Truncate(time.Second)
	for _, id := range []string{"eni-1", "eni-2"} {
		sc.started(id, boot)
		sc.condition(id, corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: id, LastTransitionTime: metav1.NewTime(boot.Add(-time.Minute))})
	}
	sc.h.reconcile()
	if slices.ContainsFunc(sc.h.cloud.ops, func(o string) bool { return strings.HasPrefix(o, "untracked") }) {
		t.Fatalf("ops %v; a claim from before the agent started gave a slot the group", sc.h.cloud.ops)
	}
	for _, id := range []string{"eni-1", "eni-2"} {
		sc.condition(id, corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: id, LastTransitionTime: metav1.NewTime(boot)})
	}
	sc.h.reconcile()
	for _, id := range []string{"eni-1", "eni-2"} {
		if !sc.h.cloud.slots[id].Untracked {
			t.Fatalf("held slot %s has no untracked group: ops %v", id, sc.h.cloud.ops)
		}
	}
	// The agent restarts (its container starts again) with its claim
	// left from before: the group comes off.
	sc.h.cloud.ops = nil
	sc.started("eni-2", boot.Add(time.Minute))
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.ops, "untracked eni-2 off") {
		t.Fatalf("ops %v; a claim older than the agent's restart kept the group on", sc.h.cloud.ops)
	}
	sc.condition("eni-2", corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: "eni-2", LastTransitionTime: metav1.NewTime(boot.Add(time.Minute))})
	sc.h.reconcile()
	if !sc.h.cloud.slots["eni-2"].Untracked {
		t.Fatalf("eni-2, held again since its restart, has no group: ops %v", sc.h.cloud.ops)
	}
	// eni-1's node goes not ready: its egress address moves to eni-2, so
	// nothing public is left on it, and it keeps the group while the cloud
	// detaches it (deadSlotUnreachable).
	sc.h.cloud.ops = nil
	n := &corev1.Node{}
	if err := k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.nodeOf["eni-1"]}, n); err != nil {
		t.Fatal(err)
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
	if err := k8s.Status().Update(sc.h.ctx, n); err != nil {
		t.Fatal(err)
	}
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.ops, "detach eni-1") || slices.Contains(sc.h.cloud.ops, "untracked eni-1 off") {
		t.Fatalf("ops %v; want eni-1 detached with its group kept on", sc.h.cloud.ops)
	}
	// Once the cloud has let it go, the group comes off, before it is
	// attached anywhere.
	sc.h.cloud.ops = nil
	sc.h.reconcile()
	if sc.h.cloud.slots["eni-1"].Untracked {
		t.Fatalf("ops %v; eni-1, detached, still carries the group", sc.h.cloud.ops)
	}
	if !sc.h.cloud.slots["eni-2"].Untracked {
		t.Fatal("the still-held eni-2 lost its group")
	}
	// Taking it off fails: the detach goes on all the same. (eni-2 has a
	// public address no move takes off, so it is not kept.)
	sc.h.cloud.slots["eni-2"].Instance, sc.h.cloud.slots["eni-2"].InstanceInCluster = "i-"+sc.nodeOf["eni-2"], true
	sc.h.cloud.slots["eni-2"].FixedPublic = true
	n2 := &corev1.Node{}
	if err := k8s.Get(sc.h.ctx, client.ObjectKey{Name: sc.nodeOf["eni-2"]}, n2); err != nil {
		t.Fatal(err)
	}
	n2.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
	if err := k8s.Status().Update(sc.h.ctx, n2); err != nil {
		t.Fatal(err)
	}
	sc.h.cloud.ops = nil
	sc.h.cloud.failUntracked = errors.New("RequestLimitExceeded")
	rec := events.NewFakeRecorder(1000)
	sc.h.r.Recorder = rec
	// Not the pass's error: that would put the pass on controller-runtime's
	// backoff instead of its own requeues. A Warning, and a retry soon.
	if res, err := sc.h.r.Reconcile(sc.h.ctx, request); err != nil || res.RequeueAfter <= 0 || res.RequeueAfter > untrackedRetry {
		t.Fatalf("a failed removal: %v, requeue %v; want no error and a retry within %v", err, res.RequeueAfter, untrackedRetry)
	}
	if drainEvents(rec, "UntrackedGroupFailed") == 0 {
		t.Fatal("no UntrackedGroupFailed Warning")
	}
	if !slices.Contains(sc.h.cloud.ops, "detach eni-2") {
		t.Fatalf("ops %v; a failed removal held up the detach", sc.h.cloud.ops)
	}
	sc.h.cloud.failUntracked = nil
	sc.h.reconcile()
	if sc.h.cloud.slots["eni-2"].Untracked {
		t.Fatal("the failed removal was not retried")
	}
}

// A slot that still carries the untracked group is attached nowhere: the
// planner leaves it Pending until the group is off, and gives the node to
// the next free slot of its zone meanwhile, so a slot whose group cannot
// come off never starves a clean one.
func TestReconcilerAttachesNoSlotCarryingTheUntrackedGroup(t *testing.T) {
	sc := newEgressScene(t, "rattach", v1.StateSyncEnabled)
	s := sc.h.cloud.slots["eni-1"]
	s.Instance, s.InstanceInCluster = "", false
	s.UntrackedOn, s.Untracked = []string{"sg-old", "sg-untracked"}, true
	sc.h.cloud.slots["eni-3"] = &cloud.Slot{
		ID: "eni-3", Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113.3", MAC: "02:00:00:00:00:03", PrivateIP: "10.0.0.7", SubnetCIDR: "10.0.0.0/24",
		EgressIP: "10.0.0.71", EgressAllocationID: "eipalloc-eni-3", SecondaryIPs: []string{"10.0.0.71"}, Tags: map[string]string{}, UntrackedGroup: "sg-untracked",
	}
	sc.h.cloud.ops = nil
	sc.h.cloud.failUntracked = errors.New("UnauthorizedOperation")
	for range 3 {
		if _, err := sc.h.r.Reconcile(sc.h.ctx, request); err != nil {
			t.Fatalf("a failing removal failed the pass: %v", err)
		}
	}
	if slices.Contains(sc.h.cloud.ops, "attach eni-1") {
		t.Fatalf("ops %v; eni-1 was attached carrying the untracked group", sc.h.cloud.ops)
	}
	if !slices.Contains(sc.h.cloud.ops, "attach eni-3") {
		t.Fatalf("ops %v; the clean eni-3 was not attached while eni-1 waits", sc.h.cloud.ops)
	}
	st := sc.slotStatus("eni-1")
	if st.State != v1.SlotPending || !strings.Contains(st.Reason, "untracked security group (sg-old, sg-untracked) to come off") {
		t.Fatalf("eni-1's status %s: %q", st.State, st.Reason)
	}
	// The removal works again: off first, then eni-1 can be attached.
	sc.h.cloud.failUntracked = nil
	sc.h.cloud.ops = nil
	sc.h.reconcile()
	sc.h.reconcile()
	if !slices.Contains(sc.h.cloud.ops, "untracked eni-1 off") || len(sc.h.cloud.slots["eni-1"].UntrackedOn) != 0 {
		t.Fatalf("ops %v; eni-1 still carries %v", sc.h.cloud.ops, sc.h.cloud.slots["eni-1"].UntrackedOn)
	}
	if off, att := slices.Index(sc.h.cloud.ops, "untracked eni-1 off"), slices.Index(sc.h.cloud.ops, "attach eni-1"); att >= 0 && att < off {
		t.Fatalf("ops %v; eni-1 attached before its group came off", sc.h.cloud.ops)
	}
}

// A slot whose untracked group cannot come off does not make the pass
// fail, which would put it on controller-runtime's backoff in place of the
// plan's own requeues: a dead gateway's routes, waiting for the taker to
// hold its address, are still looked at again within a second.
func TestStuckUntrackedGroupKeepsThePlansRequeue(t *testing.T) {
	sc := newEgressScene(t, "rstuck", v1.StateSyncEnabled)
	s := sc.h.cloud.slots["eni-1"]
	s.UntrackedOn, s.Untracked = []string{"sg-untracked"}, true
	sc.h.cloud.failUntracked = errors.New("UnauthorizedOperation")
	sc.kill()
	sc.h.cloud.ops = nil
	rec := events.NewFakeRecorder(1000)
	sc.h.r.Recorder = rec
	res, err := sc.h.r.Reconcile(sc.h.ctx, request)
	if err != nil {
		t.Fatalf("a stuck untracked group failed the pass: %v", err)
	}
	if drainEvents(rec, "UntrackedGroupFailed") == 0 {
		t.Fatal("eni-1's group removal was not tried, or failed without a Warning")
	}
	if !slices.Contains(sc.h.cloud.ops, "move 10.0.0.51 eni-2") {
		t.Fatalf("ops %v; want eni-1's egress address moved to eni-2", sc.h.cloud.ops)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > time.Second {
		t.Fatalf("requeue %v; want the plan's, within a second, while the route waits for the taker", res.RequeueAfter)
	}
}

// A held slot whose untracked group cannot be added is remembered, so its
// egress address stops waiting for the group (Input.UntrackedFailed), and
// forgotten once the group is on.
func TestReconcilerRemembersAFailedUntrackedAdd(t *testing.T) {
	sc := newEgressScene(t, "rfailadd", v1.StateSyncEnabled)
	sc.h.cloud.slots["eni-1"].UntrackedGroup = "sg-untracked"
	boot := time.Now().Truncate(time.Second)
	sc.started("eni-1", boot)
	sc.condition("eni-1", corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: "eni-1", LastTransitionTime: metav1.NewTime(boot)})
	sc.h.cloud.failUntracked = errors.New("SecurityGroupsPerInterfaceLimitExceeded")
	sc.h.reconcile()
	if _, ok := sc.h.r.untrackedFailed["eni-1"]; !ok {
		t.Fatalf("failed additions %v; want eni-1's remembered", sc.h.r.untrackedFailed)
	}
	sc.h.cloud.failUntracked = nil
	sc.h.reconcile() // the group goes on
	sc.h.reconcile() // read back carrying it
	if !sc.h.cloud.slots["eni-1"].Untracked {
		t.Fatalf("eni-1 has no group: ops %v", sc.h.cloud.ops)
	}
	if _, ok := sc.h.r.untrackedFailed["eni-1"]; ok {
		t.Fatalf("failed additions %v; want eni-1 forgotten once it carries the group", sc.h.r.untrackedFailed)
	}
}

// A dead node's slot keeps its untracked group while the cloud detaches
// it, but only once nothing of it is left for the internet to reach: its
// egress address moves off this pass, and it has no public address of its
// own. Taking it off at once cost a taken-over TCP connection 26 to 28
// seconds on EKS, until the detach finished.
func TestDeadSlotKeepsUntrackedGroupUntilDetached(t *testing.T) {
	compute := func(slots []cloud.Slot, nodes []Node) Plan {
		return Compute(Input{Pools: pool(syncSpec), Slots: slots, Nodes: nodes, Now: t0, AgentGrace: time.Minute})
	}
	removes := func(p Plan, slot string) bool {
		return slices.ContainsFunc(p.UntrackedChanges, func(c UntrackedChange) bool { return c.Slot == slot && !c.On })
	}
	moves := func(p Plan, slot string) []string {
		var ips []string
		for _, m := range p.EgressMoves {
			if m.From == slot {
				ips = append(ips, m.IP)
			}
		}
		return ips
	}

	// Its node not ready: its egress address moves to a stand-in, it is
	// detached, and the group stays, uncounted.
	slots, nodes := egressCluster()
	byName(nodes, "gw1").Ready = false
	p := compute(slots, nodes)
	if len(moves(p, "eni-1")) == 0 {
		t.Fatalf("moves %+v; want eni-1's egress address moved off", p.EgressMoves)
	}
	if !slices.ContainsFunc(p.Detaches, func(d Detach) bool { return d.Slot == "eni-1" }) {
		t.Fatalf("detaches %+v; want eni-1 detached", p.Detaches)
	}
	if removes(p, "eni-1") || p.UntrackedUnheld["default"] != 0 {
		t.Fatalf("changes %+v, unheld %v; want eni-1's group kept, not counted", p.UntrackedChanges, p.UntrackedUnheld)
	}

	// The move fails: an address stayed on it, so the group comes off in
	// the same pass, counted.
	p.keepUnmoved(map[string]bool{moves(p, "eni-1")[0]: true})
	if !removes(p, "eni-1") || p.UntrackedUnheld["default"] != 1 {
		t.Fatalf("changes %+v, unheld %v; want eni-1's group off once its address stayed", p.UntrackedChanges, p.UntrackedUnheld)
	}

	// Detaching, its addresses already gone: kept.
	slots, nodes = egressCluster()
	byName(nodes, "gw1").Ready = false
	slots[0].Detaching, slots[0].SecondaryIPs = true, nil
	if p := compute(slots, nodes); removes(p, "eni-1") {
		t.Fatalf("changes %+v; want the detaching eni-1's group kept", p.UntrackedChanges)
	}

	// Its instance's node is gone (terminated, the Node deleted): kept.
	slots, nodes = egressCluster()
	nodes = slices.DeleteFunc(nodes, func(n Node) bool { return n.Name == "gw1" })
	slots[0].Detaching, slots[0].SecondaryIPs = true, nil
	if p := compute(slots, nodes); removes(p, "eni-1") {
		t.Fatalf("changes %+v; want the group kept on a slot whose node is gone", p.UntrackedChanges)
	}

	for name, set := range map[string]func(s []cloud.Slot, n []Node){
		"a public address of its own":   func(s []cloud.Slot, _ []Node) { s[0].FixedPublic = true },
		"an address that does not move": func(s []cloud.Slot, _ []Node) { s[0].SecondaryIPs = append(s[0].SecondaryIPs, "10.0.0.99") },
		"its node ready, gateway seen down": func(_ []cloud.Slot, n []Node) {
			byName(n, "gw1").Ready = true
			sees(n, byName(n, "gw1").Addr, "w5", "w6")
		},
		"detached already": func(s []cloud.Slot, _ []Node) { s[0].Instance, s[0].Detaching, s[0].SecondaryIPs = "", false, nil },
		"attached to an instance outside the cluster": func(s []cloud.Slot, _ []Node) {
			s[0].Instance, s[0].InstanceInCluster, s[0].Detaching, s[0].SecondaryIPs = "i-elsewhere", false, true, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			slots, nodes := egressCluster()
			byName(nodes, "gw1").Ready = false
			set(slots, nodes)
			if p := compute(slots, nodes); !removes(p, "eni-1") {
				t.Fatalf("changes %+v; want eni-1's group taken off", p.UntrackedChanges)
			}
		})
	}
}
