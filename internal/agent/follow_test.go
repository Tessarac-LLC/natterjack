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
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// The state sync world: zone a's gateways a1 and a2 serve their own egress
// addresses e1 and e2 and are each other's state sync peers; a3 is a zone-a
// node that may take a slot; src steers.
const (
	e1 = "10.0.100.30"
	e2 = "10.0.100.32"
)

var (
	a1, a2, a3 = ip("10.0.1.10"), ip("10.0.1.11"), ip("10.0.1.12")
	t0         = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
)

// syncGateway is a gateway of pool on node whose slot's own egress address
// is own, holding held: its assignment says so (the controller), and its
// agent says it holds them under that assignment and serves when it holds
// own.
func syncGateway(t *testing.T, pool, nodeName, own string, held []string, peers ...string) corev1.Pod {
	t.Helper()
	g := v1.Gateway{Pool: pool, SlotID: "eni-" + nodeName, EgressIP: own, EgressIPs: held, StateSync: &v1.GatewayStateSync{Peers: []v1.StateSyncPeer{}}}
	for _, p := range peers {
		g.StateSync.Peers = append(g.StateSync.Peers, v1.StateSyncPeer{Node: p, Address: "10.0.1.99", EgressIPs: []string{}})
	}
	raw := gatewayAnnotation(t, g)
	ready := corev1.ConditionFalse
	if slices.Contains(held, own) {
		ready = corev1.ConditionTrue
	}
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "agent-" + nodeName,
			Labels:      map[string]string{v1.LabelGateway: "true", v1.LabelPool: pool},
			Annotations: map[string]string{v1.AnnotationGateway: raw},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			{Type: v1.ConditionGatewayReady, Status: ready, Message: v1.GatewayReadyMessage(g.SlotID)},
			{Type: v1.ConditionEgressHeld, Status: corev1.ConditionTrue, Reason: v1.EgressHeldReason(raw), Message: strings.Join(held, ",")},
		}},
	}
}

// withHeld replaces what p's agent says it holds, under the assignment it
// carries.
func withHeld(p corev1.Pod, held ...string) corev1.Pod {
	p = *p.DeepCopy()
	for i, c := range p.Status.Conditions {
		if c.Type == v1.ConditionEgressHeld {
			p.Status.Conditions[i].Message = strings.Join(held, ",")
		}
	}
	return p
}

func syncPool(name string, sync bool) v1.EgressPool {
	p := v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if sync {
		p.Spec.StateSync = v1.StateSyncEnabled
	}
	return p
}

// syncWorld is a1 and a2 serving their own addresses, each the other's peer.
func syncWorld(t *testing.T) *Snapshot {
	t.Helper()
	nodes := []corev1.Node{
		node("a1", "zone-a", a1.String()), node("a2", "zone-a", a2.String()), node("a3", "zone-a", a3.String()),
		node("b1", "zone-b", "10.0.2.10"), node("src", "zone-a", "10.0.1.50"),
	}
	s := &Snapshot{
		Node: &nodes[4], Nodes: nodes, Excluded: DefaultExcluded, Now: t0,
		Pools: []v1.EgressPool{syncPool("web", true)},
		Gateways: []corev1.Pod{
			syncGateway(t, "web", "a1", e1, []string{e1}, "a2"),
			syncGateway(t, "web", "a2", e2, []string{e2}, "a1"),
		},
	}
	return s
}

// pass computes s with marks, then carries the remembered gateways into s
// for the next pass, as the agent does.
func pass(t *testing.T, s *Snapshot, m *Marks) Desired {
	t.Helper()
	d, problems := Compute(s, m)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	s.Follows = d.Follows
	return d
}

func markOf(t *testing.T, d Desired, addr netip.Addr) uint32 {
	t.Helper()
	for m, a := range d.Gateways {
		if a == addr {
			return m
		}
	}
	t.Fatalf("%v has no mark: %v", addr, d.Gateways)
	return 0
}

func dropGateway(s *Snapshot, nodeName string) {
	s.Gateways = slices.DeleteFunc(slices.Clone(s.Gateways), func(p corev1.Pod) bool { return p.Spec.NodeName == nodeName })
}

func setGateway(s *Snapshot, p corev1.Pod) {
	dropGateway(s, p.Spec.NodeName)
	s.Gateways = append(s.Gateways, p)
}

// Before this design a dead gateway's flows were flushed at once, with
// state sync too: its mark joined Failed. With a takeover possible they
// wait for it instead, and new flows leave it at once.
func TestSteeredFlowsOfADeadGatewayAreNotFlushedWhileATakeoverIsPossible(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	before, _ := Compute(s, m)
	s.Follows = before.Follows
	s.Down = map[netip.Addr]bool{a1: true}
	d, problems := Compute(s, m)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, mk := range d.Failed {
		if d.Gateways[mk] == a1 {
			t.Fatalf("the dead gateway's mark %#x is flushed (Failed %v): its steered flows end though a peer can take its address over", mk, d.Failed)
		}
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{a2}) {
		t.Fatalf("ring %v: new flows must leave the dead gateway at once", got)
	}
}

func TestFollowRemembersOnlyServingStateSyncGateways(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	want := map[netip.Addr]Follow{
		a1: {Pool: "web", Slot: "eni-a1", Egress: ip(e1), Peers: true},
		a2: {Pool: "web", Slot: "eni-a2", Egress: ip(e2), Peers: true},
	}
	if !equalFollows(d.Follows, want) {
		t.Fatalf("remembered %+v, want %+v", d.Follows, want)
	}
	if len(d.Armed) != 0 || len(d.Redirects) != 0 || len(d.Ghosts) != 0 || d.FollowNext != 0 {
		t.Fatalf("nothing is armed while every gateway serves: %+v", d)
	}

	// Not remembered: a pool without state sync, a draining gateway, one
	// whose own address is away, and one without an egress address.
	for name, change := range map[string]func(s *Snapshot){
		"no state sync": func(s *Snapshot) { s.Pools = []v1.EgressPool{syncPool("web", false)} },
		"draining": func(s *Snapshot) {
			for i := range s.Gateways {
				s.Gateways[i].Annotations[v1.AnnotationDrainStarted] = "2026-12-14T00:00:00Z"
			}
		},
		"egress away": func(s *Snapshot) {
			s.Gateways = []corev1.Pod{syncGateway(t, "web", "a1", e1, nil, "a2"), syncGateway(t, "web", "a2", e2, nil, "a1")}
		},
		"no egress address": func(s *Snapshot) {
			s.Gateways = []corev1.Pod{syncGateway(t, "web", "a1", "", nil, "a2"), syncGateway(t, "web", "a2", "", nil, "a1")}
		},
	} {
		s := syncWorld(t)
		change(s)
		d := pass(t, s, mustMarks(t))
		if len(d.Follows) != 0 {
			t.Errorf("%s: remembered %+v", name, d.Follows)
		}
	}
}

func equalFollows(got, want map[netip.Addr]Follow) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// The whole life of a takeover, as one source node sees it: a1 dies, waits
// for a taker, follows a2 once a2 holds e1, survives a1's pod going, waits
// again while e1 goes home to a3, then follows a3.
func TestFollowTakeoverAndComingHome(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)

	// a1 dies: armed, waiting, its own table kept.
	s.Down = map[netip.Addr]bool{a1: true}
	s.Now = t0.Add(time.Second)
	d = pass(t, s, m)
	if !slices.Equal(d.Armed, []uint32{m1}) || len(d.Redirects) != 0 || slices.Contains(d.Failed, m1) {
		t.Fatalf("armed %v redirects %v failed %v: a1's mark must wait", d.Armed, d.Redirects, d.Failed)
	}
	if d.FollowNext != DefaultFollowWait {
		t.Fatalf("next %v, want the whole wait", d.FollowNext)
	}

	// The controller names a2 the taker; a2 has not said it holds e1.
	setGateway(s, withHeld(syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"), e2))
	s.Now = t0.Add(2 * time.Second)
	d = pass(t, s, m)
	if len(d.Redirects) != 0 {
		t.Fatalf("redirects %v before the taker said it committed", d.Redirects)
	}
	// It says so: a1's flows follow e1 to a2.
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	s.Now = t0.Add(3 * time.Second)
	d = pass(t, s, m)
	if d.Redirects[m1] != m2 || len(d.Redirects) != 1 || d.FollowNext != 0 {
		t.Fatalf("redirects %v next %v; want a1's mark %#x to a2's %#x", d.Redirects, d.FollowNext, m1, m2)
	}

	// The controller unassigns a1's dead node: a ghost keeps its mark and
	// the redirect, is not probed, and new flows never take it.
	dropGateway(s, "a1")
	s.Now = t0.Add(4 * time.Second)
	d = pass(t, s, m)
	if markOf(t, d, a1) != m1 || d.Redirects[m1] != m2 || !slices.Equal(d.Ghosts, []uint32{m1}) || slices.Contains(d.Failed, m1) {
		t.Fatalf("gateways %v redirects %v ghosts %v failed %v", d.Gateways, d.Redirects, d.Ghosts, d.Failed)
	}
	if slices.Contains(ringGateways(d), a1) {
		t.Fatal("a ghost in the ring")
	}

	// The slot comes back on a3, waiting for e1 (EgressAway); then the
	// controller moves e1 home: a2 no longer holds it, a3 not yet.
	setGateway(s, syncGateway(t, "web", "a3", e1, nil, "a2"))
	s.Now = t0.Add(30 * time.Second)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v: a1's flows stay on a2 while it holds e1", d.Redirects)
	}
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e2}, "a3"))
	setGateway(s, withHeld(syncGateway(t, "web", "a3", e1, []string{e1}, "a2")))
	s.Now = t0.Add(31 * time.Second)
	d = pass(t, s, m)
	if d.Redirects[m1] != m2 || !slices.Equal(d.Armed, []uint32{m1}) || d.FollowNext != DefaultHandoverWait {
		t.Fatalf("redirects %v armed %v next %v: between holders a1's flows stay with a2", d.Redirects, d.Armed, d.FollowNext)
	}
	// a3 commits a2's flows of e1 and says it holds it.
	setGateway(s, syncGateway(t, "web", "a3", e1, []string{e1}, "a2"))
	s.Now = t0.Add(32 * time.Second)
	d = pass(t, s, m)
	m3 := markOf(t, d, a3)
	if d.Redirects[m1] != m3 || m3 == m1 {
		t.Fatalf("redirects %v: a1's flows follow e1 home to a3 (%#x)", d.Redirects, m3)
	}
	if markOf(t, d, a1) != m1 || markOf(t, d, a2) != m2 {
		t.Fatal("marks moved")
	}

	// The node has no flow left with a1's mark: the ghost goes.
	s.Idle = map[netip.Addr]bool{a1: true}
	s.Now = t0.Add(60 * time.Second)
	d = pass(t, s, m)
	if _, ok := d.Follows[a1]; ok || len(d.Ghosts) != 0 || len(d.Redirects) != 0 {
		t.Fatalf("follows %+v ghosts %v redirects %v: an idle ghost must go", d.Follows, d.Ghosts, d.Redirects)
	}
	for mk := range d.Gateways {
		if mk == m1 {
			t.Fatal("an idle ghost keeps its mark")
		}
	}
}

// The wait ends: the mark is flushed as without state sync, and a ghost
// gives its mark up.
func TestFollowWaitEnds(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.FollowWait = 10 * time.Second
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	s.Now = t0.Add(9 * time.Second)
	if d = pass(t, s, m); d.FollowNext != time.Second || slices.Contains(d.Failed, m1) {
		t.Fatalf("next %v failed %v", d.FollowNext, d.Failed)
	}
	s.Now = t0.Add(10 * time.Second)
	d = pass(t, s, m)
	if !slices.Contains(d.Failed, m1) || len(d.Armed) != 0 || !slices.Equal(d.Expired, []netip.Addr{a1}) {
		t.Fatalf("failed %v armed %v expired %v: the wait is over", d.Failed, d.Armed, d.Expired)
	}
	if _, ok := d.Follows[a1]; ok {
		t.Fatal("an expired gateway is still remembered")
	}

	// A ghost that waited out: its mark is released.
	s = syncWorld(t)
	s.FollowWait = 10 * time.Second
	m = mustMarks(t)
	d = pass(t, s, m)
	m1 = markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	dropGateway(s, "a1")
	s.Now = t0.Add(5 * time.Second)
	if d = pass(t, s, m); markOf(t, d, a1) != m1 {
		t.Fatal("ghost lost its mark early")
	}
	s.Now = t0.Add(11 * time.Second)
	d = pass(t, s, m)
	if _, ok := d.Gateways[m1]; ok || len(d.Ghosts) != 0 {
		t.Fatalf("gateways %v ghosts %v: the expired ghost keeps its mark", d.Gateways, d.Ghosts)
	}
}

// A probe blip: a1 seen down, then up holding e1. Nothing was flushed, and
// the mark is disarmed.
func TestFollowProbeBlip(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	d = pass(t, s, m)
	if slices.Contains(d.Failed, m1) {
		t.Fatal("flushed on a blip")
	}
	s.Down = nil
	d = pass(t, s, m)
	if len(d.Armed) != 0 || len(d.Redirects) != 0 || d.Follows[a1].Armed {
		t.Fatalf("armed %v follows %+v: a1 holds e1 again", d.Armed, d.Follows)
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{a1, a2}) {
		t.Fatalf("ring %v", got)
	}
}

// The same node comes back (a reboot): its flows wait while its address is
// away, follow the stand-in, and go back to it only once it holds the
// address again, not as soon as it answers probes.
func TestFollowSameNodeBack(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	d = pass(t, s, m)
	if d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	// a1 is back, answering probes, its address still on a2.
	s.Down = nil
	setGateway(s, syncGateway(t, "web", "a1", e1, nil, "a2"))
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v: a1's flows go back only with e1", d.Redirects)
	}
	// e1 home: a1 holds it.
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e2}, "a1"))
	setGateway(s, syncGateway(t, "web", "a1", e1, []string{e1}, "a2"))
	d = pass(t, s, m)
	if len(d.Redirects) != 0 || len(d.Armed) != 0 || markOf(t, d, a1) != m1 {
		t.Fatalf("redirects %v armed %v", d.Redirects, d.Armed)
	}
}

// Only the controller's assignment and the holder's own claim, under that
// assignment, in the dead gateway's pool, make a holder; and only one this
// node does not see down, with a tunnel this node can use.
func TestFollowHolderMustBeAssignedAndClaimAndBeInThePool(t *testing.T) {
	type tc struct {
		name   string
		holder func(t *testing.T) corev1.Pod
		pools  []v1.EgressPool
		down   bool
	}
	claimOld := func(t *testing.T) corev1.Pod {
		p := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")
		for i, c := range p.Status.Conditions {
			if c.Type == v1.ConditionEgressHeld {
				p.Status.Conditions[i].Reason = v1.EgressHeldReason(`{"pool":"web","slotID":"eni-a2"}`)
			}
		}
		return p
	}
	for _, c := range []tc{
		{name: "claim without the assignment", holder: func(t *testing.T) corev1.Pod {
			return withHeld(syncGateway(t, "web", "a2", e2, []string{e2}, "a1"), e1, e2)
		}},
		{name: "assignment without the claim", holder: func(t *testing.T) corev1.Pod {
			return withHeld(syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"), e2)
		}},
		{name: "a claim of an older assignment", holder: claimOld},
		{name: "another pool", holder: func(t *testing.T) corev1.Pod {
			return syncGateway(t, "other", "a2", e2, []string{e1, e2}, "a1")
		}, pools: []v1.EgressPool{syncPool("web", true), syncPool("other", true)}},
		{name: "seen down", holder: func(t *testing.T) corev1.Pod {
			return syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")
		}, down: true},
		{name: "deleting", holder: func(t *testing.T) corev1.Pod {
			p := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")
			p.DeletionTimestamp = &metav1.Time{Time: t0}
			return p
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := mustMarks(t)
			s := syncWorld(t)
			if c.pools != nil {
				s.Pools = c.pools
			}
			pass(t, s, m)
			s.Down = map[netip.Addr]bool{a1: true, a2: c.down}
			pass(t, s, m)
			setGateway(s, c.holder(t))
			d := pass(t, s, m)
			if len(d.Redirects) != 0 || !slices.Contains(d.Armed, markOf(t, d, a1)) {
				t.Fatalf("redirects %v armed %v: not a holder", d.Redirects, d.Armed)
			}
		})
	}
}

// An encrypted pool's holder is one only once this node has its key.
func TestFollowEncryptedHolderNeedsItsKey(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	enc := func(p corev1.Pod) corev1.Pod {
		var g v1.Gateway
		_ = json.Unmarshal([]byte(p.Annotations[v1.AnnotationGateway]), &g)
		g.Tunnel = v1.TunnelWireGuard
		raw := gatewayAnnotation(t, g)
		p.Annotations[v1.AnnotationGateway] = raw
		for i, c := range p.Status.Conditions {
			if c.Type == v1.ConditionEgressHeld {
				p.Status.Conditions[i].Reason = v1.EgressHeldReason(raw)
			}
		}
		return p
	}
	key := "uFAgNaJDlwtuhnXaZhC80ZTdR+UB5tcf63nIfJcKC2k="
	s.Gateways = []corev1.Pod{withKey(enc(s.Gateways[0]), key), withKey(enc(s.Gateways[1]), key)}
	s.Agents = slices.Clone(s.Gateways)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	holder := enc(syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	setGateway(s, holder)
	s.Agents = []corev1.Pod{s.Gateways[0]}
	if d = pass(t, s, m); len(d.Redirects) != 0 {
		t.Fatalf("redirects %v to a gateway without a key", d.Redirects)
	}
	setGateway(s, withKey(holder, key))
	s.Agents = slices.Clone(s.Gateways)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
}

// A holder whose agent restarts is held (Hold) by a stand-in pod with no
// egress addresses: it stays the holder. One whose assignment no longer
// names the address does not.
func TestFollowHolderThroughItsAgentRestart(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	pass(t, s, m)
	held := gatewayPod("a2", true) // the hold's stand-in: no egress addresses
	setGateway(s, held)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v through the holder's restart", d.Redirects)
	}
	// The controller takes the address off a2 and no gateway claims it
	// yet: a2 carries the flows it tracks for the handover wait, no longer.
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e2}, "a1"))
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v: the holder of the last pass is kept while the address moves", d.Redirects)
	}
	s.Now = t0.Add(DefaultHandoverWait)
	if d = pass(t, s, m); len(d.Redirects) != 0 {
		t.Fatalf("redirects %v to a gateway assigned without the address past the handover wait", d.Redirects)
	}
}

// A holder that dies hands its addresses to one taker; each armed mark
// finds its own address's new holder.
func TestFollowDoubleFailure(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.Gateways = append(s.Gateways, syncGateway(t, "web", "a3", "10.0.100.34", []string{"10.0.100.34"}, "a1", "a2"))
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1", "a3"))
	pass(t, s, m)
	s.Down = map[netip.Addr]bool{a1: true, a2: true}
	d = pass(t, s, m)
	if len(d.Redirects) != 0 || !slices.Equal(d.Armed, sorted(m1, m2)) {
		t.Fatalf("redirects %v armed %v", d.Redirects, d.Armed)
	}
	setGateway(s, syncGateway(t, "web", "a3", "10.0.100.34", []string{e1, e2, "10.0.100.34"}, "a1", "a2"))
	d = pass(t, s, m)
	m3 := markOf(t, d, a3)
	if d.Redirects[m1] != m3 || d.Redirects[m2] != m3 {
		t.Fatalf("redirects %v: both follow their addresses to a3 (%#x)", d.Redirects, m3)
	}
}

func sorted(m ...uint32) []uint32 { slices.Sort(m); return m }

// Nothing changes without a possible takeover: a pool without state sync,
// or a gateway the controller gave no peer.
func TestFollowUnchangedWithoutATakeover(t *testing.T) {
	for name, s := range map[string]func(t *testing.T) *Snapshot{
		"no state sync": func(t *testing.T) *Snapshot {
			s := syncWorld(t)
			s.Pools = []v1.EgressPool{syncPool("web", false)}
			return s
		},
		"no peers": func(t *testing.T) *Snapshot {
			s := syncWorld(t)
			s.Gateways[0] = syncGateway(t, "web", "a1", e1, []string{e1})
			return s
		},
	} {
		m := mustMarks(t)
		w := s(t)
		d := pass(t, w, m)
		m1 := markOf(t, d, a1)
		w.Down = map[netip.Addr]bool{a1: true}
		d = pass(t, w, m)
		if !slices.Contains(d.Failed, m1) || len(d.Armed) != 0 {
			t.Errorf("%s: failed %v armed %v; want a1's flows flushed as before", name, d.Failed, d.Armed)
		}
	}
}

// Turning state sync off ends every wait and every redirect: the flows go
// as they would have without it.
func TestFollowEndsWhenStateSyncIsTurnedOff(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	s.Pools = []v1.EgressPool{syncPool("web", false)}
	d = pass(t, s, m)
	if len(d.Follows) != 0 || len(d.Armed) != 0 || !slices.Contains(d.Failed, m1) {
		t.Fatalf("follows %+v armed %v failed %v", d.Follows, d.Armed, d.Failed)
	}
}

// What the agent saves and reads back across its restart.
func TestFollowsRoundTrip(t *testing.T) {
	in := map[netip.Addr]Follow{
		a1: {Pool: "web", Egress: ip(e1), Peers: true, Armed: true, Since: t0, Holder: a2},
		a2: {Pool: "web", Egress: ip(e2), Peers: true},
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out map[netip.Addr]Follow
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !equalFollows(out, in) {
		t.Fatalf("round trip %s gave %+v", b, out)
	}
	// A restarted agent's first pass keeps the ghost and its redirect.
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	dropGateway(s, "a1")
	d = pass(t, s, m)
	saved, _ := json.Marshal(d.Follows)
	marks := d.Gateways

	restarted := mustMarks(t)
	restarted.Restore(marks)
	var follows map[netip.Addr]Follow
	if err := json.Unmarshal(saved, &follows); err != nil {
		t.Fatal(err)
	}
	s.Follows = follows
	d = pass(t, s, restarted)
	if markOf(t, d, a1) != m1 || d.Redirects[m1] != markOf(t, d, a2) {
		t.Fatalf("after a restart: gateways %v redirects %v", d.Gateways, d.Redirects)
	}
}

// Another gateway at a lost gateway's node address (the address reused for
// a new node) serving another egress address: its mark carries the new
// gateway's flows now, so it is not sent after the old address.
func TestFollowNodeAddressReused(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	if d = pass(t, s, m); d.Redirects[m1] == 0 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	s.Down = nil
	setGateway(s, syncGateway(t, "web", "a1", "10.0.100.36", []string{"10.0.100.36"}, "a2"))
	d = pass(t, s, m)
	if len(d.Redirects) != 0 || len(d.Armed) != 0 || d.Follows[a1].Egress != ip("10.0.100.36") {
		t.Fatalf("redirects %v armed %v follows %+v: the new gateway's flows must go to it", d.Redirects, d.Armed, d.Follows)
	}
	if !slices.Contains(d.Failed, m1) || !slices.Equal(d.Expired, []netip.Addr{a1}) {
		t.Fatalf("failed %v expired %v: the lost gateway's flows must be flushed before its mark carries the new one's", d.Failed, d.Expired)
	}
	if !slices.Contains(ringGateways(d), a1) {
		t.Fatal("the new gateway takes no new flows")
	}
}

// A gateway of another pool at a lost gateway's node address (reused for a
// new node), whose pool does not sync: the lost gateway's flows are
// flushed at once, and the new pool's new flows on that mark go to the new
// gateway, never after the old pool's address.
func TestFollowNodeAddressReusedByAnotherPool(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.Pools = append(s.Pools, syncPool("api", false))
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	dropGateway(s, "a1")
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	s.Down = nil
	api := gatewayPod("a1", true)
	api.Labels[v1.LabelPool] = "api"
	api.Annotations[v1.AnnotationGateway] = `{"pool":"api","slotID":"eni-api"}`
	api.Status.Conditions[1].Message = v1.GatewayReadyMessage("eni-api")
	setGateway(s, api)
	d = pass(t, s, m)
	if len(d.Redirects) != 0 || len(d.Armed) != 0 || !slices.Contains(d.Failed, m1) || markOf(t, d, a1) != m1 {
		t.Fatalf("redirects %v armed %v failed %v gateways %v", d.Redirects, d.Armed, d.Failed, d.Gateways)
	}
	if _, ok := d.Follows[a1]; ok {
		t.Fatalf("follows %+v: a gateway of a pool without state sync is remembered", d.Follows)
	}
	var api0 []netip.Addr
	for _, mk := range d.Rings["api"] {
		api0 = append(api0, d.Gateways[mk])
	}
	if !slices.Contains(api0, a1) {
		t.Fatalf("api's ring %v without its gateway", api0)
	}
}

// The dead slot back on a new node that reused the node address: one
// gateway, so nothing is flushed, but it takes no new flows, and the lost
// flows go nowhere, until it holds the address with its stand-in's flows
// committed.
func TestFollowSameSlotAtAReusedAddressTakesNoNewFlowsUntilItHolds(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	s.Down = nil
	// Ready (its own claim), assigned e1, not yet held: the stand-in let
	// e1 go, this one has not committed.
	back := withHeld(syncGateway(t, "web", "a1", e1, []string{e1}, "a2"))
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e2}, "a1"))
	setGateway(s, back)
	d = pass(t, s, m)
	if slices.Contains(ringGateways(d), a1) || !slices.Equal(d.Armed, []uint32{m1}) || len(d.Redirects) != 0 || slices.Contains(d.Failed, m1) {
		t.Fatalf("ring %v armed %v redirects %v failed %v", ringGateways(d), d.Armed, d.Redirects, d.Failed)
	}
	setGateway(s, syncGateway(t, "web", "a1", e1, []string{e1}, "a2"))
	d = pass(t, s, m)
	if !slices.Contains(ringGateways(d), a1) || len(d.Armed) != 0 || slices.Contains(d.Failed, m1) {
		t.Fatalf("ring %v armed %v failed %v once it holds e1", ringGateways(d), d.Armed, d.Failed)
	}
}

// A holder this node has no mark for (the mask is full) is no holder, and
// the wait still ends: follow finds that holder again every pass, which
// must not restart the wait.
func TestFollowHolderWithoutAMarkWaitsOut(t *testing.T) {
	m, err := NewMarks(0x000f0000) // 15 marks
	if err != nil {
		t.Fatal(err)
	}
	s := syncWorld(t)
	s.FollowWait = 10 * time.Second
	// Fill the mask: a1, a2 and 13 more gateways of another pool.
	nodes := slices.Clone(s.Nodes)
	for i := range 13 {
		name := "f" + strconv.Itoa(i)
		nodes = append(nodes, node(name, "zone-b", "10.0.3."+strconv.Itoa(10+i)))
		p := gatewayPod(name, true)
		p.Labels[v1.LabelPool] = "filler"
		s.Gateways = append(s.Gateways, p)
	}
	s.Nodes = nodes
	s.Node = &s.Nodes[4]
	d := pass(t, s, m)
	m1 := markOf(t, d, a1)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	// a3, with no free mark, holds e1.
	a3p := syncGateway(t, "web", "a3", "10.0.100.34", []string{e1, "10.0.100.34"}, "a1")
	s.Gateways = append(s.Gateways, a3p)
	full := func() Desired {
		d, _ := Compute(s, m) // a3 has no mark: reported
		s.Follows = d.Follows
		return d
	}
	for i := 1; i <= 9; i++ {
		s.Now = t0.Add(time.Duration(i) * time.Second)
		if d = full(); len(d.Redirects) != 0 || !slices.Contains(d.Armed, m1) {
			t.Fatalf("t+%ds: redirects %v armed %v", i, d.Redirects, d.Armed)
		}
	}
	// The wait is over: the mark stays armed (a blackhole) for this pass,
	// since it was assigned before the wait ended, and is flushed the
	// next, which comes at once.
	s.Now = t0.Add(11 * time.Second)
	d = full()
	if !slices.Contains(d.Armed, m1) || slices.Contains(d.Failed, m1) || d.FollowNext != time.Millisecond || !d.Follows[a1].Expire {
		t.Fatalf("armed %v failed %v next %v follows %+v", d.Armed, d.Failed, d.FollowNext, d.Follows[a1])
	}
	s.Now = s.Now.Add(time.Millisecond)
	d = full()
	if slices.Contains(d.Armed, m1) || !slices.Contains(d.Failed, m1) || !slices.Equal(d.Expired, []netip.Addr{a1}) {
		t.Fatalf("armed %v failed %v expired %v: the wait is over", d.Armed, d.Failed, d.Expired)
	}
}

// What a build before the slot was remembered saved (no slot) does not
// end a wait: the slot is not known to differ.
func TestFollowWithoutARecordedSlot(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	pass(t, s, m)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	f := s.Follows[a1]
	f.Slot = ""
	s.Follows[a1] = f
	d := pass(t, s, m)
	if len(d.Expired) != 0 || len(d.Armed) != 1 {
		t.Fatalf("expired %v armed %v", d.Expired, d.Armed)
	}
}

// ghostWorld is s with n ghosts of pool web, lost one second apart from
// t0, the first the oldest: gateways g0..gn-1, gone, whose addresses no
// one holds yet.
func ghostWorld(t *testing.T, s *Snapshot, m *Marks, n int) []netip.Addr {
	t.Helper()
	var ips []netip.Addr
	for i := range n {
		name := "g" + strconv.Itoa(i)
		a := netip.MustParseAddr("10.0.4." + strconv.Itoa(10+i))
		ips = append(ips, a)
		s.Nodes = append(s.Nodes, node(name, "zone-a", a.String()))
		setGateway(s, syncGateway(t, "web", name, "10.0.101."+strconv.Itoa(10+i), []string{"10.0.101." + strconv.Itoa(10+i)}, "a1"))
	}
	s.Node = &s.Nodes[4]
	pass(t, s, m)
	for i, a := range ips {
		s.Now = t0.Add(time.Duration(i) * time.Second)
		s.Down = map[netip.Addr]bool{}
		for _, b := range ips[:i+1] {
			s.Down[b] = true
		}
		pass(t, s, m)
		dropGateway(s, "g"+strconv.Itoa(i))
		_ = a
	}
	s.Down = nil
	s.Now = t0.Add(time.Duration(n) * time.Second)
	pass(t, s, m)
	return ips
}

// Live gateways always win over ghosts: a full mask lets the oldest ghosts
// go (their flows flushed) until every live gateway has a mark, so a pool
// never loses its steering to ghosts.
func TestGhostsGiveWayToLiveGateways(t *testing.T) {
	m, err := NewMarks(0x000f0000) // 15 marks
	if err != nil {
		t.Fatal(err)
	}
	s := syncWorld(t)
	s.FollowWait = time.Hour
	ghosts := ghostWorld(t, s, m, 13) // a1, a2 and 13 ghosts: full
	d := pass(t, s, m)
	if len(d.Ghosts) != 13 || len(d.Gateways) != 15 {
		t.Fatalf("ghosts %v gateways %d", d.Ghosts, len(d.Gateways))
	}
	// Three new gateways of another pool: the three oldest ghosts go.
	s.Pools = append(s.Pools, syncPool("api", false))
	for i := range 3 {
		name := "n" + strconv.Itoa(i)
		s.Nodes = append(s.Nodes, node(name, "zone-a", "10.0.5."+strconv.Itoa(10+i)))
		p := gatewayPod(name, true)
		p.Labels[v1.LabelPool] = "api"
		s.Gateways = append(s.Gateways, p)
	}
	s.Node = &s.Nodes[4]
	d = pass(t, s, m)
	if len(d.Ghosts) != 10 || !slices.Equal(d.Expired, ghosts[:3]) {
		t.Fatalf("ghosts %v expired %v: the three oldest ghosts must go", d.Ghosts, d.Expired)
	}
	for _, g := range ghosts[:3] {
		if d.Evicted[g] != EvictedMaskFull {
			t.Fatalf("evicted %v", d.Evicted)
		}
	}
	var api []netip.Addr
	for _, mk := range d.Rings["api"] {
		api = append(api, d.Gateways[mk])
	}
	if len(slices.Compact(slices.SortedFunc(slices.Values(api), netip.Addr.Compare))) != 3 {
		t.Fatalf("api's ring %v: every new gateway has a mark", api)
	}
}

// Ghosts are bounded in number and age, the oldest going first.
func TestGhostsAreBounded(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.FollowWait, s.GhostMax, s.GhostMaxAge = 100*time.Hour, 3, time.Hour
	ghosts := ghostWorld(t, s, m, 5)
	d := pass(t, s, m)
	if len(d.Ghosts) != 3 {
		t.Fatalf("ghosts %v over the cap of 3", d.Ghosts)
	}
	for _, g := range ghosts[2:] {
		if _, ok := d.Follows[g]; !ok {
			t.Fatalf("the newest ghosts are kept: follows %v", d.Follows)
		}
	}
	s.Now = t0.Add(time.Hour + 3*time.Second)
	d = pass(t, s, m)
	if len(d.Ghosts) != 1 || d.Evicted[ghosts[3]] != EvictedAge || d.Evicted[ghosts[2]] != EvictedAge {
		t.Fatalf("ghosts %v evicted %v: those lost an hour ago go", d.Ghosts, d.Evicted)
	}
}

// A claim never outlives the address: once the controller moves the
// address off the holder (another assignment), its claim, made under the
// old assignment, no longer counts, the mark waits, and the wait ends.
func TestFollowStaleClaimIsNotFollowed(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.FollowWait = 10 * time.Second
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	holder := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")
	setGateway(s, holder)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	// The controller moves e1 off a2 (say to a3, which has not said it
	// holds it): a2's assignment changes; its agent has not caught up and
	// still claims e1, under the old assignment's hash.
	moved := syncGateway(t, "web", "a2", e2, []string{e2}, "a1")
	moved.Status.Conditions = holder.Status.Conditions
	setGateway(s, moved)
	s.Now = t0.Add(time.Second)
	// Its claim is not followed: a2 is kept only as the holder of the last
	// pass while the address moves, for the handover wait (here the
	// shorter follow wait), which the wait then counts from.
	if d = pass(t, s, m); d.Redirects[m1] != m2 || d.FollowNext != 10*time.Second {
		t.Fatalf("redirects %v next %v: the holder of the last pass is kept for the handover", d.Redirects, d.FollowNext)
	}
	s.Now = t0.Add(10 * time.Second)
	if d = pass(t, s, m); d.Redirects[m1] != m2 || d.FollowNext != time.Second {
		t.Fatalf("redirects %v next %v: within the handover", d.Redirects, d.FollowNext)
	}
	s.Now = t0.Add(11 * time.Second)
	if d = pass(t, s, m); !slices.Contains(d.Failed, m1) || !slices.Equal(d.Expired, []netip.Addr{a1}) {
		t.Fatalf("failed %v expired %v: the wait ends", d.Failed, d.Expired)
	}
}

// A lost gateway's node comes back (a kind node restarts, a stopped
// instance starts) while a stand-in holds its address: its agent starts
// again with no assignment, and the hold puts back the copy of its pod
// taken while it served, with the assignment and the claim of the address
// it held then. That claim is not its word now: the flows stay with the
// stand-in, and the lost gateway takes no new flow on its old mark.
func TestFollowIgnoresAHeldCopysClaim(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	s.Agents = slices.Clone(s.Gateways)
	h := &Hold{For: 90 * time.Second}
	h.Apply(s, t0)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	// a1 back: up to its probes, its agent restarting with no assignment.
	s.Down = nil
	dropGateway(s, "a1")
	s.Agents = []corev1.Pod{s.Gateways[0], *freshAgent()}
	h.Apply(s, t0.Add(2*time.Minute))
	if !slices.ContainsFunc(s.Gateways, func(p corev1.Pod) bool { return p.Spec.NodeName == "a1" }) {
		t.Fatal("the hold put no copy of a1 back")
	}
	d = pass(t, s, m)
	if d.Redirects[m1] != m2 || !slices.Contains(d.Armed, m1) || slices.Contains(ringGateways(d), a1) {
		t.Fatalf("redirects %v armed %v ring %v: a held copy's claim was taken", d.Redirects, d.Armed, ringGateways(d))
	}
}

// A gateway whose instance shuts down stops forwarding, goes not ready at
// once, and answers probes for seconds more (EKS: 15 s). The controller
// moves its address on the not-ready node meanwhile; the source node takes
// the stand-in holding it as the proof the gateway is lost, without
// waiting for its probes, and follows at once.
func TestFollowArmsWhenAnotherGatewayHoldsItsAddress(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	// Not seen down; its node shutting down; e1 moved to a2, which holds it.
	// a1's own word still stands: not lost yet.
	s.Nodes[0].Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "node is shutting down"}}
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	if d = pass(t, s, m); len(d.Armed) != 0 {
		t.Fatalf("armed %v while a1 still claims e1 under its assignment", d.Armed)
	}
	// The controller clears a1's pod before it detaches the slot; the hold
	// stands in for it with a copy, its claim stripped: lost.
	copied := *s.Gateways[0].DeepCopy()
	copied.Status.Conditions = slices.DeleteFunc(copied.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == v1.ConditionEgressHeld })
	setGateway(s, copied)
	d = pass(t, s, m)
	if !slices.Equal(d.Armed, []uint32{m1}) || d.Redirects[m1] != m2 || slices.Contains(d.Failed, m1) {
		t.Fatalf("armed %v redirects %v failed %v: a1's address is held elsewhere, its flows follow it", d.Armed, d.Redirects, d.Failed)
	}
	// The controller unassigned a1's pod: a ghost, still following.
	dropGateway(s, "a1")
	if d = pass(t, s, m); d.Redirects[m1] != m2 || !slices.Equal(d.Ghosts, []uint32{m1}) {
		t.Fatalf("redirects %v ghosts %v", d.Redirects, d.Ghosts)
	}
	// Only a claim under the holder's own assignment counts.
	s = syncWorld(t)
	m = mustMarks(t)
	pass(t, s, m)
	setGateway(s, withHeld(syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"), e2))
	if d = pass(t, s, m); len(d.Armed) != 0 {
		t.Fatalf("armed %v on an assignment without the holder's claim", d.Armed)
	}
}

// The controller rewrites a holder's assignment several times in a
// takeover (its peers, its target addresses): each changes the hash its
// claim must carry, and its agent republishes the claim a moment later.
// The holder keeps its place meanwhile, while its assignment still names
// the address; a copy held while its agent restarts too.
func TestFollowHolderThroughAnAssignmentRewrite(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	held := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")
	setGateway(s, held)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
	// Peers rewritten: a new assignment, the claim still of the old one.
	rewritten := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1", "a3")
	rewritten.Status.Conditions = held.Status.Conditions
	setGateway(s, rewritten)
	if d = pass(t, s, m); d.Redirects[m1] != m2 || d.FollowNext != 0 {
		t.Fatalf("redirects %v next %v through an assignment rewrite", d.Redirects, d.FollowNext)
	}
	// Its agent restarts: the hold's copy carries the assignment, no claim.
	copied := *rewritten.DeepCopy()
	copied.Status.Conditions = slices.DeleteFunc(copied.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == v1.ConditionEgressHeld })
	setGateway(s, copied)
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v through the holder's restart", d.Redirects)
	}
}

// Coming home, the controller moves e1 back to a1, which holds and serves it
// again, while the agent of a2, its holder meanwhile, has yet to see its
// assignment rewritten: a2's claim still matches its own assignment. a1 is
// live and holds its address: its flows stay home.
func TestFollowStaleTakerDoesNotArmALiveGateway(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
	d := pass(t, s, m)
	if len(d.Armed) != 0 || len(d.Redirects) != 0 {
		t.Fatalf("armed %v redirects %v: a1 holds e1, a2's claim is stale", d.Armed, d.Redirects)
	}
	// Its own assignment rewritten (new peers), a1's claim lags a moment:
	// it is still the one the controller names, not lost.
	rewritten := syncGateway(t, "web", "a1", e1, []string{e1}, "a2", "a3")
	rewritten.Status.Conditions = s.Gateways[0].Status.Conditions
	setGateway(s, rewritten)
	if d = pass(t, s, m); len(d.Armed) != 0 {
		t.Fatalf("armed %v while a1's claim of its own address lags", d.Armed)
	}
}

// A gateway the controller unassigned (its agent's word stripped by the
// hold) is lost once another gateway holds its address, but only to a
// holder this node can reach, and only with peers to take its flows.
func TestFollowTakenOverNeedsAUsableHolderAndPeers(t *testing.T) {
	gone := func(p corev1.Pod) corev1.Pod {
		p = *p.DeepCopy()
		p.Status.Conditions = slices.DeleteFunc(p.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == v1.ConditionEgressHeld })
		return p
	}
	t.Run("unassigned", func(t *testing.T) {
		m := mustMarks(t)
		s := syncWorld(t)
		d := pass(t, s, m)
		m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
		setGateway(s, gone(s.Gateways[0]))
		setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a3"))
		if d = pass(t, s, m); !slices.Equal(d.Armed, []uint32{m1}) || d.Redirects[m1] != m2 {
			t.Fatalf("armed %v redirects %v: a1 unassigned, e1 held by a2", d.Armed, d.Redirects)
		}
	})
	t.Run("no peers", func(t *testing.T) {
		m := mustMarks(t)
		s := syncWorld(t)
		setGateway(s, syncGateway(t, "web", "a1", e1, []string{e1}))
		pass(t, s, m)
		setGateway(s, gone(s.Gateways[len(s.Gateways)-1]))
		setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}))
		if d := pass(t, s, m); len(d.Armed) != 0 {
			t.Fatalf("armed %v without peers", d.Armed)
		}
	})
	t.Run("no tunnel", func(t *testing.T) {
		m := mustMarks(t)
		s := syncWorld(t)
		pass(t, s, m)
		setGateway(s, gone(s.Gateways[0]))
		holder := syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a3")
		var g v1.Gateway
		_ = json.Unmarshal([]byte(holder.Annotations[v1.AnnotationGateway]), &g)
		g.Tunnel = v1.TunnelWireGuard
		raw := gatewayAnnotation(t, g)
		holder.Annotations[v1.AnnotationGateway] = raw
		for i, c := range holder.Status.Conditions {
			if c.Type == v1.ConditionEgressHeld {
				holder.Status.Conditions[i].Reason = v1.EgressHeldReason(raw)
			}
		}
		setGateway(s, holder)
		s.Agents = []corev1.Pod{holder}
		if d := pass(t, s, m); len(d.Armed) != 0 {
			t.Fatalf("armed %v towards a holder without a tunnel", d.Armed)
		}
	})
}

// notServing is p with its agent not serving its slot yet (self-tests
// pending), whatever it holds.
func notServing(p corev1.Pod) corev1.Pod {
	p = *p.DeepCopy()
	for i, c := range p.Status.Conditions {
		if c.Type == v1.ConditionGatewayReady {
			p.Status.Conditions[i].Status = corev1.ConditionFalse
		}
	}
	return p
}

// Coming home, the home commits the synced flows and claims its address
// before its self-tests pass, and blackholes what is sent to it until it
// serves (measured on EKS: about 5 s), while the stand-in still forwards
// and translates the flows it tracks. The flows stay with the stand-in
// until the home serves, for at most the handover wait.
func TestFollowStaysWithTheStandInUntilTheHomeServes(t *testing.T) {
	setup := func(t *testing.T) (*Snapshot, *Marks, uint32, uint32) {
		m := mustMarks(t)
		s := syncWorld(t)
		d := pass(t, s, m)
		m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
		s.Down = map[netip.Addr]bool{a1: true}
		pass(t, s, m)
		setGateway(s, syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1"))
		if d = pass(t, s, m); d.Redirects[m1] != m2 {
			t.Fatalf("redirects %v: a1's flows follow e1 to a2", d.Redirects)
		}
		dropGateway(s, "a1")
		// The controller moves e1 home to a3, which has committed a2's
		// flows and claims it, its self-tests pending.
		setGateway(s, syncGateway(t, "web", "a2", e2, []string{e2}, "a3"))
		setGateway(s, notServing(syncGateway(t, "web", "a3", e1, []string{e1}, "a2")))
		s.Now = t0.Add(10 * time.Second)
		if d = pass(t, s, m); d.Redirects[m1] != m2 || d.FollowNext != DefaultHandoverWait {
			t.Fatalf("redirects %v next %v: a1's flows stay with a2 while a3 does not serve", d.Redirects, d.FollowNext)
		}
		s.Now = t0.Add(15 * time.Second)
		if d = pass(t, s, m); d.Redirects[m1] != m2 || d.FollowNext != DefaultHandoverWait-5*time.Second {
			t.Fatalf("redirects %v next %v: still with a2", d.Redirects, d.FollowNext)
		}
		return s, m, m1, m2
	}

	t.Run("home serves", func(t *testing.T) {
		s, m, m1, _ := setup(t)
		setGateway(s, syncGateway(t, "web", "a3", e1, []string{e1}, "a2"))
		s.Now = t0.Add(16 * time.Second)
		d := pass(t, s, m)
		if m3 := markOf(t, d, a3); d.Redirects[m1] != m3 || d.FollowNext != 0 {
			t.Fatalf("redirects %v next %v: a1's flows follow e1 home to a3 (%#x) once it serves", d.Redirects, d.FollowNext, m3)
		}
		if f := d.Follows[a1]; !f.Handover.IsZero() || f.Holder != a3 {
			t.Fatalf("follow %+v", f)
		}
	})

	t.Run("bound", func(t *testing.T) {
		s, m, m1, _ := setup(t)
		s.Now = t0.Add(10*time.Second + DefaultHandoverWait)
		d := pass(t, s, m)
		if m3 := markOf(t, d, a3); d.Redirects[m1] != m3 {
			t.Fatalf("redirects %v: past the handover wait a1's flows go to a3 (%#x), serving or not", d.Redirects, m3)
		}
	})

	t.Run("no claim, bound", func(t *testing.T) {
		// a3 never claims: a2 is kept for the handover wait, then the
		// mark waits, the follow wait counted from the handover's start.
		s, m, m1, m2 := setup(t)
		setGateway(s, withHeld(notServing(syncGateway(t, "web", "a3", e1, []string{e1}, "a2"))))
		s.Now = t0.Add(10*time.Second + DefaultHandoverWait - time.Second)
		if d := pass(t, s, m); d.Redirects[m1] != m2 {
			t.Fatalf("redirects %v: within the handover", d.Redirects)
		}
		s.Now = t0.Add(10*time.Second + DefaultHandoverWait)
		d := pass(t, s, m)
		if len(d.Redirects) != 0 || d.FollowNext != DefaultFollowWait-DefaultHandoverWait {
			t.Fatalf("redirects %v next %v: past the handover the mark waits what is left of the follow wait", d.Redirects, d.FollowNext)
		}
	})

	t.Run("stand-in down", func(t *testing.T) {
		s, m, m1, _ := setup(t)
		s.Down[a2] = true
		d := pass(t, s, m)
		if m3 := markOf(t, d, a3); d.Redirects[m1] != m3 {
			t.Fatalf("redirects %v: a stand-in seen down is not kept", d.Redirects)
		}
	})

	t.Run("stand-in drained", func(t *testing.T) {
		s, m, m1, _ := setup(t)
		p := syncGateway(t, "web", "a2", e2, []string{e2}, "a3")
		p.Annotations[v1.AnnotationDrainStarted] = "now"
		setGateway(s, p)
		d := pass(t, s, m)
		if m3 := markOf(t, d, a3); d.Redirects[m1] != m3 {
			t.Fatalf("redirects %v: a draining stand-in is not kept", d.Redirects)
		}
	})
}

// A first takeover is never delayed: with no holder before it, a taker
// that claims the address is followed at once, serving or not.
func TestFollowFirstTakerNotServingIsFollowed(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	d := pass(t, s, m)
	m1, m2 := markOf(t, d, a1), markOf(t, d, a2)
	s.Down = map[netip.Addr]bool{a1: true}
	pass(t, s, m)
	setGateway(s, notServing(syncGateway(t, "web", "a2", e2, []string{e1, e2}, "a1")))
	if d = pass(t, s, m); d.Redirects[m1] != m2 {
		t.Fatalf("redirects %v", d.Redirects)
	}
}
