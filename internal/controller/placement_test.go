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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// planMove's nodes: gw-a and gw-b serve gateways; plain, other and free do
// not, and free is where a moved replica can go.
func placementNodes() []Node {
	return []Node{
		{Name: "gw-a", Ready: true, Agent: &Agent{Serves: "eni-1"}},
		{Name: "gw-b", Ready: true, Agent: &Agent{Serves: "eni-2"}},
		{Name: "plain", Ready: true, Agent: &Agent{}},
		{Name: "free", Ready: true, Agent: &Agent{}},
	}
}

func TestPlanMove(t *testing.T) {
	pod := func(name, node string, ready bool) Replica {
		return Replica{Name: name, Node: node, Ready: ready}
	}
	tests := []struct {
		name    string
		pods    []Replica
		want    string
		verdict moveVerdict
	}{
		{"on a gateway, a ready replica elsewhere", []Replica{pod("c1", "gw-a", true), pod("c2", "plain", true)}, "c1", moveIt},
		{"on a gateway, the other replica not ready", []Replica{pod("c1", "gw-a", true), pod("c2", "plain", false)}, "c1", noSafeReplica},
		{"every replica on a gateway", []Replica{pod("c1", "gw-a", true), pod("c2", "gw-b", true)}, "c1", noSafeReplica},
		{"a single replica on a gateway", []Replica{pod("c1", "gw-a", true)}, "c1", noSafeReplica},
		{"none on a gateway", []Replica{pod("c1", "plain", true), pod("c2", "free", true)}, "", noneMisplaced},
		{"two on gateways, one ready elsewhere: one at a time, by name", []Replica{pod("c2", "gw-b", true), pod("c1", "gw-a", true), pod("c3", "plain", true)}, "c1", moveIt},
		{"a not-ready replica on a gateway is moved too", []Replica{pod("c1", "gw-a", false), pod("c2", "plain", true)}, "c1", moveIt},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, verdict := planMove(tc.pods, placementNodes())
			if verdict != tc.verdict || got.Name != tc.want {
				t.Fatalf("got %q, %s; want %q, %s", got.Name, verdict, tc.want, tc.verdict)
			}
		})
	}
}

// With nowhere to go but a gateway, a replica is left where it is, and the
// verdict says why.
func TestPlanMoveNeedsRoom(t *testing.T) {
	nodes := placementNodes()[:3] // no free node; plain holds the safe replica
	nodes[2].Taints = []corev1.Taint{{Key: "dedicated", Value: "db", Effect: corev1.TaintEffectNoSchedule}}
	pods := []Replica{{Name: "c1", Node: "gw-a", Ready: true}, {Name: "c2", Node: "plain", Ready: true}}
	if got, verdict := planMove(pods, nodes); verdict != noRoom || got.Name != "c1" {
		t.Fatalf("got %q, %s; want c1, no room: the only other node is tainted", got.Name, verdict)
	}
}

// A node is a gateway when its agent has an assignment, or serves a slot it
// saved before the controller wrote one again (a restarted agent).
func TestGatewayNodes(t *testing.T) {
	nodes := []Node{
		{Name: "assigned", Agent: &Agent{Gateway: &v1.Gateway{SlotID: "eni-1"}}},
		{Name: "restarted", Agent: &Agent{Serves: "eni-2"}},
		{Name: "plain", Agent: &Agent{}},
		{Name: "no-agent"},
	}
	got := gatewayNodes(nodes)
	if !got["assigned"] || !got["restarted"] || got["plain"] || got["no-agent"] || len(got) != 2 {
		t.Fatalf("gateway nodes %v; want assigned and restarted", got)
	}
}

// Room is a node, other than the replica's own, its replacement can be
// scheduled on away from the gateways.
func TestHasRoom(t *testing.T) {
	ok := Node{Name: "free", Ready: true, Labels: map[string]string{"kubernetes.io/os": "linux"}}
	replica := Replica{
		Name: "c1", Node: "gw-a", NodeSelector: map[string]string{"kubernetes.io/os": "linux"},
		Tolerations: []corev1.Toleration{{Key: "tolerated", Operator: corev1.TolerationOpExists}},
	}
	for _, tc := range []struct {
		name string
		node func(Node) Node
		want bool
	}{
		{"free", func(n Node) Node { return n }, true},
		{"not ready", func(n Node) Node { n.Ready = false; return n }, false},
		{"leaving", func(n Node) Node { n.Disruption = "cordoned"; return n }, false},
		{"gateway", func(n Node) Node { n.Agent = &Agent{Serves: "eni-1"}; return n }, false},
		{"another replica runs there", func(n Node) Node { n.Controller = true; return n }, true},
		{"the replica's own node", func(n Node) Node { n.Name = "gw-a"; return n }, false},
		{"node selector not met", func(n Node) Node { n.Labels = map[string]string{"kubernetes.io/os": "windows"}; return n }, false},
		{"untolerated taint", func(n Node) Node {
			n.Taints = []corev1.Taint{{Key: "dedicated", Effect: corev1.TaintEffectNoSchedule}}
			return n
		}, false},
		{"tolerated taint", func(n Node) Node {
			n.Taints = []corev1.Taint{{Key: "tolerated", Effect: corev1.TaintEffectNoExecute}}
			return n
		}, true},
		{"prefer-no-schedule taint", func(n Node) Node {
			n.Taints = []corev1.Taint{{Key: "soft", Effect: corev1.TaintEffectPreferNoSchedule}}
			return n
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := []Node{tc.node(ok)}
			if got := hasRoom(nodes, gatewayNodes(nodes), replica); got != tc.want {
				t.Fatalf("room %v, want %v", got, tc.want)
			}
		})
	}
}

// The wait between eviction attempts: a minute, doubling, at most thirty.
func TestNextWait(t *testing.T) {
	for _, tc := range []struct{ last, want time.Duration }{
		{0, time.Minute}, {time.Minute, 2 * time.Minute}, {16 * time.Minute, 30 * time.Minute}, {30 * time.Minute, 30 * time.Minute},
	} {
		if got := nextWait(tc.last); got != tc.want {
			t.Errorf("after %s: %s; want %s", tc.last, got, tc.want)
		}
	}
}

// The wait starts over only after thirty minutes with no replica misplaced.
func TestQuietLongEnough(t *testing.T) {
	t0 := time.Unix(1000, 0)
	if quietLongEnough(t0.Add(30*time.Minute-time.Second), t0) {
		t.Fatal("quiet after 29m59s; want 30 minutes")
	}
	if !quietLongEnough(t0.Add(30*time.Minute), t0) {
		t.Fatal("not quiet after 30 minutes")
	}
}

// A replica that cannot move does not stop the next one that can.
func TestPlanMoveTriesEveryMisplacedReplica(t *testing.T) {
	stuck := Replica{Name: "c1", Node: "gw-a", Ready: true, NodeSelector: map[string]string{"pool": "nowhere"}}
	movable := Replica{Name: "c2", Node: "gw-b", Ready: true}
	safe := Replica{Name: "c3", Node: "plain", Ready: true}
	if got, verdict := planMove([]Replica{stuck, movable, safe}, placementNodes()); verdict != moveIt || got.Name != "c2" {
		t.Fatalf("got %q, %s; want c2 moved: c1 fits no node", got.Name, verdict)
	}
}
