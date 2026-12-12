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

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

func TestMisplacedController(t *testing.T) {
	gw := map[string]bool{"gw-a": true, "gw-b": true}
	pod := func(name, node string, ready bool) Replica {
		return Replica{Name: name, Node: node, Ready: ready}
	}
	tests := []struct {
		name string
		pods []Replica
		want string // empty: nothing to evict
	}{
		{"on a gateway, a ready replica elsewhere", []Replica{pod("c1", "gw-a", true), pod("c2", "plain", true)}, "c1"},
		{"on a gateway, the other replica not ready", []Replica{pod("c1", "gw-a", true), pod("c2", "plain", false)}, ""},
		{"every replica on a gateway", []Replica{pod("c1", "gw-a", true), pod("c2", "gw-b", true)}, ""},
		{"a single replica on a gateway", []Replica{pod("c1", "gw-a", true)}, ""},
		{"none on a gateway", []Replica{pod("c1", "plain", true), pod("c2", "other", true)}, ""},
		{"two on gateways, one ready elsewhere: one at a time, by name", []Replica{pod("c2", "gw-b", true), pod("c1", "gw-a", true), pod("c3", "plain", true)}, "c1"},
		{"a not-ready replica on a gateway is evicted too", []Replica{pod("c1", "gw-a", false), pod("c2", "plain", true)}, "c1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := misplacedController(tc.pods, gw, true)
			if tc.want == "" {
				if ok {
					t.Fatalf("evicts %s; want none", got.Name)
				}
				return
			}
			if !ok || got.Name != tc.want {
				t.Fatalf("got %q (%v); want %s", got.Name, ok, tc.want)
			}
		})
	}
}

// With no free node (Ready, not leaving, no gateway, no controller) an
// evicted replica could only land on a gateway again: leave it.
func TestMisplacedControllerNeedsRoom(t *testing.T) {
	pods := []Replica{{Name: "c1", Node: "gw-a", Ready: true}, {Name: "c2", Node: "plain", Ready: true}}
	if got, ok := misplacedController(pods, map[string]bool{"gw-a": true}, false); ok {
		t.Fatalf("evicts %s with nowhere better to go", got.Name)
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

// A free node can take an evicted replica: Ready, not leaving, with an agent
// (so a Linux node Natterjack runs on), no gateway and no controller.
func TestHasRoom(t *testing.T) {
	ok := Node{Name: "free", Ready: true, Agent: &Agent{}}
	for _, tc := range []struct {
		name string
		node func(Node) Node
		want bool
	}{
		{"free", func(n Node) Node { return n }, true},
		{"not ready", func(n Node) Node { n.Ready = false; return n }, false},
		{"leaving", func(n Node) Node { n.Disruption = "cordoned"; return n }, false},
		{"no agent", func(n Node) Node { n.Agent = nil; return n }, false},
		{"gateway", func(n Node) Node { n.Agent = &Agent{Serves: "eni-1"}; return n }, false},
		{"controller", func(n Node) Node { n.Controller = true; return n }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := []Node{tc.node(ok)}
			if got := hasRoom(nodes, gatewayNodes(nodes)); got != tc.want {
				t.Fatalf("room %v, want %v", got, tc.want)
			}
		})
	}
}
