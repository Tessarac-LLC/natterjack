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

import "testing"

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
			got, ok := misplacedController(tc.pods, gw)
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
