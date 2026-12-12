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
	"sort"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// CacheOptions is what the controller's manager caches: pods in its own
// namespace only, all of them. The reconciler reads the agent pods and the
// controller's own pods, so a label limit for either would hide the other.
func CacheOptions(namespace string) cache.Options {
	return cache.Options{ByObject: map[client.Object]cache.ByObject{
		&corev1.Pod{}: {Namespaces: map[string]cache.Config{namespace: {}}},
	}}
}

// Replica is one of the controller's own pods, as placement sees it.
type Replica struct {
	Name  string
	Node  string
	Ready bool
}

// misplacedController picks a controller replica to evict because it runs
// on a gateway node: if that node dies, the route-table failover it would
// lead waits for the lease as well as the probes. It evicts only while
// another replica is ready on a node with no gateway, so the lease moves
// to a replica that is safe, and the evicted pod is rescheduled, where its
// anti-affinity keeps it off gateway nodes. One at a time, by name.
func misplacedController(pods []Replica, gateways map[string]bool) (Replica, bool) {
	safe := false
	var misplaced []Replica
	for _, p := range pods {
		switch {
		case gateways[p.Node]:
			misplaced = append(misplaced, p)
		case p.Ready:
			safe = true
		}
	}
	if !safe || len(misplaced) == 0 {
		return Replica{}, false
	}
	sort.Slice(misplaced, func(i, j int) bool { return misplaced[i].Name < misplaced[j].Name })
	return misplaced[0], true
}
