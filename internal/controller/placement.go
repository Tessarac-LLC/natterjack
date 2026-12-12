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
	"slices"
	"sort"

	"github.com/go-logr/logr"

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

// Replica is one of the controller's own pods, as placement sees it, with
// what decides where its replacement can be scheduled.
type Replica struct {
	Name         string
	Node         string
	Ready        bool
	NodeSelector map[string]string
	Tolerations  []corev1.Toleration
}

// moveVerdict says what to do about controller replicas on gateway nodes.
type moveVerdict int

const (
	// noneMisplaced: no replica runs on a gateway node.
	noneMisplaced moveVerdict = iota
	// moveIt: evict the replica planMove returns.
	moveIt
	// noSafeReplica: no replica is ready on a node without a gateway, so
	// evicting one could leave the controller with no leader.
	noSafeReplica
	// noRoom: no node the replica could be rescheduled to is free of
	// gateways, so it would only land on one again.
	noRoom
)

func (v moveVerdict) String() string {
	return [...]string{"none misplaced", "move", "no other replica is ready on a node without a gateway", "no node it can be scheduled on is free of gateways"}[v]
}

// planMove picks a controller replica to evict because it runs on a gateway
// node: if that node dies, the route-table failover it would lead waits for
// the lease as well as the probes. It moves one only while another replica
// is ready on a node with no gateway, so the lease goes to a replica that is
// safe, and only when the replica has room (see hasRoom). One at a time, by
// name. For a misplaced replica it cannot move, it says why.
func planMove(pods []Replica, nodes []Node) (Replica, moveVerdict) {
	gateways := gatewayNodes(nodes)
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
	if len(misplaced) == 0 {
		return Replica{}, noneMisplaced
	}
	sort.Slice(misplaced, func(i, j int) bool { return misplaced[i].Name < misplaced[j].Name })
	if !safe {
		return misplaced[0], noSafeReplica
	}
	for _, p := range misplaced {
		if hasRoom(nodes, gateways, p) {
			return p, moveIt
		}
	}
	return misplaced[0], noRoom
}

// gatewayNodes are the nodes whose agent has a gateway assignment, or serves
// a slot it saved before the controller wrote one again.
func gatewayNodes(nodes []Node) map[string]bool {
	gateways := map[string]bool{}
	for i := range nodes {
		if a := nodes[i].Agent; a != nil && (a.Gateway != nil || a.Serves != "") {
			gateways[nodes[i].Name] = true
		}
	}
	return gateways
}

// hasRoom reports whether a node other than p's own can take p's
// replacement away from the gateways: Ready, not leaving, with no gateway,
// with every label p's node selector asks for, and with no taint p does not
// tolerate. A node running another replica counts. Affinity set through the
// chart's controller.affinity is not weighed.
func hasRoom(nodes []Node, gateways map[string]bool, p Replica) bool {
	for i := range nodes {
		n := &nodes[i]
		if n.Name == p.Node || !n.Ready || n.Disruption != "" || gateways[n.Name] || !selected(n.Labels, p.NodeSelector) || !tolerates(p.Tolerations, n.Taints) {
			continue
		}
		return true
	}
	return false
}

func selected(labels, selector map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// tolerates reports whether tolerations admit a pod onto a node with taints:
// every NoSchedule and NoExecute taint must be tolerated.
func tolerates(tolerations []corev1.Toleration, taints []corev1.Taint) bool {
	for i := range taints {
		t := &taints[i]
		if t.Effect == corev1.TaintEffectPreferNoSchedule {
			continue
		}
		if !slices.ContainsFunc(tolerations, func(tol corev1.Toleration) bool { return tol.ToleratesTaint(logr.Discard(), t, false) }) {
			return false
		}
	}
	return true
}
