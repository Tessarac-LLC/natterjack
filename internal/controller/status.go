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
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// Status builds a pool's status from its slot table. nodeZones are the zones
// that have nodes with an agent, because pods there need egress even when
// the zone has no slot. untagged are the routes to the pool's slots that the
// controller may not repoint.
func Status(generation int64, slots []v1.SlotStatus, nodeZones []string, untagged []UntaggedRoute, old []metav1.Condition) v1.EgressPoolStatus {
	st := v1.EgressPoolStatus{ObservedGeneration: generation, Slots: slots, Conditions: slices.Clone(old)}

	zones := map[string]*v1.ZoneStatus{}
	zone := func(name string) *v1.ZoneStatus {
		if zones[name] == nil {
			zones[name] = &v1.ZoneStatus{Zone: name}
		}
		return zones[name]
	}
	for _, z := range nodeZones {
		zone(z)
	}
	byState := map[v1.SlotState][]string{}
	ips := map[string]bool{}
	for _, s := range slots {
		z := zone(s.Zone)
		z.Slots++
		switch s.State {
		case v1.SlotActive:
			z.ReadyGateways++
		case v1.SlotStandby:
			z.StandbyGateways++
		}
		byState[s.State] = append(byState[s.State], s.ID)
		// Foreign slots are not this pool's to use, so their address is not
		// one partners should allow.
		if s.PublicIP != "" && s.State != v1.SlotForeign {
			ips[s.PublicIP] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(zones)) {
		st.Zones = append(st.Zones, *zones[name])
	}
	st.PublicIPs = slices.Sorted(maps.Keys(ips))

	var noGateway, noRedundancy []string
	ready := 0
	for _, z := range st.Zones {
		ready += int(z.ReadyGateways)
		switch {
		case z.ReadyGateways == 0:
			noGateway = append(noGateway, z.Zone)
		case z.ReadyGateways+z.StandbyGateways == 1:
			noRedundancy = append(noRedundancy, z.Zone)
		}
	}

	cond := func(t string, ok bool, reason, msg string) {
		s := metav1.ConditionFalse
		if ok {
			s = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: generation})
	}

	if ready > 0 {
		cond(v1.ConditionReady, true, "GatewaysReady", fmt.Sprintf("%d gateways ready", ready))
	} else {
		cond(v1.ConditionReady, false, "NoReadyGateway", "no gateway is ready; see the slot table for each slot's reason")
	}

	degraded := []string{}
	if len(noGateway) > 0 {
		degraded = append(degraded, "no ready gateway in "+strings.Join(noGateway, ", "))
	}
	if len(noRedundancy) > 0 {
		degraded = append(degraded, "a single gateway, so no in-zone redundancy, in "+strings.Join(noRedundancy, ", "))
	}
	if len(degraded) > 0 {
		cond(v1.ConditionDegraded, true, "ZoneRedundancy", strings.Join(degraded, "; "))
	} else {
		cond(v1.ConditionDegraded, false, "Redundant", "every zone has at least two ready or standing-by gateways")
	}

	if len(noGateway) > 0 && ready > 0 {
		cond(v1.ConditionCrossZoneEgress, true, "ZoneWithoutGateway",
			"traffic from "+strings.Join(noGateway, ", ")+" leaves through other zones, which adds inter-zone data transfer charges")
	} else {
		cond(v1.ConditionCrossZoneEgress, false, "InZone", "no traffic needs to cross zones")
	}

	list := func(t string, state v1.SlotState, reason, what string) {
		if ids := byState[state]; len(ids) > 0 {
			cond(t, true, reason, fmt.Sprintf("%s: %s", what, strings.Join(ids, ", ")))
		} else {
			cond(t, false, "None", "none")
		}
	}
	cond(v1.ConditionCloudAccess, true, "CloudReadable", "the controller reads slots from the cloud")
	list(v1.ConditionSlotsQuarantined, v1.SlotQuarantined, "SafetyCheckFailed", "slots failing safety checks")
	list(v1.ConditionSlotsUnschedulable, v1.SlotUnschedulable, "NoEligibleNode", "slots with no eligible node")
	list(v1.ConditionForeignSlots, v1.SlotForeign, "AttachedOutsideCluster", "slots attached outside this cluster")
	if len(untagged) > 0 {
		// A condition message holds at most 32768 characters, and one
		// over it fails the whole status update: list the first
		// maxUntaggedListed and count the rest.
		routes := make([]string, 0, min(len(untagged), maxUntaggedListed)+1)
		for _, r := range untagged[:min(len(untagged), maxUntaggedListed)] {
			routes = append(routes, fmt.Sprintf("%s (%s to %s)", r.Table, r.Destination, r.Slot))
		}
		if n := len(untagged) - maxUntaggedListed; n > 0 {
			routes = append(routes, fmt.Sprintf("and %d more", n))
		}
		cond(v1.ConditionRouteTablesUntagged, true, "MissingRoutesTag", fmt.Sprintf(
			"route tables without a %s or %s tag naming this cluster send traffic to this pool's slots; "+
				"those routes never move when a gateway stops, but wait for its slot to move (tens of seconds): %s",
			v1.TagRoutes, v1.TagRoutesNAT64, strings.Join(routes, ", ")))
	} else {
		cond(v1.ConditionRouteTablesUntagged, false, "None", "every route to this pool's slots is in a route table the controller may repoint")
	}
	return st
}

// loadBalancerConditions sets a GatewayLoadBalancer pool's UntargetedSlots
// and TargetGroupShared conditions from the plan, and removes them from any
// other pool.
func loadBalancerConditions(st *v1.EgressPoolStatus, pool *v1.EgressPool, plan Plan) {
	lb := pool.Spec.GatewayLoadBalancer
	if pool.Spec.RouteMode != v1.RouteModeGatewayLoadBalancer || lb == nil {
		meta.RemoveStatusCondition(&st.Conditions, v1.ConditionUntargetedSlots)
		meta.RemoveStatusCondition(&st.Conditions, v1.ConditionTargetGroupShared)
		meta.RemoveStatusCondition(&st.Conditions, v1.ConditionTargetGroupMissing)
		return
	}
	cond := func(t string, ok bool, reason, msg string) {
		s := metav1.ConditionFalse
		if ok {
			s = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: pool.Generation})
	}
	if why, ok := plan.TargetGroupMissing[pool.Name]; ok {
		cond(v1.ConditionTargetGroupMissing, true, "TargetGroupMissing",
			"the pool's target group cannot be used, so its gateways take no load balancer traffic and nothing is registered: "+why)
	} else if !plan.TargetGroupUnread[pool.Name] {
		cond(v1.ConditionTargetGroupMissing, false, "TargetGroupFound", "the target group exists and carries IP targets over GENEVE")
	}
	// A group not read this pass is neither found nor missing: the
	// condition stays as it was.
	if owner := plan.TargetGroupShared[pool.Name]; owner != "" {
		cond(v1.ConditionTargetGroupShared, true, "TargetGroupShared",
			fmt.Sprintf("pool %s, older, also names target group %s, so this pool is refused: nothing of it is registered and its gateways take no load balancer traffic; give it a target group of its own", owner, lb.TargetGroupARN))
		// Its targets are not planned, so nothing is known of them.
		meta.RemoveStatusCondition(&st.Conditions, v1.ConditionUntargetedSlots)
		return
	}
	cond(v1.ConditionTargetGroupShared, false, "OwnTargetGroup", "no other pool names this target group")
	if ids := plan.Untargeted[pool.Name]; len(ids) > 0 {
		cond(v1.ConditionUntargetedSlots, true, "NoTargetAddress",
			"slots that cannot take the load balancer's traffic, though their gateways may report serving: "+strings.Join(ids, "; "))
	} else {
		cond(v1.ConditionUntargetedSlots, false, "None", "none")
	}
}

// egressConditions sets the EgressAddressMissing condition of a pool with
// stateSync, or of any pool whose slots' egress addresses cannot be placed
// (on no slot, tags shared between slots), and removes it otherwise.
func egressConditions(st *v1.EgressPoolStatus, pool *v1.EgressPool, plan Plan) {
	if !pool.Spec.StateSyncEnabled() && len(plan.EgressMissing[pool.Name]) == 0 {
		meta.RemoveStatusCondition(&st.Conditions, v1.ConditionEgressAddressMissing)
		return
	}
	c := metav1.Condition{Type: v1.ConditionEgressAddressMissing, Status: metav1.ConditionFalse, Reason: "None", Message: "every slot has an egress address", ObservedGeneration: pool.Generation}
	if ids := plan.EgressMissing[pool.Name]; len(ids) > 0 {
		c.Status, c.Reason = metav1.ConditionTrue, "NoEgressAddress"
		c.Message = "slots whose egress address cannot be used as tagged, so their gateway's flows do not survive its death, or it serves from its primary address: " + strings.Join(ids, "; ")
	}
	meta.SetStatusCondition(&st.Conditions, c)
}

// maxUntaggedListed is how many untagged routes the RouteTablesUntagged
// condition names; at about 120 bytes each they stay far below the 32768
// characters a condition message may hold.
const maxUntaggedListed = 100
