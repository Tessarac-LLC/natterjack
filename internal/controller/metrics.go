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
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

var (
	slotsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "natterjack_slots",
		Help: "Egress slots by pool, zone and state.",
	}, []string{"pool", "zone", "state"})
	gatewaysReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "natterjack_gateways_ready",
		Help: "Ready gateways by pool and zone.",
	}, []string{"pool", "zone"})
	strayGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_slots_unclaimed",
		Help: "Egress-tagged slots that no pool of this cluster uses: unmatched by any pool, or tagged for another cluster.",
	})
	slotMoves = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_slot_detaches_total",
		Help: "Slots detached from a node, by pool.",
	}, []string{"pool"})
	routeMoves = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_route_moves_total",
		Help: "Route-table entries moved off a slot whose gateway was not serving, by pool.",
	}, []string{"pool"})
	targetMoves = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_target_moves_total",
		Help: "Gateway Load Balancer target addresses moved to another slot, by pool: off a gateway that stopped serving, or back to their own.",
	}, []string{"pool"})
	egressMoves = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_egress_moves_total",
		Help: "Egress addresses moved to another slot, by pool: off a gateway that stopped serving (whose flows the taker carries on, with state sync), or back to their own.",
	}, []string{"pool"})
	takeoverWaitsExpired = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_takeover_waits_expired_total",
		Help: "Routes and target addresses of a dead slot that stopped waiting for the taker of its egress address (it stopped serving, or did not hold it within the takeover timeout) and moved without its flows, by pool.",
	}, []string{"pool"})
	caRotationPending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_statesync_ca_rotation_pending_seconds",
		Help: "How long the next state sync CA has waited to sign: 0 when none is pending, no pool syncs, or the CA Secret could not be read this pass (its read error is on the controller's log and in the reconcile error). It signs 10 minutes after a pass gives every gateway its bundle, and in any case 7 days before the signing CA expires; an hour or more means passes keep failing to reach every gateway.",
	})
	untrackedChanges = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_untracked_group_changes_total",
		Help: "Untracked security groups added to state sync slots whose gateway holds them (on), taken off slots it does not (off), and changes that failed (failed), by pool.",
	}, []string{"pool", "result"})
	untrackedUnheld = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "natterjack_untracked_slots_unheld",
		Help: "State sync slots carrying the untracked security group (all traffic from anywhere) while no gateway holds them, by pool, as the last pass found them: the controller takes the group off at once, so anything but 0 for more than a pass or two means it cannot (see natterjack_untracked_group_changes_total{result=\"failed\"}), and the slot's address is open to the internet unless its host keeps it out. Pool is empty for a slot no pool claims.",
	}, []string{"pool"})
	egressAssociations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_egress_associations_total",
		Help: "Elastic IPs associated with their slot's egress address where it is, by pool.",
	}, []string{"pool"})
	controllerEvictions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_controller_evictions_total",
		Help: "Attempts to evict a controller replica off a gateway node, by result: evicted; budget (the PodDisruptionBudget refused it, expected while a replica is not ready); denied (an admission policy or RBAC refused it: a configuration fault); error (another failure, such as a timeout).",
	}, []string{"result"})
	controllersOnGateways = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_controller_on_gateway",
		Help: "1 while a controller replica runs on a gateway node: if that node dies, route-table failover also waits for a new leader. Only the leader reports it (standbys show 0), so alert on max() across replicas.",
	})
	cloudErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_cloud_errors_total",
		Help: "Failed cloud API operations, by operation.",
	}, []string{"operation"})
)

func init() {
	metrics.Registry.MustRegister(slotsGauge, gatewaysReady, strayGauge, slotMoves, routeMoves, targetMoves, egressMoves, egressAssociations, takeoverWaitsExpired, caRotationPending, untrackedChanges, untrackedUnheld, cloudErrors, controllerEvictions, controllersOnGateways)
}

// record publishes the plan's slot table as gauges.
func record(plan Plan, strays []cloud.Stray) {
	slotsGauge.Reset()
	gatewaysReady.Reset()
	for pool, slots := range plan.Pools {
		for _, s := range slots {
			slotsGauge.WithLabelValues(pool, s.Zone, string(s.State)).Inc()
			g := gatewaysReady.WithLabelValues(pool, s.Zone)
			if s.State == v1.SlotActive {
				g.Inc()
			}
		}
	}
	strayGauge.Set(float64(len(plan.Unmatched) + len(strays)))
	untrackedUnheld.Reset()
	for pool, n := range plan.UntrackedUnheld {
		untrackedUnheld.WithLabelValues(pool).Set(float64(n))
	}
}
