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

package daemon

import (
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
)

var (
	gatewaysDown = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_gateways_down",
		Help: "Gateways that stopped answering this node's probes.",
	})
	gatewayServing = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_gateway_serving",
		Help: "1 when this node's slot is in its gateway namespace and carries traffic.",
	})
	problemCount = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_problems",
		Help: "Problems in the cluster configuration this node's agent reports in its log.",
	})
	applyFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_apply_failures_total",
		Help: "Failed attempts to apply the data path.",
	})
	selfTestFailuresTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_self_test_failures_total",
		Help: "Failed self-tests through this node's slot.",
	})
	steeringMode = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "natterjack_agent_steering_mode",
		Help: "1 for how this node steers pod traffic: nftables, or ebpf for the fast path on its uplinks.",
	}, []string{"mode"})
	stateSyncRunning = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_statesync_running",
		Help: "1 while this gateway syncs connection state with its peers (its pool has stateSync Enabled), 0 when it should and cannot.",
	})
	stateSyncWaitsExpired = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_waits_expired_total",
		Help: "Times this gateway stopped waiting for the peer holding its own egress address to resync to it (the state sync wait passed) and stood by anyway, without the flows that peer did not send.",
	})
	steeredFollowing = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "natterjack_agent_steered_followed_gateways",
		Help: "State sync gateways lost without warning whose steered flows on this node wait for their egress address (state=\"waiting\": no gateway holds it yet) or follow it to the gateway that holds it (state=\"following\"); ghost=\"true\" for those whose pod is gone, kept until no flow carries their mark.",
	}, []string{"state", "ghost"})
	steeredWaitsExpired = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_steered_waits_expired_total",
		Help: "State sync gateways lost without warning whose steered flows on this node stopped waiting for a gateway to hold their egress address (the steered takeover wait passed): those flows were flushed, as without state sync, and end.",
	})
	steeredGhostsEvicted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_steered_ghosts_evicted_total",
		Help: "Lost gateways whose marks this node let go while steered flows still carried them, which were flushed and ended, by reason: mask-full (a live gateway needed the mark; widen --mark-mask), cap (more than --steered-ghost-max), age (lost longer than --steered-ghost-max-age ago).",
	}, []string{"reason"})
	tableFallbacks = prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "natterjack_agent_nftables_refresh_fallbacks_total",
		Help: "Applies whose nftables tables the kernel would not update in place, so the agent replaced them whole; each may drop a new connection. Above 0, the kernel refuses an in-place update the agent relies on: report it with the kernel version and the agent's log.",
	}, func() float64 { return float64(dataplane.TableFallbacks()) })
	resetsRecorded = prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "natterjack_agent_flushed_connections_recorded_total",
		Help: "TCP connections this node flushed (their gateway failed, or is gone or replaced) and recorded, so that the node answers their next packet with a reset and their clients reconnect at once.",
	}, func() float64 { return float64(dataplane.ResetsRecorded()) })
	resetsDropped = prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "natterjack_agent_flushed_connections_unrecorded_total",
		Help: "TCP connections this node flushed but could not record for a reset (more than 65536 recorded in 15 minutes, or the kernel refused; see the agent's log): their clients wait for their own timeout.",
	}, func() float64 { return float64(dataplane.ResetsDropped()) })
	divertedPackets atomic.Uint64
	divertedTotal   = prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "natterjack_agent_ebpf_diverted_packets_total",
		Help: "Pod packets the eBPF fast path sent to be steered.",
	}, func() float64 { return float64(divertedPackets.Load()) })
	// The NAT64 translator's counters, since it was loaded: a reload starts
	// them again from 0. They keep their last values while the gateway does
	// not serve.
	nat64SixToFour, nat64FourToSix atomic.Uint64
	nat64Dropped                   sync.Map // reason -> *atomic.Uint64
)

func init() {
	metrics.Registry.MustRegister(gatewaysDown, gatewayServing, problemCount, applyFailures, selfTestFailuresTotal, steeringMode, divertedTotal,
		stateSyncRunning, stateSyncWaitsExpired, steeredFollowing, steeredWaitsExpired, steeredGhostsEvicted, tableFallbacks,
		resetsRecorded, resetsDropped,
		nat64Collector{}, gwlbCollector{})
}

var nat64PacketsDesc = prometheus.NewDesc("natterjack_agent_nat64_packets_total",
	"Packets this gateway's NAT64 translator translated since it was loaded, by direction: ipv6_to_ipv4 (requests) or ipv4_to_ipv6 (replies). It starts again from 0 when the translator is reloaded (an agent restart, a new prefix) and stays at its last value while the node serves no slot.",
	[]string{"direction"}, nil)

var nat64DroppedDesc = prometheus.NewDesc("natterjack_agent_nat64_dropped_packets_total",
	"Packets this gateway's NAT64 translator dropped since it was loaded, by reason: not_translated (not a translated flow), unsupported (IP options, extension headers, ICMP types and fragmented ICMP it does not translate, UDP without a checksum), malformed (truncated or inconsistent lengths), failed (a kernel helper failed).",
	[]string{"reason"}, nil)

// nat64Collector reports the translator's packets by direction and its
// drops by reason.
type nat64Collector struct{}

func (nat64Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- nat64PacketsDesc
	ch <- nat64DroppedDesc
}

func (nat64Collector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(nat64PacketsDesc, prometheus.CounterValue, float64(nat64SixToFour.Load()), "ipv6_to_ipv4")
	ch <- prometheus.MustNewConstMetric(nat64PacketsDesc, prometheus.CounterValue, float64(nat64FourToSix.Load()), "ipv4_to_ipv6")
	for _, reason := range dataplane.DropReasons {
		var n uint64
		if v, ok := nat64Dropped.Load(reason); ok {
			n = v.(*atomic.Uint64).Load()
		}
		ch <- prometheus.MustNewConstMetric(nat64DroppedDesc, prometheus.CounterValue, float64(n), reason)
	}
}

// storeNAT64 keeps the translator's counters for the metrics while a
// translator runs; with none, the last values stay.
func storeNAT64(x dataplane.XlatStats) {
	if x.Dropped == nil {
		return
	}
	nat64SixToFour.Store(x.SixToFour)
	nat64FourToSix.Store(x.FourToSix)
	for reason, n := range x.Dropped {
		v, _ := nat64Dropped.LoadOrStore(reason, new(atomic.Uint64))
		v.(*atomic.Uint64).Store(n)
	}
}

// The Gateway Load Balancer programs' counters, since their flow map was
// created; like the translator's, they keep their last values while the
// gateway does not serve a load balancer.
var (
	gwlbDecap, gwlbEncap, gwlbStale atomic.Uint64
	gwlbDropped                     sync.Map // reason -> *atomic.Uint64
)

var gwlbPacketsDesc = prometheus.NewDesc("natterjack_agent_gwlb_packets_total",
	"Packets this gateway's Gateway Load Balancer programs handled since they were loaded, by what: decapsulated (taken from the load balancer), encapsulated (replies returned to it), stale (replies to flows whose target moved to another gateway, sent unencapsulated).",
	[]string{"what"}, nil)

var gwlbDroppedDesc = prometheus.NewDesc("natterjack_agent_gwlb_dropped_packets_total",
	"GENEVE packets to a load balancer target this gateway dropped since its programs were loaded, by reason: source (outside the load balancer's subnets), malformed (bad version, lengths, protocol or a control packet), options (the endpoint or flow cookie missing, too many, or an unknown critical option), failed (a kernel helper failed).",
	[]string{"reason"}, nil)

type gwlbCollector struct{}

func (gwlbCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- gwlbPacketsDesc
	ch <- gwlbDroppedDesc
}

func (gwlbCollector) Collect(ch chan<- prometheus.Metric) {
	for what, v := range map[string]*atomic.Uint64{"decapsulated": &gwlbDecap, "encapsulated": &gwlbEncap, "stale": &gwlbStale} {
		ch <- prometheus.MustNewConstMetric(gwlbPacketsDesc, prometheus.CounterValue, float64(v.Load()), what)
	}
	for _, reason := range dataplane.GWLBDropReasons {
		var n uint64
		if v, ok := gwlbDropped.Load(reason); ok {
			n = v.(*atomic.Uint64).Load()
		}
		ch <- prometheus.MustNewConstMetric(gwlbDroppedDesc, prometheus.CounterValue, float64(n), reason)
	}
}

// storeGWLB keeps the programs' counters for the metrics while they run.
func storeGWLB(g dataplane.GWLBStats) {
	if g.Dropped == nil {
		return
	}
	gwlbDecap.Store(g.Decapsulated)
	gwlbEncap.Store(g.Encapsulated)
	gwlbStale.Store(g.Stale)
	for reason, n := range g.Dropped {
		v, _ := gwlbDropped.LoadOrStore(reason, new(atomic.Uint64))
		v.(*atomic.Uint64).Store(n)
	}
}
