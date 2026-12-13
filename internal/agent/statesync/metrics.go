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

package statesync

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	sourceEvents = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_events_total",
		Help: "Conntrack events of flows NATed to this gateway's egress addresses, read for sync.",
	})
	sourceDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_source_dropped_total",
		Help: "Flow changes the source could not send, by reason: overflow (more pending flows than the bound), kernel (the kernel dropped events, ENOBUFS). Each leads to a full resync.",
	}, []string{"reason"})
	sentRecords = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_sent_records_total",
		Help: "Flow records sent to peers, resyncs included.",
	})
	peerDropped = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_peer_dropped_batches_total",
		Help: "Batches dropped because a peer's queue was full (a slow or dead peer). The peer gets a full resync instead.",
	})
	resyncs = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_resyncs_total",
		Help: "Full resyncs sent to peers.",
	})
	dialFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_connect_failures_total",
		Help: "Failed connections to peers, TLS refusals included.",
	})
	refusedPeers = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_refused_connections_total",
		Help: "Connections the receiver refused or closed, by reason: handshake (bad certificate, unknown CA, a node not allowed), revoked (the node stopped being allowed), protocol (a malformed frame), limit (too many connections).",
	}, []string{"reason"})
	receivedRecords = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_received_records_total",
		Help: "Flow records received from peers.",
	})
	cachedFlows = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_statesync_cached_flows",
		Help: "Peers' flows held in this node's cache for a takeover.",
	})
	cacheRejected = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_cache_rejected_total",
		Help: "Peers' flows not cached because the cache was full.",
	})
	committed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_committed_flows_total",
		Help: "Cached flows a takeover wrote to conntrack, by result: created, existing (already there, or its translated tuple is taken), failed.",
	}, []string{"result"})
)

func init() {
	metrics.Registry.MustRegister(sourceEvents, sourceDropped, sentRecords, peerDropped, resyncs, dialFailures,
		refusedPeers, receivedRecords, cachedFlows, cacheRejected, committed)
}
