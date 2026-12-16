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
		Help: "Connections the receiver refused or closed, by reason: handshake (bad certificate, unknown CA, a node not allowed, a handshake past its deadline), revoked (the node stopped being allowed), protocol (a malformed frame), limit (too many handshakes at once, from everyone or one address), node-limit (an older connection of a node that opened more than its share, closed for the newer one), expired (an open connection whose peer certificate, or its CA, expired since its handshake).",
	}, []string{"reason"})
	receivedRecords = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_received_records_total",
		Help: "Flow records received from peers.",
	})
	cachedFlows = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "natterjack_agent_statesync_cached_flows",
		Help: "Peers' flows held in this node's cache for a takeover.",
	})
	cacheRejected = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_cache_rejected_total",
		Help: "Peers' records not cached, by reason: full (the egress address, or the peer's NAT64 legs, held the most flows allowed), not-owned (an egress address the peer is not granted, or another peer owns), policy (a flow the gateway would not have let out: a source that is not a node or routed, a private or own destination, another address's translation).",
	}, []string{"reason"})
	cacheDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_cache_dropped_total",
		Help: "Cached flows dropped, by reason: expired, swept (a resync did not name them), revoked (their owner lost its egress address or its place in the pool).",
	}, []string{"reason"})
	sweepsThrottled = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_sweeps_throttled_total",
		Help: "Resync ends a receiver did not sweep for, because the same connection had swept less than MinSweepGap before.",
	})
	acceptErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_accept_errors_total",
		Help: "Errors accepting state sync connections (for example out of file descriptors); the receiver backs off and goes on.",
	})
	committed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_committed_flows_total",
		Help: "Cached flows a takeover wrote to conntrack, by result: created, existing (already there with the same binding), replaced (there with another binding and not assured, so replaced), conflict (there with another binding and assured, or its translated tuple held by another flow), refused (outside the policy), failed.",
	}, []string{"result"})
	synRetries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_syn_retries_total",
		Help: "Translated SYNs still unanswered after the re-port wait, by result: retried (the entry was deleted, so the client's retry leaves on a new port), answered (answered in the meantime), gone (the entry ended or was replaced), failed (conntrack refused the read or delete).",
	}, []string{"result"})
	synRetryMissed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_syn_retry_missed_total",
		Help: "Translated SYNs the re-port could not wait on, by reason: kernel (conntrack events lost to a full socket buffer), full (the most SYNs allowed were waiting).",
	}, []string{"reason"})
)

func init() {
	metrics.Registry.MustRegister(sourceEvents, sourceDropped, sentRecords, peerDropped, resyncs, dialFailures,
		refusedPeers, receivedRecords, cachedFlows, cacheRejected, cacheDropped, sweepsThrottled, acceptErrors, committed,
		synRetries, synRetryMissed)
}
