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
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

var (
	takeovers = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "natterjack_agent_statesync_takeovers_total",
		Help: "Egress addresses this gateway took over and committed the cached flows of, by result: ok, or error (the gateway namespace or its conntrack socket could not be used). natterjack_agent_statesync_committed_flows_total counts the flows, by result.",
	}, []string{"result"})
	takeoverSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "natterjack_agent_statesync_takeover_seconds",
		Help:    "How long committing a taken-over egress address's cached flows took, before the gateway took the address.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
	})
)

func init() { metrics.Registry.MustRegister(takeovers, takeoverSeconds) }

// TakeoverResult is what committing one taken-over address did.
type TakeoverResult struct {
	Egress   netip.Addr
	Result   statesync.CommitResult
	Err      error
	Duration time.Duration
}

// Takeover commits, before the data path is applied, the cached flows of
// every egress address d's gateway holds that it has not committed: the
// addresses moved to it from a dead peer, so the first packet of each flow
// finds its translation. Nothing happens without a running sync.
func (s *Syncer) Takeover(d *agent.Desired) []TakeoverResult {
	s.mu.Lock()
	r := s.run
	s.mu.Unlock()
	if r == nil || d.Gateway == nil || d.Gateway.StateSync == nil || runKey(d, s.Port) != r.key {
		return nil
	}
	pol := syncPolicy(d, s.Config)
	var out []TakeoverResult
	for _, a := range d.Gateway.Held {
		r.mu.Lock()
		done := r.committed[a]
		r.mu.Unlock()
		if done {
			continue
		}
		start := time.Now()
		res, err := r.committer.Commit(a, pol)
		out = append(out, TakeoverResult{Egress: a, Result: res, Err: err, Duration: time.Since(start)})
		if err == nil {
			r.mu.Lock()
			r.committed[a] = true
			r.mu.Unlock()
		}
	}
	return out
}

// recordTakeovers counts each takeover and records it on the pod: one
// StateSyncTakeover event per call, naming every address whose flows it
// committed. client-go's events API folds a pod's events of one reason and
// action into a series for six minutes, keeping the first note
// (tools/events getKey leaves the note out), so an event per address would
// show only one of the addresses a gateway took over together.
func (a *Agent) recordTakeovers(_ context.Context, self *corev1.Pod, res []TakeoverResult) {
	var notes []string
	kind, created := corev1.EventTypeNormal, 0
	for _, t := range res {
		r := t.Result
		takeoverSeconds.Observe(t.Duration.Seconds())
		if t.Err != nil {
			takeovers.WithLabelValues("error").Inc()
			a.Log.Error(t.Err, "could not commit a taken-over egress address's flows", "egress", t.Egress.String())
			if a.Recorder != nil && self != nil {
				a.Recorder.Eventf(self, nil, corev1.EventTypeWarning, "StateSyncTakeoverFailed", "Commit", "committing the flows of egress address %s: %v", t.Egress, t.Err)
			}
			continue
		}
		takeovers.WithLabelValues("ok").Inc()
		total := r.Created + r.Existing + r.Replaced + r.Conflict + r.Refused + r.Failed
		a.Log.Info("took over an egress address's flows", "egress", t.Egress.String(), "created", r.Created, "existing", r.Existing, "replaced", r.Replaced,
			"conflict", r.Conflict, "refused", r.Refused, "failed", r.Failed, "errors", r.Errors, "took", t.Duration.String())
		if total == 0 {
			continue
		}
		if r.Failed+r.Conflict > 0 {
			kind = corev1.EventTypeWarning
		}
		created += r.Created
		notes = append(notes, fmt.Sprintf("egress address %s: %d flows created, %d existing, %d replaced, %d conflict, %d refused, %d failed, in %s",
			t.Egress, r.Created, r.Existing, r.Replaced, r.Conflict, r.Refused, r.Failed, t.Duration.Round(time.Millisecond)))
	}
	if a.Recorder == nil || self == nil || len(notes) == 0 {
		return
	}
	a.Recorder.Eventf(self, nil, kind, "StateSyncTakeover", "Commit", "%s", takeoverNote(notes, created))
}

// eventNoteLimit is the longest note the API server accepts on an event
// (events.k8s.io/v1: 1024 characters); a longer one is refused, and the
// event lost.
const eventNoteLimit = 1024

// takeoverNote joins notes within eventNoteLimit: the addresses that do
// not fit are counted at the end, with the flows the takeover created in
// all (the agent's log has each).
func takeoverNote(notes []string, created int) string {
	out := strings.Join(notes, "; ")
	if len(out) <= eventNoteLimit {
		return out
	}
	for n := len(notes) - 1; n >= 0; n-- {
		tail := fmt.Sprintf("and %d more addresses; %d flows created in all (the agent's log has each)", len(notes)-n, created)
		head := strings.Join(notes[:n], "; ")
		if head != "" {
			tail = head + "; " + tail
		}
		if len(tail) <= eventNoteLimit {
			return tail
		}
	}
	return ""
}
