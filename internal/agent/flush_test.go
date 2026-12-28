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

package agent

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

var flushT0 = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// downFor is the cluster with gateway a1 (10.0.1.10) down since flushT0, seen
// at flushT0+after.
func downFor(after time.Duration) *Snapshot {
	s := cluster()
	g := ip("10.0.1.10")
	s.Down = map[netip.Addr]bool{g: true}
	s.DownSince = map[netip.Addr]time.Time{g: flushT0}
	s.Now = flushT0.Add(after)
	return s
}

func withFlushAfter(s *Snapshot, ms *int32) *Snapshot {
	s.Pools = []v1.EgressPool{{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{FlushAfterMilliseconds: ms}}}}
	return s
}

func failedGateways(d Desired) []netip.Addr {
	var out []netip.Addr
	for _, m := range d.Failed {
		out = append(out, d.Gateways[m])
	}
	return out
}

func ptr[T any](v T) *T { return &v }

// New flows leave a gateway at its failure threshold; its open flows are
// flushed only once it has stayed down for the pool's flush delay.
func TestShortPauseFlushesNothing(t *testing.T) {
	m := mustMarks(t)
	d, problems := Compute(downFor(time.Second), m)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if len(d.Failed) != 0 {
		t.Fatalf("a gateway down for 1s of a 5s flush delay has its flows flushed: %v", failedGateways(d))
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.11")}) {
		t.Fatalf("ring %v: new flows must leave a down gateway at its threshold", got)
	}
	if !slices.Contains(slicesValues(d.Gateways), ip("10.0.1.10")) {
		t.Fatal("a down gateway lost its mark before its flush: its open flows lose their route")
	}
	if d.FlushNext != 4*time.Second {
		t.Fatalf("FlushNext %v, want 4s: nothing else wakes the agent when the delay ends", d.FlushNext)
	}

	// It answers again before the delay: nothing is ever flushed.
	s := downFor(2 * time.Second)
	s.Down, s.DownSince = nil, nil
	d, _ = Compute(s, m)
	if len(d.Failed) != 0 || d.FlushNext != 0 {
		t.Fatalf("a gateway back up is flushed (%v) or waited for (%v)", d.Failed, d.FlushNext)
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10"), ip("10.0.1.11")}) {
		t.Fatalf("ring %v: a gateway back up takes new flows again", got)
	}
}

func TestLongerPauseFlushes(t *testing.T) {
	m := mustMarks(t)
	for _, after := range []time.Duration{5 * time.Second, 6 * time.Second, time.Hour} {
		d, _ := Compute(downFor(after), m)
		if got := failedGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10")}) {
			t.Fatalf("down for %v: failed %v, want the down gateway", after, got)
		}
		if d.FlushNext != 0 {
			t.Fatalf("down for %v: FlushNext %v after the flush", after, d.FlushNext)
		}
		if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.11")}) {
			t.Fatalf("ring %v", got)
		}
	}
}

func TestFlushDelayIsThePools(t *testing.T) {
	m := mustMarks(t)
	cases := []struct {
		ms    *int32
		after time.Duration
		flush bool
		next  time.Duration
	}{
		{ms: ptr(int32(0)), after: 0, flush: true},
		{ms: ptr(int32(2000)), after: 1500 * time.Millisecond, next: 500 * time.Millisecond},
		{ms: ptr(int32(2000)), after: 2 * time.Second, flush: true},
		{ms: nil, after: 4999 * time.Millisecond, next: time.Millisecond},
		{ms: ptr(int32(60000)), after: 59 * time.Second, next: time.Second},
	}
	for _, c := range cases {
		d, _ := Compute(withFlushAfter(downFor(c.after), c.ms), m)
		if got := len(d.Failed) == 1; got != c.flush || d.FlushNext != c.next {
			t.Errorf("flushAfter %v, down %v: flushed %v next %v, want %v %v", deref(c.ms), c.after, got, d.FlushNext, c.flush, c.next)
		}
	}
}

// What the agent cannot date (a snapshot built without times) is flushed
// at once, as before the delay.
func TestDownWithoutATimeFlushesAtOnce(t *testing.T) {
	s := downFor(0)
	s.DownSince = nil
	d, _ := Compute(s, mustMarks(t))
	if got := failedGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10")}) {
		t.Fatalf("failed %v", got)
	}
}

// A gateway whose pod is gone has no mark from this pass, whatever its
// delay: the data path flushes a mark that names another gateway, or
// none, at once (TestStaleFlowsAreFlushed).
func TestGoneGatewayLosesItsMarkAtOnce(t *testing.T) {
	m := mustMarks(t)
	before, _ := Compute(cluster(), m)
	s := downFor(time.Second)
	dropGateway(s, "a1")
	d, _ := Compute(s, m)
	for mk, g := range before.Gateways {
		if g == ip("10.0.1.10") && d.Gateways[mk] == g {
			t.Fatalf("mark %#x still names the gone gateway", mk)
		}
	}
	if d.FlushNext != 0 {
		t.Fatalf("FlushNext %v for a gateway that is gone", d.FlushNext)
	}
}

// State sync gateways that a peer can take over are armed when lost, at
// the threshold, as before: the delay changes nothing of theirs.
func TestStateSyncArmsAtTheThresholdWhateverTheDelay(t *testing.T) {
	m := mustMarks(t)
	s := syncWorld(t)
	before, _ := Compute(s, m)
	s.Follows = before.Follows
	s.Now = flushT0.Add(time.Second)
	s.Down = map[netip.Addr]bool{a1: true}
	s.DownSince = map[netip.Addr]time.Time{a1: flushT0}
	d, _ := Compute(s, m)
	if !d.Follows[a1].Armed {
		t.Fatal("a lost state sync gateway is not armed at the threshold")
	}
	if len(d.Failed) != 0 || d.FlushNext != 0 {
		t.Fatalf("an armed gateway is flushed (%v) or waits for a flush (%v)", d.Failed, d.FlushNext)
	}
}

func slicesValues[K comparable, V any](m map[K]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func deref(p *int32) any {
	if p == nil {
		return "unset"
	}
	return *p
}

// Each gateway takes its own pool's delay: another pool's is not used.
func TestFlushDelayIsItsOwnPools(t *testing.T) {
	s := withFlushAfter(downFor(time.Second), ptr(int32(30000)))
	s.Pools = append([]v1.EgressPool{{ObjectMeta: metav1.ObjectMeta{Name: "another"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{FlushAfterMilliseconds: ptr(int32(0))}}}}, s.Pools...)
	d, _ := Compute(s, mustMarks(t))
	if len(d.Failed) != 0 || d.FlushNext != 29*time.Second {
		t.Fatalf("flushed %v, next %v: want the web pool's 30s, not another pool's 0", failedGateways(d), d.FlushNext)
	}
}
