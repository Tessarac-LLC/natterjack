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
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
)

// What Compute decided of lost gateways is saved for the next agent, and
// read back as it was.
func TestFollowsAreSavedForTheNextAgent(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{StateDir: dir, Log: logr.Discard()}
	since := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	want := map[netip.Addr]agent.Follow{
		netip.MustParseAddr("10.0.1.10"): {Pool: "web", Egress: netip.MustParseAddr("10.0.100.30"), Peers: true, Armed: true, Since: since},
		netip.MustParseAddr("10.0.1.11"): {Pool: "web", Egress: netip.MustParseAddr("10.0.100.32"), Peers: true, Armed: true, Holder: netip.MustParseAddr("10.0.1.12")},
	}
	a.follow(&agent.Desired{Follows: want})
	got, err := dataplane.LoadFollows(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("read back %+v, want %+v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("read back %+v, want %+v", got, want)
		}
	}
	if a.Follows[netip.MustParseAddr("10.0.1.10")] != want[netip.MustParseAddr("10.0.1.10")] {
		t.Fatal("the agent does not keep what it saved for its next pass")
	}
	// None remembered: an empty file, not a stale one.
	a.follow(&agent.Desired{})
	if got, err = dataplane.LoadFollows(dir); err != nil || len(got) != 0 {
		t.Fatalf("read back %+v, %v after everything was forgotten", got, err)
	}
}

// Ghost marks are checked against the kernel at most every
// ghostCheckEvery; one no flow carries is idle for the next pass.
func TestGhostMarksAreCheckedForFlows(t *testing.T) {
	dp := &fakeDataplane{inUse: map[uint32]bool{0x10000: true}}
	a := &Agent{Dataplane: dp, Log: logr.Discard()}
	ghost := netip.MustParseAddr("10.0.1.10")
	d := &agent.Desired{Gateways: map[uint32]netip.Addr{0x10000: ghost, 0x20000: netip.MustParseAddr("10.0.1.11")}, Ghosts: []uint32{0x10000}}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	if next := a.checkGhosts(d, now); next != ghostCheckEvery || len(a.idle) != 0 {
		t.Fatalf("next %v idle %v while its flows live", next, a.idle)
	}
	if next := a.checkGhosts(d, now.Add(10*time.Second)); next != 20*time.Second || len(dp.marksAsked) != 1 {
		t.Fatalf("next %v, asked %v: asked again too soon", next, dp.marksAsked)
	}
	dp.inUse = nil
	if next := a.checkGhosts(d, now.Add(31*time.Second)); next != time.Millisecond || !a.idle[ghost] || len(a.idle) != 1 {
		t.Fatalf("next %v idle %v: the ghost has no flow left", next, a.idle)
	}
	// A read that fails frees nothing.
	dp.inUse, dp.fail = nil, errors.New("netlink: interrupted")
	a.idle = nil
	if next := a.checkGhosts(d, now.Add(time.Hour)); next != ghostCheckEvery || len(a.idle) != 0 {
		t.Fatalf("next %v idle %v after a failed read", next, a.idle)
	}
	dp.fail = nil
	if next := a.checkGhosts(&agent.Desired{}, now.Add(time.Hour)); next != 0 {
		t.Fatalf("next %v with no ghost", next)
	}
}

// A ghost is not probed: its node is gone, and reporting it down would
// tell the controller nothing.
func TestGhostsAreNotProbed(t *testing.T) {
	a := &Agent{Log: logr.Discard()}
	n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "src"}}
	s := &agent.Snapshot{Node: &n, Nodes: []corev1.Node{n}}
	d := &agent.Desired{Gateways: map[uint32]netip.Addr{0x10000: netip.MustParseAddr("10.0.1.10"), 0x20000: netip.MustParseAddr("10.0.1.11")}, Ghosts: []uint32{0x10000}}
	got := a.targets(s, d, nil)
	if _, ok := got[netip.MustParseAddr("10.0.1.10")]; ok || len(got) != 1 {
		t.Fatalf("probe targets %v include the ghost", got)
	}
}
