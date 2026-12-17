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
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

func cond(t *testing.T, st v1.EgressPoolStatus, typ string) metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(st.Conditions, typ)
	if c == nil {
		t.Fatalf("condition %s missing", typ)
	}
	return *c
}

func TestStatusHealthy(t *testing.T) {
	st := Status(3, []v1.SlotStatus{
		{ID: "eni-1", Zone: "a", PublicIP: "203.0.113.1", State: v1.SlotActive},
		{ID: "eni-2", Zone: "a", PublicIP: "203.0.113.2", State: v1.SlotActive},
		{ID: "eni-3", Zone: "a", PublicIP: "203.0.113.3", State: v1.SlotSpare},
	}, []string{"a"}, nil, nil)
	for typ, want := range map[string]metav1.ConditionStatus{
		v1.ConditionReady: metav1.ConditionTrue, v1.ConditionDegraded: metav1.ConditionFalse, v1.ConditionCrossZoneEgress: metav1.ConditionFalse,
		v1.ConditionSlotsQuarantined: metav1.ConditionFalse, v1.ConditionSlotsUnschedulable: metav1.ConditionFalse, v1.ConditionForeignSlots: metav1.ConditionFalse,
		v1.ConditionCloudAccess: metav1.ConditionTrue, v1.ConditionRouteTablesUntagged: metav1.ConditionFalse,
	} {
		if c := cond(t, st, typ); c.Status != want || c.ObservedGeneration != 3 {
			t.Errorf("%s: %+v", typ, c)
		}
	}
	if !slices.Equal(st.PublicIPs, []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}) {
		t.Fatalf("spares must be listed for partner allowlists: %v", st.PublicIPs)
	}
	if !slices.Equal(st.Zones, []v1.ZoneStatus{{Zone: "a", Slots: 3, ReadyGateways: 2}}) {
		t.Fatalf("zones %+v", st.Zones)
	}
}

// A zone with one gateway holding every address and one standing by is
// redundant: the standby takes over the gateway if it dies.
func TestStatusStandbyIsRedundancy(t *testing.T) {
	st := Status(1, []v1.SlotStatus{
		{ID: "eni-1", Zone: "a", PublicIP: "203.0.113.1", State: v1.SlotStandby},
		{ID: "eni-2", Zone: "a", PublicIP: "203.0.113.2", State: v1.SlotActive},
	}, []string{"a"}, nil, nil)
	if c := cond(t, st, v1.ConditionDegraded); c.Status != metav1.ConditionFalse {
		t.Fatalf("degraded %+v", c)
	}
	if c := cond(t, st, v1.ConditionReady); c.Status != metav1.ConditionTrue || c.Message != "1 gateways ready" {
		t.Fatalf("ready %+v", c)
	}
	if !slices.Equal(st.Zones, []v1.ZoneStatus{{Zone: "a", Slots: 2, ReadyGateways: 1, StandbyGateways: 1}}) {
		t.Fatalf("zones %+v", st.Zones)
	}
	if !slices.Equal(st.PublicIPs, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatalf("public IPs %v: a standby's address is still the pool's", st.PublicIPs)
	}
}

func TestStatusProblems(t *testing.T) {
	st := Status(1, []v1.SlotStatus{
		{ID: "eni-1", Zone: "a", PublicIP: "203.0.113.1", State: v1.SlotActive},
		{ID: "eni-2", Zone: "b", PublicIP: "203.0.113.2", State: v1.SlotQuarantined},
		{ID: "eni-3", Zone: "b", State: v1.SlotUnschedulable},
		{ID: "eni-4", Zone: "a", PublicIP: "198.51.100.9", State: v1.SlotForeign},
	}, []string{"a", "b", "c"}, nil, nil)
	if c := cond(t, st, v1.ConditionDegraded); c.Status != metav1.ConditionTrue || c.Message != "no ready gateway in b, c; a single gateway, so no in-zone redundancy, in a" {
		t.Fatalf("degraded %+v", c)
	}
	if c := cond(t, st, v1.ConditionCrossZoneEgress); c.Status != metav1.ConditionTrue {
		t.Fatalf("cross-zone %+v", c)
	}
	for typ, id := range map[string]string{v1.ConditionSlotsQuarantined: "eni-2", v1.ConditionSlotsUnschedulable: "eni-3", v1.ConditionForeignSlots: "eni-4"} {
		if c := cond(t, st, typ); c.Status != metav1.ConditionTrue || !slices.Contains([]string{c.Message[len(c.Message)-5:]}, id) {
			t.Errorf("%s: %+v", typ, c)
		}
	}
	if slices.Contains(st.PublicIPs, "198.51.100.9") {
		t.Fatal("a foreign slot's address must not be published")
	}
}

func TestStatusNothingReady(t *testing.T) {
	st := Status(1, nil, []string{"a"}, nil, nil)
	if cond(t, st, v1.ConditionReady).Status != metav1.ConditionFalse || cond(t, st, v1.ConditionCrossZoneEgress).Status != metav1.ConditionFalse {
		t.Fatalf("%+v", st.Conditions)
	}
}

// A route table that sends traffic to a slot without this cluster's routes
// tag is named, with the route and the slot, because its routes never move.
func TestStatusRouteTablesUntagged(t *testing.T) {
	slots := []v1.SlotStatus{{ID: "eni-1", Zone: "a", State: v1.SlotActive}}
	st := Status(1, slots, []string{"a"}, []UntaggedRoute{
		{Table: "rtb-1", Destination: "0.0.0.0/0", Slot: "eni-1"},
		{Table: "rtb-2", Destination: "64:ff9b::/96", Slot: "eni-1"},
	}, nil)
	c := cond(t, st, v1.ConditionRouteTablesUntagged)
	if c.Status != metav1.ConditionTrue || c.Reason != "MissingRoutesTag" {
		t.Fatalf("untagged: %+v", c)
	}
	for _, want := range []string{"rtb-1 (0.0.0.0/0 to eni-1)", "rtb-2 (64:ff9b::/96 to eni-1)", v1.TagRoutes, v1.TagRoutesNAT64} {
		if !strings.Contains(c.Message, want) {
			t.Errorf("message %q lacks %q", c.Message, want)
		}
	}
	// Tagged again: the condition clears.
	st = Status(1, slots, []string{"a"}, nil, st.Conditions)
	if c := cond(t, st, v1.ConditionRouteTablesUntagged); c.Status != metav1.ConditionFalse || c.Reason != "None" {
		t.Fatalf("tagged again: %+v", c)
	}
}

// A condition message holds at most 32768 characters; a longer one would
// fail every status update of the pool, so the list is cut and counted.
func TestUntaggedConditionFitsAMessage(t *testing.T) {
	var untagged []UntaggedRoute
	for i := range 1000 {
		untagged = append(untagged, UntaggedRoute{Table: fmt.Sprintf("rtb-%017d", i), Destination: "0.0.0.0/0", Slot: "eni-0123456789abcdef0"})
	}
	c := cond(t, Status(1, nil, nil, untagged, nil), v1.ConditionRouteTablesUntagged)
	if len(c.Message) > 32768 {
		t.Fatalf("message of %d characters", len(c.Message))
	}
	if !strings.Contains(c.Message, "rtb-00000000000000099 ") || strings.Contains(c.Message, "rtb-00000000000000100 ") || !strings.HasSuffix(c.Message, "and 900 more") {
		t.Fatalf("message does not list the first %d and count the rest: ...%s", maxUntaggedListed, c.Message[len(c.Message)-80:])
	}
}

// An event's note holds at most 1kB, so a long list of untagged tables is
// cut in the event and kept whole in the condition.
func TestUntaggedWarningFitsAnEvent(t *testing.T) {
	var untagged []UntaggedRoute
	for i := range 100 {
		untagged = append(untagged, UntaggedRoute{Table: fmt.Sprintf("rtb-%017d", i), Destination: "0.0.0.0/0", Slot: "eni-0123456789abcdef0"})
	}
	st := Status(1, nil, nil, untagged, nil)
	rec := events.NewFakeRecorder(1)
	(&Reconciler{Recorder: rec}).untaggedTransition(&v1.EgressPool{}, st)
	e := <-rec.Events
	note := strings.TrimPrefix(e, "Warning RouteTablesUntagged ")
	if len(note) > 1024 || !strings.HasSuffix(note, "condition for the rest") {
		t.Fatalf("note of %d bytes: %q", len(note), note)
	}
	if c := cond(t, st, v1.ConditionRouteTablesUntagged); !strings.Contains(c.Message, "rtb-00000000000000099") {
		t.Fatal("the condition must keep every table")
	}
}
