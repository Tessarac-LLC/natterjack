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
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// detachCluster is a pool of two nodes in one zone with eni-1 attached to
// the first; it returns that node and the other.
func detachCluster(t *testing.T, pool string, drain int32) (*harness, string, string) {
	t.Helper()
	h := newHarness(t, pool)
	h.r.Recorder = events.NewFakeRecorder(1000)
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: pool}, Spec: v1.EgressPoolSpec{DrainSeconds: drain}})
	nodes := []string{pool + "-1", pool + "-2"}
	for _, n := range nodes {
		h.node(n, "us-east-2a")
		h.agent(pool, n)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", SubnetID: "subnet-a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	gw := strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-")
	if gw == "" {
		t.Fatal("eni-1 was not attached")
	}
	other := nodes[0]
	if other == gw {
		other = nodes[1]
	}
	return h, gw, other
}

func (h *harness) slotIn(pool string) v1.SlotStatus {
	h.t.Helper()
	for _, s := range h.pool2(pool).Slots {
		if s.ID == "eni-1" {
			return s
		}
	}
	h.t.Fatalf("eni-1 missing from pool %s", pool)
	return v1.SlotStatus{}
}

func (h *harness) setNode(name string, change func(*corev1.Node), status bool) {
	h.t.Helper()
	n := &corev1.Node{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, n); err != nil {
		h.t.Fatal(err)
	}
	change(n)
	var err error
	if status {
		err = k8s.Status().Update(h.ctx, n)
	} else {
		err = k8s.Update(h.ctx, n)
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

func notReady(n *corev1.Node) {
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady", LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()}}
}

// A slot whose drain ended is being detached: the cloud reports it still
// attached (detaching) for a while. The next passes must not start a new
// drain window on it, hand it back to its agent, or say it moves later:
// they see the detach through, and the slot moves once free.
func TestDrainedSlotIsNotDrainedAgainWhileDetaching(t *testing.T) {
	h, gw, other := detachCluster(t, "drain2x", 30)
	h.setNode(gw, func(n *corev1.Node) { n.Spec.Unschedulable = true }, false)
	h.reconcile()
	if s := h.slotIn("drain2x"); s.State != v1.SlotDraining {
		t.Fatalf("status %+v; want draining", s)
	}
	h.now = h.now.Add(31 * time.Second)
	h.cloud.slowDetach = map[string]int{"eni-1": 100}
	h.reconcile()
	if !h.cloud.slots["eni-1"].Detaching {
		t.Fatal("the drained slot's detach was not started")
	}
	moves := testutil.ToFloat64(slotMoves.WithLabelValues("drain2x"))
	for range 3 {
		h.now = h.now.Add(time.Second)
		h.cloud.ops = nil
		h.reconcile()
		p := h.pod("agent-" + gw)
		if p.Annotations[v1.AnnotationGateway] != "" || p.Annotations[v1.AnnotationDrainStarted] != "" {
			t.Fatalf("the detaching slot went back to its agent: %v", p.Annotations)
		}
		if s := h.slotIn("drain2x"); s.State == v1.SlotDraining || strings.Contains(s.Reason, "moving in") {
			t.Fatalf("status %+v: a new drain window on a slot already detaching", s)
		}
		if !slices.ContainsFunc(h.cloud.ops, func(o string) bool { return strings.HasPrefix(o, "detaching eni-1") }) {
			t.Fatalf("ops %v: the detach is not seen through", h.cloud.ops)
		}
	}
	h.cloud.finishDetach("eni-1")
	h.reconcile()
	h.reconcile()
	if to := h.cloud.instanceOf("eni-1"); to != "i-"+other {
		t.Fatalf("eni-1 on %q once free; want %s", to, other)
	}
	if got := testutil.ToFloat64(slotMoves.WithLabelValues("drain2x")) - moves; got != 1 {
		t.Fatalf("slot detaches counted %v; want the slow detach counted once", got)
	}
	if n := drainEvents(h.r.Recorder.(*events.FakeRecorder), "SlotDetached"); n != 1 {
		t.Fatalf("%d SlotDetached events; want 1", n)
	}
}

// A slot leaving a node whose agent is gone is detaching when a new agent
// turns up there: the slot must not be given to it.
func TestDetachingSlotIsNotServedAgain(t *testing.T) {
	h, gw, other := detachCluster(t, "agentless", 0)
	if err := k8s.Delete(h.ctx, h.pod("agent-"+gw)); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	h.now = h.now.Add(AgentRestartGrace + time.Second)
	h.cloud.slowDetach = map[string]int{"eni-1": 100}
	h.reconcile()
	if !h.cloud.slots["eni-1"].Detaching {
		t.Fatal("the slot of the agentless node was not detached")
	}
	repl := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-" + gw + "-new", Namespace: ns, Labels: map[string]string{"app": "agent-agentless"}},
		Spec:       corev1.PodSpec{NodeName: gw, Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
	}
	h.create(repl)
	repl.Status.Phase = corev1.PodRunning
	repl.Status.Conditions = []corev1.PodCondition{{Type: corev1.ContainersReady, Status: corev1.ConditionTrue}}
	if err := k8s.Status().Update(h.ctx, repl); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		h.now = h.now.Add(time.Second)
		h.reconcile()
		if a := h.pod(repl.Name).Annotations[v1.AnnotationGateway]; a != "" {
			t.Fatalf("the new agent was given the detaching slot: %s", a)
		}
		if s := h.slotIn("agentless"); s.State == v1.SlotActive || s.State == v1.SlotAttaching {
			t.Fatalf("status %+v for a slot detaching", s)
		}
	}
	h.cloud.finishDetach("eni-1")
	h.reconcile()
	h.reconcile()
	if to := h.cloud.instanceOf("eni-1"); to == "" {
		t.Fatalf("eni-1 not attached once free (status %+v)", h.slotIn("agentless"))
	}
	_ = other
}

// A detach that never completes is reported, as a slow one was before the
// pass stopped waiting for it: a Warning and the cloud error metric once it
// has taken detachTimeout, not before.
func TestStuckDetachIsReported(t *testing.T) {
	h, gw, _ := detachCluster(t, "stuck", 0)
	h.setNode(gw, notReady, true)
	h.cloud.slowDetach = map[string]int{"eni-1": 1000}
	errsBefore := testutil.ToFloat64(cloudErrors.WithLabelValues("detach"))
	rec := h.r.Recorder.(*events.FakeRecorder)
	drainEvents(rec, "DetachFailed")
	for elapsed := time.Duration(0); elapsed < detachTimeout; elapsed += 10 * time.Second {
		if _, err := h.r.Reconcile(h.ctx, request); err != nil {
			t.Fatalf("after %s: %v", elapsed, err)
		}
		h.now = h.now.Add(10 * time.Second)
	}
	if n := drainEvents(rec, "DetachFailed"); n != 0 {
		t.Fatalf("%d DetachFailed events within the limit", n)
	}
	h.now = h.now.Add(time.Second)
	_, err := h.r.Reconcile(h.ctx, request)
	if err == nil || !strings.Contains(err.Error(), "eni-1") {
		t.Fatalf("pass error %v; want the stuck detach of eni-1", err)
	}
	if n := drainEvents(rec, "DetachFailed"); n == 0 {
		t.Fatal("no DetachFailed Warning for a detach stuck past the limit")
	}
	if got := testutil.ToFloat64(cloudErrors.WithLabelValues("detach")) - errsBefore; got == 0 {
		t.Fatal("the stuck detach is not in the cloud error metric")
	}
}

// A drained slot's plain detach hangs; then its node goes not-ready. The
// detach is issued again with force, once.
func TestHungDetachIsForcedWhenItsNodeGoesNotReady(t *testing.T) {
	h, gw, _ := detachCluster(t, "forced", 30)
	h.setNode(gw, func(n *corev1.Node) { n.Spec.Unschedulable = true }, false)
	h.reconcile()
	h.now = h.now.Add(31 * time.Second)
	h.cloud.slowDetach = map[string]int{"eni-1": 1000}
	h.cloud.ops = nil
	h.reconcile()
	if !slices.Contains(h.cloud.ops, "detaching eni-1") {
		t.Fatalf("ops %v; want a plain detach of the drained slot", h.cloud.ops)
	}
	h.setNode(gw, notReady, true)
	h.cloud.ops = nil
	for range 3 {
		h.now = h.now.Add(time.Second)
		h.reconcile()
	}
	forced := 0
	for _, o := range h.cloud.ops {
		if o == "detaching eni-1 force" {
			forced++
		}
	}
	if forced != 1 {
		t.Fatalf("ops %v: forced %d times; want once", h.cloud.ops, forced)
	}
}

// A detach the cloud finishes within a pass's Detach leaves its slot free
// with no attach planned (the plan saw it still detaching): the next pass,
// which attaches it, comes within a second, not after the 5 s that only
// observes attachments; until then the zone has one gateway fewer.
func TestFinishedDetachIsAttachedPromptly(t *testing.T) {
	h, gw, other := detachCluster(t, "prompt", 30)
	h.setNode(gw, func(n *corev1.Node) { n.Spec.Unschedulable = true }, false)
	h.reconcile()
	h.now = h.now.Add(31 * time.Second)
	h.cloud.slowDetach = map[string]int{"eni-1": 2}
	h.reconcile()
	h.now = h.now.Add(time.Second)
	h.reconcile()
	h.now = h.now.Add(time.Second)
	res, err := h.r.Reconcile(h.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if h.cloud.slots["eni-1"].Instance != "" {
		t.Fatalf("eni-1 on %q; want its detach finished this pass", h.cloud.slots["eni-1"].Instance)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > time.Second {
		t.Fatalf("requeue after %s once eni-1 is free with no attach planned; want within 1s", res.RequeueAfter)
	}
	h.now = h.now.Add(res.RequeueAfter)
	h.reconcile()
	if to := h.cloud.instanceOf("eni-1"); to != "i-"+other {
		t.Fatalf("eni-1 on %q the pass after; want %s", to, other)
	}
}
