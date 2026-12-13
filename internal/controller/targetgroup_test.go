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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
	awsprovider "github.com/Tessarac-LLC/natterjack/internal/cloud/aws"
)

func lbPool(name, arn, tag string) *v1.EgressPool {
	return &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1.EgressPoolSpec{
		RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: arn, HealthCheckPort: 6088},
		Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: tag}},
	}}
}

func (h *harness) getPool(name string) (*v1.EgressPool, bool) {
	h.t.Helper()
	p := &v1.EgressPool{}
	err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, p)
	if err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil, false
		}
		h.t.Fatal(err)
	}
	return p, true
}

// A pool that named a target group of the wrong type can be fixed and can
// be deleted: nothing can be registered in such a group, so leaving it has
// nothing to deregister, and the pool's annotation follows it to the group
// it names now.
func TestPoolLeavesAWrongTypeTargetGroup(t *testing.T) {
	h := newHarness(t, "lbwrong")
	rec := h.r.Recorder.(*events.FakeRecorder)
	h.create(lbPool("lbwrong", lbWrongARN, "wrong"))
	h.cloud.slots["eni-wr"] = &cloud.Slot{ID: "eni-wr", Zone: "us-east-1a", TargetIP: "10.0.1.50", SecondaryIPs: []string{"10.0.1.50"}, Tags: map[string]string{v1.TagPool: "wrong"}}
	h.reconcile()
	h.reconcile()
	p, _ := h.getPool("lbwrong")
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing); c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "instance targets over TCP") {
		t.Fatalf("TargetGroupMissing %+v; want true, naming the wrong type", c)
	}
	if p.Annotations[AnnotationTargetGroup] != lbWrongARN {
		t.Fatalf("annotation %q", p.Annotations[AnnotationTargetGroup])
	}

	// Fixed to a usable group: the annotation moves, nothing fails.
	p.Spec.GatewayLoadBalancer.TargetGroupARN = lbARN
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	drainEvents(rec, "")
	h.reconcile()
	h.reconcile()
	p, _ = h.getPool("lbwrong")
	if p.Annotations[AnnotationTargetGroup] != lbARN || !slices.Contains(p.Finalizers, targetsFinalizer) {
		t.Fatalf("annotation %q, finalizers %v; want the pool held for the group it names now", p.Annotations[AnnotationTargetGroup], p.Finalizers)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("TargetGroupMissing %+v once fixed; want false", c)
	}
	if n := drainEvents(rec, "Failed"); n != 0 {
		t.Fatalf("%d failure events after the fix", n)
	}

	// Deleted, it deregisters its target from the group it names now.
	h.cloud.registered = map[string]bool{"10.0.1.50": true}
	if err := k8s.Delete(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if _, ok := h.getPool("lbwrong"); ok || h.cloud.registered["10.0.1.50"] {
		t.Fatalf("pool still there %v, registered %v; want it gone and its target deregistered", ok, h.cloud.registered)
	}
}

// A pool still naming a wrong-type group is released when deleted, or when
// it leaves the mode, which also drops its load balancer conditions.
func TestWrongTypeTargetGroupPoolIsReleased(t *testing.T) {
	h := newHarness(t, "lbwrong2")
	h.create(lbPool("lbwrong2", lbWrongARN, "wrong2"))
	h.create(lbPool("lbwrong3", lbWrongARN, "wrong3"))
	h.reconcile()
	h.reconcile()

	p, _ := h.getPool("lbwrong2")
	if err := k8s.Delete(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if _, ok := h.getPool("lbwrong2"); ok {
		t.Fatal("a deleted pool naming a wrong-type group was not released")
	}

	p, _ = h.getPool("lbwrong3")
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("TargetGroupMissing %+v; want true", c)
	}
	p.Spec.RouteMode, p.Spec.GatewayLoadBalancer = v1.RouteModeDirect, nil
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	p, _ = h.getPool("lbwrong3")
	if slices.Contains(p.Finalizers, targetsFinalizer) || meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing) != nil {
		t.Fatalf("finalizers %v, conditions %+v; want the pool released and TargetGroupMissing gone", p.Finalizers, p.Status.Conditions)
	}
}

// A wrong-type group, like a missing one, is no error to retry: it is
// returned as gone, with the reason, not as a cloud error.
func TestWrongTypeTargetGroupIsGoneNotAnError(t *testing.T) {
	h := newHarness(t, "lbwrong4")
	pools := []Pool{{Name: "a", Spec: lbPool("a", lbWrongARN, "a").Spec}, {Name: "b", Spec: lbPool("b", "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/gone/fedcba9876543210", "b").Spec}}
	_, gone, errs := h.r.loadBalancers(h.ctx, pools, nil)
	if len(errs) != 0 || len(gone) != 2 || !strings.Contains(gone[lbWrongARN], "instance targets over TCP") {
		t.Fatalf("gone %v, errors %v; want both groups gone and no error", gone, errs)
	}
}

// A transient failure to read the group leaves TargetGroupMissing as it
// was: the group was not read, so it is neither found nor missing.
func TestUnreadTargetGroupKeepsTheMissingCondition(t *testing.T) {
	h := newHarness(t, "lbunread")
	h.create(lbPool("lbunread", lbWrongARN, "unread"))
	h.reconcile()
	before, _ := h.getPool("lbunread")
	was := meta.FindStatusCondition(before.Status.Conditions, v1.ConditionTargetGroupMissing)
	if was == nil || was.Status != metav1.ConditionTrue {
		t.Fatalf("TargetGroupMissing %+v; want true", was)
	}
	h.cloud.mu.Lock()
	h.cloud.lbErr = errors.New("Throttling: Rate exceeded")
	h.cloud.mu.Unlock()
	if _, err := h.r.Reconcile(h.ctx, request); err == nil {
		t.Fatal("a failed read reconciled without error")
	}
	p, _ := h.getPool("lbunread")
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing); c == nil || c.Status != was.Status || c.Message != was.Message {
		t.Fatalf("TargetGroupMissing %+v after a failed read; want it unchanged, %+v", c, was)
	}
}

// sdkLB is the fake cloud with its target groups read through the real
// AWS provider and ELBv2 SDK client, against an endpoint of the test's own.
type sdkLB struct {
	*fakeCloud
	real *awsprovider.Provider
}

func (s sdkLB) LoadBalancerState(ctx context.Context, arn string) (cloud.LoadBalancerState, error) {
	return s.real.LoadBalancerState(ctx, arn)
}

// ELBv2 answers each call with its own request ID, which the SDK puts in
// the error's text. The pool's condition, and so its Warning event, must
// not change with it: one event over passes, not one per pass.
func TestMissingTargetGroupReasonIsStable(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		w.Header().Set("X-Amzn-Requestid", fmt.Sprintf("req-%d", n))
		w.WriteHeader(http.StatusBadRequest)
		// The response is the test's input; a failed write shows as the
		// SDK's error, which the test reads anyway.
		_, _ = fmt.Fprintf(w, `<ErrorResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><Error><Type>Sender</Type><Code>TargetGroupNotFound</Code><Message>One or more target groups not found</Message></Error><RequestId>req-%d</RequestId></ErrorResponse>`, n)
	}))
	t.Cleanup(srv.Close)
	provider := awsprovider.New(ec2.New(ec2.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}}), "prod").
		LoadBalancing(elb.New(elb.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}}))
	h := newHarness(t, "lbstable")
	h.r.Provider = sdkLB{fakeCloud: h.cloud, real: provider}
	rec := h.r.Recorder.(*events.FakeRecorder)
	h.create(lbPool("lbstable", lbARN, "stable"))
	h.reconcile()
	h.reconcile()
	h.reconcile()
	if calls.Load() < 2 {
		t.Fatalf("%d calls to ELBv2; want one per pass", calls.Load())
	}
	if n := drainEvents(rec, "TargetGroupMissing"); n != 1 {
		t.Fatalf("%d TargetGroupMissing events over three passes; want one", n)
	}
	p, _ := h.getPool("lbstable")
	c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing)
	if c == nil || c.Status != metav1.ConditionTrue || strings.Contains(c.Message, "req-") || !strings.Contains(c.Message, "TargetGroupNotFound") || !strings.Contains(c.Message, lbARN) {
		t.Fatalf("TargetGroupMissing %+v; want the ARN and the error code, no request ID", c)
	}
}
