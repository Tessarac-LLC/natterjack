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
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

var k8s client.Client

// restConfig and testScheme reach the test API server, for a client that
// reads through the manager's cache as the controller does.
var (
	restConfig *rest.Config
	testScheme *runtime.Scheme
)

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		println("KUBEBUILDER_ASSETS is not set; run `make test`")
		os.Exit(1)
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		panic(err)
	}
	restConfig = cfg
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := v1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	testScheme = scheme
	if k8s, err = client.New(cfg, client.Options{Scheme: scheme}); err != nil {
		panic(err)
	}
	if err := k8s.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := env.Stop(); err != nil {
		panic(err)
	}
	os.Exit(code)
}

// fakeCloud is an in-memory cloud.Provider.
type fakeCloud struct {
	mu       sync.Mutex
	slots    map[string]*cloud.Slot
	detaches []string
	failNext error
	// full are instances that refuse every attach for lack of an interface slot.
	full map[string]bool
	// routes records each ReplaceRoute as "table destination slot".
	routes []string
	// failAttach, when set, fails every attach.
	failAttach error
	// registered are the load balancer's targets.
	registered map[string]bool
	// deregistered records each DeregisterTargets call's addresses.
	deregistered [][]string
	// health overrides a registered target's state, "healthy" otherwise.
	health map[string]string
	// lbErr, when set, is what every LoadBalancerState returns: a
	// transient fault.
	lbErr error
	// ops records the egress moves and associations, in order, as
	// "move <ip> <slot>" and "associate <alloc> <ip> <slot>".
	ops []string
	// onAssociate, when set, runs at each association.
	onAssociate func(alloc, ip, slot string)
	// failMoveEgress fails every egress move, failAssignEgress every
	// assignment of an address no slot holds, and failRoute every route
	// move.
	failMoveEgress, failAssignEgress, failRoute error
	// staleSecondary, when set, is what the next Slots reports as slots'
	// secondary addresses, once: an eventually consistent read.
	staleSecondary map[string][]string
	// onRoute, when set, runs at each route move, before it.
	onRoute func()
	// failUntracked fails every SetUntracked.
	failUntracked error
	// stallUntracked holds, by slot, SetUntracked calls that do not
	// return until their context ends, as a call retried on throttling.
	stallUntracked map[string]bool
	// onDetach, when set, runs at each detach, before it.
	onDetach func(slot string)
	// slowDetach holds, by slot, how many more Detach calls report it
	// still detaching.
	slowDetach map[string]int
}

func (f *fakeCloud) MoveEgressIP(_ context.Context, ip, slot string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failMoveEgress != nil {
		return f.failMoveEgress
	}
	f.ops = append(f.ops, "move "+ip+" "+slot)
	for _, s := range f.slots {
		s.SecondaryIPs = slices.DeleteFunc(s.SecondaryIPs, func(x string) bool { return x == ip })
	}
	f.slots[slot].SecondaryIPs = append(f.slots[slot].SecondaryIPs, ip)
	return nil
}

// AssignEgressIP assigns an address no slot holds; with failAssignEgress
// set it fails, as AWS does for an address something else uses.
func (f *fakeCloud) AssignEgressIP(_ context.Context, ip, slot string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAssignEgress != nil {
		return f.failAssignEgress
	}
	for _, s := range f.slots {
		if slices.Contains(s.SecondaryIPs, ip) {
			return errors.New("InvalidParameterValue: [" + ip + "] assigned, but move is not allowed.")
		}
	}
	f.ops = append(f.ops, "assign "+ip+" "+slot)
	f.slots[slot].SecondaryIPs = append(f.slots[slot].SecondaryIPs, ip)
	return nil
}

// SetUntracked adds add to the slot's untracked groups and takes remove
// off.
func (f *fakeCloud) SetUntracked(ctx context.Context, slot string, add, remove []string) error {
	f.mu.Lock()
	stall := f.stallUntracked[slot]
	f.mu.Unlock()
	if stall {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		// As the SDK: a call on an ended context fails.
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failUntracked != nil {
		return f.failUntracked
	}
	s := f.slots[slot]
	switch {
	case len(add) > 0 && len(remove) > 0:
		f.ops = append(f.ops, "untracked "+slot+" swap")
	case len(add) > 0:
		f.ops = append(f.ops, "untracked "+slot+" on")
	default:
		f.ops = append(f.ops, "untracked "+slot+" off")
	}
	s.UntrackedOn = slices.DeleteFunc(s.UntrackedOn, func(g string) bool { return slices.Contains(remove, g) })
	for _, g := range add {
		if !slices.Contains(s.UntrackedOn, g) {
			s.UntrackedOn = append(s.UntrackedOn, g)
		}
	}
	s.Untracked = len(s.UntrackedOn) > 0
	return nil
}

func (f *fakeCloud) AssociateEgressIP(_ context.Context, alloc, ip, slot string) error {
	if f.onAssociate != nil {
		f.onAssociate(alloc, ip, slot)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "associate "+alloc+" "+ip+" "+slot)
	for _, s := range f.slots {
		if s.EgressAllocationID == alloc {
			s.EgressAssociation = cloud.Association{Slot: slot, PrivateIP: ip}
		}
	}
	return nil
}

const (
	lbARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/natterjack/0123456789abcdef"
	// lbWrongARN is a target group of the wrong type: instance targets
	// over TCP.
	lbWrongARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/wrongtype/0123456789abcdef"
)

var providerID = regexp.MustCompile(`^aws:///([a-z0-9-]+)/(i-[a-z0-9-]+)$`)

func (f *fakeCloud) Slots(context.Context, cloud.Discovery) ([]cloud.Slot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failNext; err != nil {
		f.failNext = nil
		return nil, err
	}
	var out []cloud.Slot
	for _, s := range f.slots {
		c := *s
		if st, ok := f.staleSecondary[s.ID]; ok {
			c.SecondaryIPs = st
		}
		out = append(out, c)
	}
	f.staleSecondary = nil
	return out, nil
}

func (f *fakeCloud) Strays(context.Context, string) ([]cloud.Stray, error) { return nil, nil }

// ReplaceRoute moves the route from whichever slot carries it to slot.
func (f *fakeCloud) ReplaceRoute(_ context.Context, table, dest, slot string) error {
	if f.onRoute != nil {
		f.onRoute()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRoute != nil {
		return f.failRoute
	}
	f.routes = append(f.routes, table+" "+dest+" "+slot)
	r := cloud.Route{Table: table, Destination: dest}
	for _, s := range f.slots {
		s.Routes = slices.DeleteFunc(s.Routes, func(x cloud.Route) bool { return x == r })
	}
	f.slots[slot].Routes = append(f.slots[slot].Routes, r)
	return nil
}

// fakeCloud is a load balancer too: registered holds the targets of the
// one target group it knows (lbARN).
func (f *fakeCloud) LoadBalancerState(_ context.Context, arn string) (cloud.LoadBalancerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lbErr != nil {
		return cloud.LoadBalancerState{}, f.lbErr
	}
	if arn == lbWrongARN {
		return cloud.LoadBalancerState{}, fmt.Errorf("%w: %s has instance targets over TCP", cloud.ErrUnusableTargetGroup, arn)
	}
	if arn != lbARN {
		return cloud.LoadBalancerState{}, cloud.ErrNotFound
	}
	st := cloud.LoadBalancerState{Registered: map[string]string{}, Sources: map[string][]string{"us-east-1a": {"10.0.9.0/28"}}}
	for ip := range f.registered {
		st.Registered[ip] = "healthy"
		if h := f.health[ip]; h != "" {
			st.Registered[ip] = h
		}
	}
	return st, nil
}

func (f *fakeCloud) RegisterTargets(_ context.Context, _ string, ips []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registered == nil {
		f.registered = map[string]bool{}
	}
	for _, ip := range ips {
		f.registered[ip] = true
	}
	return nil
}

func (f *fakeCloud) DeregisterTargets(_ context.Context, _ string, ips []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deregistered = append(f.deregistered, slices.Clone(ips))
	for _, ip := range ips {
		delete(f.registered, ip)
	}
	return nil
}

func (f *fakeCloud) MoveTargetIP(_ context.Context, ip, slot string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.slots {
		s.SecondaryIPs = slices.DeleteFunc(s.SecondaryIPs, func(x string) bool { return x == ip })
	}
	f.slots[slot].SecondaryIPs = append(f.slots[slot].SecondaryIPs, ip)
	return nil
}

func (f *fakeCloud) InstanceForProviderID(id string) (cloud.Instance, error) {
	m := providerID.FindStringSubmatch(id)
	if m == nil {
		return cloud.Instance{}, errors.New("bad provider ID")
	}
	return cloud.Instance{Zone: m[1], ID: m[2]}, nil
}

func (f *fakeCloud) Attach(_ context.Context, slot, instance string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.full[instance] {
		return fmt.Errorf("attach %s to %s: %w: AttachmentLimitExceeded", slot, instance, cloud.ErrNoFreeDeviceIndex)
	}
	if f.failAttach != nil {
		return f.failAttach
	}
	s := f.slots[slot]
	s.Instance, s.InstanceInCluster = instance, true
	f.ops = append(f.ops, "attach "+slot)
	return nil
}

func (f *fakeCloud) Detach(_ context.Context, slot string, force bool) error {
	if f.onDetach != nil {
		f.onDetach(slot)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.slowDetach[slot] > 0 {
		f.slowDetach[slot]--
		op := "detaching " + slot
		if force {
			op += " force"
		}
		f.ops = append(f.ops, op)
		f.slots[slot].Detaching = true
		return fmt.Errorf("detach %s: still detaching: %w", slot, cloud.ErrDetaching)
	}
	f.detaches = append(f.detaches, slot)
	f.ops = append(f.ops, "detach "+slot)
	s := f.slots[slot]
	s.Instance, s.InstanceInCluster, s.Detaching = "", false, false
	return nil
}

// finishDetach is the cloud letting a detaching slot go between passes.
func (f *fakeCloud) finishDetach(slot string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.slowDetach, slot)
	s := f.slots[slot]
	s.Instance, s.InstanceInCluster, s.Detaching = "", false, false
}

func (f *fakeCloud) instanceOf(slot string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.slots[slot].Instance
}

const ns = "natterjack-system"

type harness struct {
	t     *testing.T
	ctx   context.Context
	cloud *fakeCloud
	r     *Reconciler
	now   time.Time
}

func newHarness(t *testing.T, prefix string) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), now: time.Now(), cloud: &fakeCloud{slots: map[string]*cloud.Slot{}}}
	h.r = &Reconciler{
		Client: k8s, Provider: h.cloud, Recorder: events.NewFakeRecorder(100),
		ClusterName: "prod", Namespace: ns, ServiceAccount: "natterjack-controller",
		AgentSelector: labels.SelectorFromSet(labels.Set{"app": "agent-" + prefix}),
		Resync:        30 * time.Second, Health: &Health{}, Now: func() time.Time { return h.now },
	}
	return h
}

func (h *harness) create(o client.Object) {
	h.t.Helper()
	if err := k8s.Create(h.ctx, o); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = k8s.Delete(context.Background(), o) })
}

func (h *harness) node(name, zone string) {
	h.t.Helper()
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{corev1.LabelOSStable: "linux"}},
		Spec:       corev1.NodeSpec{ProviderID: fmt.Sprintf("aws:///%s/i-%s", zone, name)},
	}
	h.create(n)
	// Admission taints new nodes not-ready; the node lifecycle controller,
	// which envtest does not run, removes the taint once the node is ready.
	n.Spec.Taints = nil
	if err := k8s.Update(h.ctx, n); err != nil {
		h.t.Fatal(err)
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
	if err := k8s.Status().Update(h.ctx, n); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) agent(prefix, node string) {
	h.t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Namespace: ns, Labels: map[string]string{"app": "agent-" + prefix}},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
	}
	h.create(p)
	p.Status.Phase = corev1.PodRunning
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.ContainersReady, Status: corev1.ConditionTrue}}
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) reconcile() {
	h.t.Helper()
	if _, err := h.r.Reconcile(h.ctx, request); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) pod(name string) *corev1.Pod {
	h.t.Helper()
	p := &corev1.Pod{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: name}, p); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// pool is the "lifecycle" pool.
func (h *harness) pool() *v1.EgressPool {
	h.t.Helper()
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lifecycle"}, p); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// slotState is the status of slot eni-1 of the "lifecycle" pool.
func (h *harness) slotState() v1.SlotStatus {
	h.t.Helper()
	const id = "eni-1"
	for _, s := range h.pool().Status.Slots {
		if s.ID == id {
			return s
		}
	}
	h.t.Fatalf("slot %s missing from the lifecycle pool", id)
	return v1.SlotStatus{}
}

func TestAttachReadyCordonDrainMove(t *testing.T) {
	h := newHarness(t, "lifecycle")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}, Spec: v1.EgressPoolSpec{DrainSeconds: 30}})
	h.node("lc-1", "us-east-2a")
	h.node("lc-2", "us-east-2a")
	h.agent("lifecycle", "lc-1")
	h.agent("lifecycle", "lc-2")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", RoutedSources: []string{"10.0.0.0/16"}, Tags: map[string]string{}}

	// Attach to the first node; the agent pod carries the assignment.
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-lc-1" {
		t.Fatalf("attached to %q; pool status %+v", h.cloud.instanceOf("eni-1"), h.pool().Status)
	}
	p := h.pod("agent-lc-1")
	var g v1.Gateway
	if err := json.Unmarshal([]byte(p.Annotations[v1.AnnotationGateway]), &g); err != nil {
		t.Fatal(err)
	}
	if p.Labels[v1.LabelGateway] != "true" || p.Labels[v1.LabelPool] != "lifecycle" ||
		!reflect.DeepEqual(g, v1.Gateway{Pool: "lifecycle", SlotID: "eni-1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", PublicIP: "203.0.113.1", RoutedSources: []string{"10.0.0.0/16"}, Tunnel: v1.TunnelGeneve}) {
		t.Fatalf("agent contract not written: labels %v gateway %+v", p.Labels, g)
	}
	if s := h.slotState(); s.State != v1.SlotAttaching || s.Node != "lc-1" {
		t.Fatalf("status %+v", s)
	}
	if st := h.pool().Status; !meta.IsStatusConditionFalse(st.Conditions, v1.ConditionReady) || len(st.PublicIPs) != 1 {
		t.Fatalf("pool status %+v", st)
	}

	// A ready condition left from another slot does not count.
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage("eni-old")})
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if s := h.slotState(); s.State != v1.SlotAttaching {
		t.Fatalf("a stale ready condition activated the slot: %+v", s)
	}

	// The agent reports ready.
	p.Status.Conditions[len(p.Status.Conditions)-1].Message = v1.GatewayReadyMessage("eni-1")
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if s := h.slotState(); s.State != v1.SlotActive {
		t.Fatalf("status %+v", s)
	}
	if !meta.IsStatusConditionTrue(h.pool().Status.Conditions, v1.ConditionReady) {
		t.Fatal("pool not ready")
	}

	// Cordon: the gateway drains for the window, then the slot moves.
	n := &corev1.Node{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lc-1"}, n); err != nil {
		t.Fatal(err)
	}
	n.Spec.Unschedulable = true
	if err := k8s.Update(h.ctx, n); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if h.pod("agent-lc-1").Annotations[v1.AnnotationDrainStarted] == "" || h.cloud.instanceOf("eni-1") != "i-lc-1" {
		t.Fatal("drain not started, or slot moved before the window")
	}
	if s := h.slotState(); s.State != v1.SlotDraining || !strings.Contains(s.Reason, "cordoned") {
		t.Fatalf("status %+v", s)
	}

	h.now = h.now.Add(31 * time.Second)
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "" {
		t.Fatal("slot not detached after the drain window")
	}
	if p := h.pod("agent-lc-1"); p.Labels[v1.LabelGateway] != "" || p.Annotations[v1.AnnotationGateway] != "" || p.Annotations[v1.AnnotationDrainStarted] != "" {
		t.Fatalf("old gateway not cleared: %v %v", p.Labels, p.Annotations)
	}
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-lc-2" || h.pod("agent-lc-2").Labels[v1.LabelGateway] != "true" {
		t.Fatalf("slot not moved to lc-2: %q", h.cloud.instanceOf("eni-1"))
	}
}

// Agents on nodes in two zones see a gateway down: its route-table traffic
// moves to the zone's other slot at once, and its slot stays where it is.
func TestRouteMovesOffAGatewayAgentsSeeDown(t *testing.T) {
	h := newHarness(t, "routes")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "routes"}})
	addr := map[string]string{"rt-1": "10.0.0.1", "rt-2": "10.0.0.2", "rt-3": "10.0.0.3", "rt-4": "10.0.0.4"}
	for name, zone := range map[string]string{"rt-1": "us-east-2a", "rt-2": "us-east-2a", "rt-3": "us-east-2b", "rt-4": "us-east-2b"} {
		h.node(name, zone)
		n := &corev1.Node{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, n); err != nil {
			t.Fatal(err)
		}
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr[name]}}
		if err := k8s.Status().Update(h.ctx, n); err != nil {
			t.Fatal(err)
		}
		h.agent("routes", name)
	}
	route := cloud.Route{Table: "rtb-1", Destination: "0.0.0.0/0"}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", RouteTarget: true, Routes: []cloud.Route{route}, Tags: map[string]string{}}
	h.cloud.slots["eni-2"] = &cloud.Slot{ID: "eni-2", Zone: "us-east-2a", PublicIP: "203.0.113.2", MAC: "02:00:00:00:00:02", PrivateIP: "10.0.0.6", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	nodeOf := map[string]string{}
	for _, slot := range []string{"eni-1", "eni-2"} {
		inst := h.cloud.instanceOf(slot)
		if inst == "" {
			t.Fatalf("%s not attached", slot)
		}
		nodeOf[slot] = strings.TrimPrefix(inst, "i-")
		p := h.pod("agent-" + nodeOf[slot])
		p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage(slot)})
		if err := k8s.Status().Update(h.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	h.reconcile()
	if len(h.cloud.routes) != 0 {
		t.Fatalf("routes moved while every gateway serves: %v", h.cloud.routes)
	}
	report := func(node string, down string) {
		t.Helper()
		p := h.pod("agent-" + node)
		reason, msg := v1.FormatGatewaysDown([]netip.Addr{netip.MustParseAddr(down)}, 2)
		p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewaysDown, Status: corev1.ConditionTrue, Reason: reason, Message: msg})
		if err := k8s.Status().Update(h.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	// The other gateway (zone a) and a plain node in zone b see eni-1's
	// gateway down.
	report(nodeOf["eni-2"], addr[nodeOf["eni-1"]])
	report("rt-3", addr[nodeOf["eni-1"]])
	h.reconcile()
	if !slices.Equal(h.cloud.routes, []string{"rtb-1 0.0.0.0/0 eni-2"}) {
		t.Fatalf("route moves %v; want rtb-1's default route on eni-2", h.cloud.routes)
	}
	if h.cloud.instanceOf("eni-1") == "" {
		t.Fatal("probes alone detached the slot")
	}
	h.reconcile()
	if len(h.cloud.routes) != 1 {
		t.Fatalf("the route moved again: %v", h.cloud.routes)
	}
}

// TestSlotAvoidsTheControllersNode checks that the reconciler sees where the
// controller replicas run and puts a slot on another node in the zone. The
// controller's node is created first and sorts first, so it would otherwise
// win as the oldest.
func TestSlotAvoidsTheControllersNode(t *testing.T) {
	h := newHarness(t, "ctl")
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-ctl"})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	h.node("ctl-a", "us-east-2a")
	h.node("ctl-b", "us-east-2a")
	h.agent("ctl", "ctl-a")
	h.agent("ctl", "ctl-b")
	c := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "controller-ctl", Namespace: ns, Labels: map[string]string{"app": "controller-ctl"}},
		Spec:       corev1.PodSpec{NodeName: "ctl-a", Containers: []corev1.Container{{Name: "controller", Image: "controller"}}},
	}
	h.create(c)
	c.Status.Phase = corev1.PodRunning
	if err := k8s.Status().Update(h.ctx, c); err != nil {
		t.Fatal(err)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}

	h.reconcile()
	if got := h.cloud.instanceOf("eni-1"); got != "i-ctl-b" {
		t.Fatalf("slot on %q, want i-ctl-b, the node without a controller", got)
	}
}

// controllerPod creates a running, ready controller pod on node.
func (h *harness) controllerPod(prefix, name, node string) {
	h.t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"app": "controller-" + prefix}},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "controller", Image: "controller"}}},
	}
	h.create(p)
	p.Status.Phase = corev1.PodRunning
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		h.t.Fatal(err)
	}
}

// exists reports whether the pod is there and not being deleted. With no
// kubelet, an evicted pod stays, marked for deletion.
func (h *harness) exists(name string) bool {
	h.t.Helper()
	p := &corev1.Pod{}
	err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: name}, p)
	if err != nil && !apierrors.IsNotFound(err) {
		h.t.Fatal(err)
	}
	return err == nil && p.DeletionTimestamp == nil
}

// TestControllerOnAGatewayIsEvicted checks the case placement alone cannot
// prevent: a controller replica scheduled onto a node after a slot went
// there, as during a rollout. The leader evicts it while another replica is
// ready on a node with no gateway, and leaves it when none is.
func TestControllerOnAGatewayIsEvicted(t *testing.T) {
	h := newHarness(t, "evict")
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-evict"})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	h.node("evict-a", "us-east-2a")
	h.node("evict-b", "us-east-2a")
	// A free node, which the evicted replica can be rescheduled to.
	h.node("evict-c", "us-east-2b")
	h.agent("evict", "evict-a")
	h.agent("evict", "evict-b")
	h.agent("evict", "evict-c")
	h.controllerPod("evict", "ctl-safe", "evict-b")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	if got := h.cloud.instanceOf("eni-1"); got != "i-evict-a" {
		t.Fatalf("slot on %q, want i-evict-a", got)
	}

	// A replica lands on the gateway node later. With the other replica not
	// ready, it stays: evicting it would leave no controller.
	h.controllerPod("evict", "ctl-late", "evict-a")
	safe := h.pod("ctl-safe")
	safe.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
	if err := k8s.Status().Update(h.ctx, safe); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if !h.exists("ctl-late") {
		t.Fatal("evicted the replica on the gateway while no other replica was ready")
	}

	// Once the other replica is ready, the one on the gateway is evicted.
	safe = h.pod("ctl-safe")
	safe.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := k8s.Status().Update(h.ctx, safe); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(evictEvery)
	h.reconcile()
	if h.exists("ctl-late") {
		t.Fatal("the replica on the gateway node was not evicted")
	}
	if !h.exists("ctl-safe") {
		t.Fatal("evicted the replica on the node without a gateway")
	}
}

// TestControllerEvictionRefusedIsReportedAndSpaced checks a refused
// eviction: a Warning event names it, and the next attempt waits, doubling
// while it keeps being needed. With no disruption controller in the test
// API server, a PodDisruptionBudget refuses every eviction.
func TestControllerEvictionRefusedIsReportedAndSpaced(t *testing.T) {
	h := newHarness(t, "refuse")
	rec := events.NewFakeRecorder(100)
	h.r.Recorder = rec
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-refuse"})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	for _, n := range []string{"refuse-a", "refuse-b", "refuse-c"} {
		h.node(n, "us-east-2a")
		h.agent("refuse", n)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	gw := strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-")
	if gw == "" {
		t.Fatal("no slot attached")
	}
	safe := "refuse-b"
	if gw == safe {
		safe = "refuse-a"
	}
	h.controllerPod("refuse", "refuse-ctl-safe", safe)
	h.controllerPod("refuse", "refuse-ctl-late", gw)
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "controller", Namespace: ns},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: ptr.To(intstr.FromInt32(2)),
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "controller-refuse"}},
		},
	}
	h.create(pdb)
	// The status the disruption controller, absent here, would compute:
	// without it the API server does not answer the eviction.
	pdb.Status = policyv1.PodDisruptionBudgetStatus{ObservedGeneration: pdb.Generation, CurrentHealthy: 2, DesiredHealthy: 2, ExpectedPods: 2}
	if err := k8s.Status().Update(h.ctx, pdb); err != nil {
		t.Fatal(err)
	}
	refused := func() int {
		n := 0
		for {
			select {
			case e := <-rec.Events:
				if strings.Contains(e, "ControllerMoveRefused") {
					n++
				}
				continue
			default:
			}
			return n
		}
	}
	refused()
	for _, step := range []struct {
		advance time.Duration
		want    int
	}{
		{0, 1},                // the first attempt is refused and reported
		{30 * time.Second, 0}, // within the minute: no attempt
		{30 * time.Second, 1}, // a minute on: refused again
		{time.Minute, 0},      // the wait doubled to two minutes
		{time.Minute, 1},      // two minutes on: refused again
	} {
		h.now = h.now.Add(step.advance)
		h.reconcile()
		if got := refused(); got != step.want {
			t.Fatalf("after %s more: %d refusals reported; want %d", step.advance, got, step.want)
		}
	}
	if !h.exists("refuse-ctl-late") {
		t.Fatal("the PodDisruptionBudget did not hold the replica")
	}
}

// An eviction the API server does not answer (a disruption budget whose
// status is not computed yet) must not hold the reconcile: it gives up after
// evictTimeout and reports the refusal.
func TestControllerEvictionThatHangsIsBounded(t *testing.T) {
	was := evictTimeout
	evictTimeout = 2 * time.Second
	t.Cleanup(func() { evictTimeout = was })
	h := newHarness(t, "hang")
	rec := events.NewFakeRecorder(100)
	h.r.Recorder = rec
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-hang"})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	for _, n := range []string{"hang-a", "hang-b", "hang-c"} {
		h.node(n, "us-east-2a")
		h.agent("hang", n)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	gw := strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-")
	safe := "hang-b"
	if gw == safe {
		safe = "hang-a"
	}
	h.controllerPod("hang", "hang-ctl-safe", safe)
	h.controllerPod("hang", "hang-ctl-late", gw)
	h.create(&policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "controller-hang", Namespace: ns},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: ptr.To(intstr.FromInt32(1)),
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "controller-hang"}},
		},
	})
	start := time.Now()
	h.reconcile()
	if took := time.Since(start); took > 8*time.Second {
		t.Fatalf("the reconcile took %s with an unanswered eviction; want it bounded near %s", took, evictTimeout)
	}
	found := false
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "ControllerMoveRefused") {
			found = true
		}
	}
	if !found {
		t.Fatal("the unanswered eviction was not reported")
	}
}

// Pending and terminating replicas are not running where they are listed.
func TestControllerPodsAreRunningOnly(t *testing.T) {
	h := newHarness(t, "phase")
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-phase"})
	h.controllerPod("phase", "ctl-running", "phase-a")
	pending := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "ctl-pending", Namespace: ns, Labels: map[string]string{"app": "controller-phase"}},
		Spec:       corev1.PodSpec{NodeName: "phase-b", Containers: []corev1.Container{{Name: "controller", Image: "controller"}}},
	}
	h.create(pending)
	h.controllerPod("phase", "ctl-leaving", "phase-c")
	leaving := h.pod("ctl-leaving")
	leaving.Finalizers = []string{"natterjack.io/test"}
	if err := k8s.Update(h.ctx, leaving); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Delete(h.ctx, leaving); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p := h.pod("ctl-leaving")
		p.Finalizers = nil
		_ = k8s.Update(context.Background(), p)
	})
	pods, err := h.r.controllerPods(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 1 || pods[0].Name != "ctl-running" {
		t.Fatalf("controller pods %+v; want ctl-running alone", pods)
	}
}

// evictionScene builds three nodes in one zone, each with an agent: a slot
// placed on one (the gateway), a ready controller replica on another (the
// safe one), and the third free. It returns the gateway node.
func evictionScene(t *testing.T, h *harness, prefix string) (gw string) {
	t.Helper()
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-" + prefix})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	nodes := []string{prefix + "-a", prefix + "-b", prefix + "-c"}
	for _, n := range nodes {
		h.node(n, "us-east-2a")
		h.agent(prefix, n)
	}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	gw = strings.TrimPrefix(h.cloud.instanceOf("eni-1"), "i-")
	if gw == "" {
		t.Fatal("no slot attached")
	}
	safe := nodes[0]
	if safe == gw {
		safe = nodes[1]
	}
	h.controllerPod(prefix, prefix+"-ctl-safe", safe)
	return gw
}

// drainEvents drains the recorder and counts the events whose text has reason.
func drainEvents(rec *events.FakeRecorder, reason string) int {
	n := 0
	for {
		select {
		case e := <-rec.Events:
			if strings.Contains(e, reason) {
				n++
			}
		default:
			return n
		}
	}
}

// Replacements that keep landing on a gateway node are evicted after waits
// that double, so a replica is not killed every minute: the second eviction
// comes a minute after the first, the third two minutes after the second.
func TestControllerChurnBacksOff(t *testing.T) {
	h := newHarness(t, "churn")
	gw := evictionScene(t, h, "churn")
	land := func(name string) {
		// The replacement is pending a moment, then lands on the gateway again.
		h.now = h.now.Add(10 * time.Second)
		h.reconcile()
		h.controllerPod("churn", name, gw)
	}
	h.controllerPod("churn", "churn-ctl-1", gw)
	h.reconcile()
	if h.exists("churn-ctl-1") {
		t.Fatal("the first replica on the gateway node was not evicted")
	}
	land("churn-ctl-2")
	h.now = h.now.Add(50 * time.Second)
	h.reconcile()
	if h.exists("churn-ctl-2") {
		t.Fatal("the second replica was not evicted a minute after the first")
	}
	land("churn-ctl-3")
	h.now = h.now.Add(time.Minute)
	h.reconcile()
	if !h.exists("churn-ctl-3") {
		t.Fatal("the third replica was evicted a minute after the second; want the wait doubled to two")
	}
	h.now = h.now.Add(time.Minute)
	h.reconcile()
	if h.exists("churn-ctl-3") {
		t.Fatal("the third replica was not evicted after the doubled wait")
	}
}

// A reconcile that keeps failing elsewhere (here every attach) still moves a
// replica off a gateway node.
func TestControllerMovedDespiteOtherErrors(t *testing.T) {
	h := newHarness(t, "errs")
	gw := evictionScene(t, h, "errs")
	h.controllerPod("errs", "errs-ctl-late", gw)
	h.cloud.failAttach = errors.New("attach refused")
	h.cloud.slots["eni-2"] = &cloud.Slot{ID: "eni-2", Zone: "us-east-2a", PublicIP: "203.0.113.2", MAC: "02:00:00:00:00:02", PrivateIP: "10.0.0.6", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	if _, err := h.r.Reconcile(h.ctx, request); err == nil {
		t.Fatal("want the attach failure returned")
	}
	if h.exists("errs-ctl-late") {
		t.Fatal("a failing attach kept the replica on the gateway node")
	}
}

// Failing to list the controller's pods never holds up the rest.
func TestControllerPodListFailureIsNotFatal(t *testing.T) {
	h := newHarness(t, "listfail")
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-listfail"})
	wc, err := client.NewWithWatch(restConfig, client.Options{Scheme: testScheme})
	if err != nil {
		t.Fatal(err)
	}
	h.r.Client = interceptor.NewClient(wc, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			o := &client.ListOptions{}
			for _, opt := range opts {
				opt.ApplyToList(o)
			}
			if o.LabelSelector != nil && o.LabelSelector.String() == "app=controller-listfail" {
				return errors.New("list refused")
			}
			return c.List(ctx, list, opts...)
		},
	})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	h.node("listfail-a", "us-east-2a")
	h.agent("listfail", "listfail-a")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	if got := h.cloud.instanceOf("eni-1"); got != "i-listfail-a" {
		t.Fatalf("slot on %q; want it attached though the controller's pods could not be listed", got)
	}
}

// A replica that cannot be moved is reported once, not every pass, and the
// gauge shows it.
func TestControllerStuckOnGatewayIsReported(t *testing.T) {
	h := newHarness(t, "stuck")
	rec := events.NewFakeRecorder(100)
	h.r.Recorder = rec
	gw := evictionScene(t, h, "stuck")
	p := h.pod("stuck-ctl-safe")
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.controllerPod("stuck", "stuck-ctl-late", gw)
	drainEvents(rec, "")
	h.reconcile()
	h.now = h.now.Add(time.Minute)
	h.reconcile()
	if got := drainEvents(rec, "ControllerOnGateway"); got != 1 {
		t.Fatalf("%d ControllerOnGateway events over two passes; want 1", got)
	}
	if got := testutil.ToFloat64(controllersOnGateways); got != 1 {
		t.Fatalf("natterjack_controller_on_gateway is %v; want 1", got)
	}
	if !h.exists("stuck-ctl-late") {
		t.Fatal("evicted with no other replica ready")
	}
	// Once no replica is on a gateway node, the gauge says so.
	if err := k8s.Delete(h.ctx, h.pod("stuck-ctl-late"), client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := testutil.ToFloat64(controllersOnGateways); got != 0 {
		t.Fatalf("natterjack_controller_on_gateway is %v with no replica on a gateway; want 0", got)
	}
}

// Refusals are told apart: the budget is expected, a denial is a fault.
func TestEvictionRefusal(t *testing.T) {
	gr := schema.GroupResource{Resource: "pods"}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{apierrors.NewTooManyRequests("budget", 1), "budget"},
		{apierrors.NewForbidden(gr, "x", errors.New("policy")), "denied"},
		{apierrors.NewInvalid(schema.GroupKind{Kind: "Eviction"}, "x", nil), "denied"},
		{context.DeadlineExceeded, "error"},
	} {
		if got := evictionRefusal(tc.err); got != tc.want {
			t.Errorf("%v: %s; want %s", tc.err, got, tc.want)
		}
	}
}

// Agent pods and the controller's own start a reconcile; others do not.
func TestWatchedPods(t *testing.T) {
	r := &Reconciler{Namespace: ns, AgentSelector: labels.SelectorFromSet(labels.Set{"app": "agent"}), ControllerSelector: labels.SelectorFromSet(labels.Set{"app": "controller"})}
	pod := func(namespace, app string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Labels: map[string]string{"app": app}}}
	}
	for _, tc := range []struct {
		pod  *corev1.Pod
		want bool
	}{
		{pod(ns, "agent"), true},
		{pod(ns, "controller"), true},
		{pod(ns, "web"), false},
		{pod("elsewhere", "controller"), false},
	} {
		if got := r.watched(tc.pod); got != tc.want {
			t.Errorf("%s/%s: %v; want %v", tc.pod.Namespace, tc.pod.Labels["app"], got, tc.want)
		}
	}
}

// TestManagerCacheSeesTheControllersPods checks the reconciler through the
// cache the controller's manager is given, not a direct client: a cache
// limited to agent pods once hid the controller's own pods, so slots never
// avoided them and no replica was ever evicted, while tests on a direct
// client passed.
func TestManagerCacheSeesTheControllersPods(t *testing.T) {
	h := newHarness(t, "cache")
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	c, err := cache.New(restConfig, cache.Options{Scheme: testScheme, ByObject: CacheOptions(ns).ByObject})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = c.Start(ctx) }()
	if !c.WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}
	cached, err := client.New(restConfig, client.Options{Scheme: testScheme, Cache: &client.CacheOptions{Reader: c}})
	if err != nil {
		t.Fatal(err)
	}
	h.r.Client = cached
	h.r.ControllerSelector = labels.SelectorFromSet(labels.Set{"app": "controller-cache"})
	h.node("cache-a", "us-east-2a")
	h.agent("cache", "cache-a")
	h.controllerPod("cache", "ctl-cache", "cache-a")

	deadline := time.Now().Add(10 * time.Second)
	for {
		pods, err := h.r.controllerPods(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(pods) == 1 && pods[0].Node == "cache-a" && pods[0].Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("through the manager's cache the controller sees its pods as %+v; want ctl-cache on cache-a, ready", pods)
		}
		time.Sleep(100 * time.Millisecond)
	}
	var agents corev1.PodList
	if err := cached.List(ctx, &agents, client.InNamespace(ns), client.MatchingLabelsSelector{Selector: h.r.AgentSelector}); err != nil || len(agents.Items) != 1 {
		t.Fatalf("agents through the cache: %d, %v; want the one agent", len(agents.Items), err)
	}
}

func TestFullNodeIsSkippedAndNamed(t *testing.T) {
	h := newHarness(t, "full")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	h.node("full-1", "us-east-2a")
	h.agent("full", "full-1")
	h.cloud.full = map[string]bool{"i-full-1": true}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}

	// The only node refuses the attach; the error is returned for a retry.
	if _, err := h.r.Reconcile(h.ctx, request); !errors.Is(err, cloud.ErrNoFreeDeviceIndex) {
		t.Fatalf("want the attach failure, got %v", err)
	}
	if p := h.pod("agent-full-1"); p.Labels[v1.LabelGateway] != "" || p.Annotations[v1.AnnotationGateway] != "" {
		t.Fatalf("a refused attach left the agent a gateway: %v %v", p.Labels, p.Annotations)
	}

	// The next pass skips the full node and says why.
	h.reconcile()
	if s := h.slotState(); s.State != v1.SlotUnschedulable || !strings.Contains(s.Reason, "full-1: no free network interface slot") {
		t.Fatalf("status %+v", s)
	}

	// Another node in the zone takes the slot.
	h.node("full-2", "us-east-2a")
	h.agent("full", "full-2")
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-full-2" {
		t.Fatalf("slot on %q, want i-full-2", h.cloud.instanceOf("eni-1"))
	}

	// Once the avoid window passes, the full node is a candidate again.
	h.now = h.now.Add(DefaultAvoidFor + time.Second)
	if why := h.r.avoided(h.now)["full-1"]; why != "" {
		t.Fatalf("still avoided: %q", why)
	}
}

func TestFullNodeAvoidWindowIsConfigurable(t *testing.T) {
	h := newHarness(t, "fullwin")
	h.r.AvoidFor = 2 * time.Minute
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle"}})
	h.node("fullwin-1", "us-east-2a")
	h.agent("fullwin", "fullwin-1")
	h.cloud.full = map[string]bool{"i-fullwin-1": true}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}

	refused := h.now
	if _, err := h.r.Reconcile(h.ctx, request); !errors.Is(err, cloud.ErrNoFreeDeviceIndex) {
		t.Fatalf("want the attach failure, got %v", err)
	}
	if why := h.r.avoided(refused.Add(h.r.AvoidFor - time.Second))["fullwin-1"]; why == "" {
		t.Fatal("the full node is not avoided within the configured window")
	}
	if why := h.r.avoided(refused.Add(h.r.AvoidFor + time.Second))["fullwin-1"]; why != "" {
		t.Fatalf("still avoided past the configured window: %q", why)
	}

	// Freed and past the window, the next pass attaches the slot to it.
	h.cloud.full = nil
	h.now = refused.Add(h.r.AvoidFor + time.Second)
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-fullwin-1" {
		t.Fatalf("slot on %q, want i-fullwin-1", h.cloud.instanceOf("eni-1"))
	}
}

func TestAgentRolloutKeepsTheSlot(t *testing.T) {
	h := newHarness(t, "rollout")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "rollout"}})
	h.node("ro-1", "us-east-2a")
	h.node("ro-2", "us-east-2a")
	h.agent("rollout", "ro-1")
	h.agent("rollout", "ro-2")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	old := h.pod("agent-ro-1")
	old.Status.Conditions = append(old.Status.Conditions, corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage("eni-1")})
	if err := k8s.Status().Update(h.ctx, old); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	status := func() v1.SlotStatus {
		t.Helper()
		p := &v1.EgressPool{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: "rollout"}, p); err != nil {
			t.Fatal(err)
		}
		return p.Status.Slots[0]
	}
	if s := status(); s.State != v1.SlotActive || s.Node != "ro-1" {
		t.Fatalf("status %+v", s)
	}

	// The DaemonSet deletes the old pod. With no kubelet it stays
	// terminating, as it does while the agent shuts down.
	if err := k8s.Delete(h.ctx, old); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(5 * time.Second)
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-ro-1" {
		t.Fatal("the slot moved while the agent restarted")
	}
	if s := status(); s.State != v1.SlotActive || !strings.Contains(s.Reason, "restarting") {
		t.Fatalf("status %+v", s)
	}
	if p := h.pod("agent-ro-1"); p.Annotations[v1.AnnotationGateway] == "" {
		t.Fatal("the terminating agent's assignment was cleared")
	}

	// Its replacement gets the assignment.
	repl := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-ro-1-new", Namespace: ns, Labels: map[string]string{"app": "agent-rollout"}},
		Spec:       corev1.PodSpec{NodeName: "ro-1", Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
	}
	h.create(repl)
	repl.Status.Phase = corev1.PodRunning
	if err := k8s.Status().Update(h.ctx, repl); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(5 * time.Second)
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-ro-1" || h.pod("agent-ro-1-new").Annotations[v1.AnnotationGateway] == "" {
		t.Fatal("the replacement agent did not take over the slot")
	}
	// While it comes up on the slot, the slot stays Active: the gateway's
	// kernel state carried its traffic throughout.
	for range 2 {
		if s := status(); s.State != v1.SlotActive || s.Node != "ro-1" {
			t.Fatalf("status while the replacement comes up %+v", s)
		}
		h.reconcile()
	}

	// An agent that does not come back within the grace loses the slot.
	if err := k8s.Delete(h.ctx, repl); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if h.cloud.instanceOf("eni-1") != "i-ro-1" {
		t.Fatal("the slot moved at once")
	}
	h.now = h.now.Add(AgentRestartGrace + time.Second)
	h.reconcile()
	if h.cloud.instanceOf("eni-1") == "i-ro-1" {
		t.Fatal("the slot stayed past the grace")
	}
}

func TestCloudErrorCarriesTheIdentityHint(t *testing.T) {
	h := newHarness(t, "hint")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "hint"}})
	h.r.IdentityHint = "this pod has no workload identity"
	h.cloud.failNext = errors.New("no EC2 IMDS role found")
	_, err := h.r.Reconcile(h.ctx, request)
	if err == nil || !strings.Contains(err.Error(), "no EC2 IMDS role found") || !strings.HasSuffix(err.Error(), "(this pod has no workload identity)") {
		t.Fatalf("error %v", err)
	}
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "hint"}, p); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionCloudAccess); c == nil || !strings.Contains(c.Message, "no workload identity") {
		t.Fatalf("cloud access condition %+v lacks the hint", c)
	}
}

func TestCloudErrorNamesTheIdentity(t *testing.T) {
	h := newHarness(t, "errors")
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "errors"}})
	pool := func() *v1.EgressPool {
		p := &v1.EgressPool{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: "errors"}, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	h.cloud.failNext = errors.New("UnauthorizedOperation")
	_, err := h.r.Reconcile(h.ctx, request)
	if err == nil || !strings.Contains(err.Error(), "system:serviceaccount:natterjack-system:natterjack-controller") {
		t.Fatalf("error %v", err)
	}
	if h.r.Health.Check(nil) == nil {
		t.Fatal("readiness must fail while the cloud API fails")
	}
	// The pool carries the same message, so kubectl and doctor show it.
	c := meta.FindStatusCondition(pool().Status.Conditions, v1.ConditionCloudAccess)
	if c == nil || c.Status != metav1.ConditionFalse || c.Message != err.Error() {
		t.Fatalf("cloud access condition %+v, want false with %q", c, err)
	}
	h.reconcile()
	if h.r.Health.Check(nil) != nil {
		t.Fatal("readiness must recover")
	}
	if c := meta.FindStatusCondition(pool().Status.Conditions, v1.ConditionCloudAccess); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("cloud access condition %+v, want true after recovery", c)
	}
}

func TestPolicyAcceptance(t *testing.T) {
	r := &PolicyReconciler{Client: k8s}
	ctx := context.Background()
	pol := &v1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns}, Spec: v1.EgressPolicySpec{PoolName: "accept", PodSelector: &metav1.LabelSelector{}}}
	if err := k8s.Create(ctx, pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8s.Delete(ctx, pol) })
	req := client.ObjectKeyFromObject(pol)

	check := func(want metav1.ConditionStatus, reason string) {
		t.Helper()
		if _, err := r.reconcileNamespaced(ctx, reconcile.Request{NamespacedName: req}); err != nil {
			t.Fatal(err)
		}
		got := &v1.EgressPolicy{}
		if err := k8s.Get(ctx, req, got); err != nil {
			t.Fatal(err)
		}
		c := meta.FindStatusCondition(got.Status.Conditions, v1.ConditionAccepted)
		if c == nil || c.Status != want || c.Reason != reason {
			t.Fatalf("accepted %+v", c)
		}
	}
	check(metav1.ConditionFalse, "PoolNotFound")
	p := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "accept"}}
	if err := k8s.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8s.Delete(ctx, p) })
	if got := r.namespacedFor(ctx, p); len(got) != 1 || got[0].NamespacedName != req {
		t.Fatalf("pool change did not map to the policy: %v", got)
	}
	check(metav1.ConditionTrue, "PoolFound")

	// The pool allows only labeled namespaces: the policy's is not, until
	// it is labeled, and a namespace change maps to its policies.
	p.Spec.AllowedNamespaces = &metav1.LabelSelector{MatchLabels: map[string]string{"egress-pool/accept": "yes"}}
	if err := k8s.Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	check(metav1.ConditionFalse, "NamespaceNotAllowed")
	nsObj := &corev1.Namespace{}
	if err := k8s.Get(ctx, client.ObjectKey{Name: ns}, nsObj); err != nil {
		t.Fatal(err)
	}
	if got := r.inNamespace(ctx, nsObj); !slices.ContainsFunc(got, func(q reconcile.Request) bool { return q.NamespacedName == req }) {
		t.Fatalf("a namespace change did not map to its policy: %v", got)
	}
	if nsObj.Labels == nil {
		nsObj.Labels = map[string]string{}
	}
	nsObj.Labels["egress-pool/accept"] = "yes"
	if err := k8s.Update(ctx, nsObj); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		delete(nsObj.Labels, "egress-pool/accept")
		_ = k8s.Update(ctx, nsObj)
	})
	check(metav1.ConditionTrue, "PoolFound")
	// A selector that does not parse allows no namespace.
	p.Spec.AllowedNamespaces = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "egress-pool/accept", Operator: "Exists", Values: []string{"no"}}}}
	if err := k8s.Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	check(metav1.ConditionFalse, "NamespaceNotAllowed")

	cp := &v1.ClusterEgressPolicy{ObjectMeta: metav1.ObjectMeta{Name: "nodes"}, Spec: v1.ClusterEgressPolicySpec{PoolName: "accept", NodeTraffic: true}}
	if err := k8s.Create(ctx, cp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8s.Delete(ctx, cp) })
	if _, err := r.reconcileCluster(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cp)}); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Get(ctx, client.ObjectKeyFromObject(cp), cp); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(cp.Status.Conditions, v1.ConditionAccepted) {
		t.Fatalf("cluster policy %+v; want Accepted, as a pool's allowedNamespaces does not limit cluster policies", cp.Status)
	}
}

func TestUnclaimedSlotOnClusterNodeIsDetached(t *testing.T) {
	h := newHarness(t, "unclaimed")
	h.node("uc-1", "us-east-2b")
	h.agent("unclaimed", "uc-1")
	// Tagged for a pool that does not exist, and attached to a cluster node.
	h.cloud.slots["eni-orphan"] = &cloud.Slot{
		ID: "eni-orphan", Zone: "us-east-2b", Instance: "i-uc-1", InstanceInCluster: true,
		Tags: map[string]string{v1.TagPool: "deleted"},
	}
	h.reconcile()
	if h.cloud.instanceOf("eni-orphan") != "" {
		t.Fatal("a slot no EgressPool claims must not stay on a cluster node")
	}
}

// A GatewayLoadBalancer pool is held by a finalizer until its targets are
// deregistered: deleted, the load balancer must not keep sending flows to
// addresses no gateway serves. Leaving the mode deregisters them too.
func TestLoadBalancerPoolDeregistersItsTargets(t *testing.T) {
	h := newHarness(t, "lbfinal")
	lbSpec := v1.EgressPoolSpec{RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: lbARN, HealthCheckPort: 6088}}
	pool := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbfinal"}, Spec: lbSpec}
	if err := k8s.Create(h.ctx, pool); err != nil {
		t.Fatal(err)
	}
	get := func() (*v1.EgressPool, bool) {
		t.Helper()
		p := &v1.EgressPool{}
		err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbfinal"}, p)
		if apierrors.IsNotFound(err) {
			return nil, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return p, true
	}
	h.cloud.slots["eni-lb"] = &cloud.Slot{ID: "eni-lb", Zone: "us-east-1a", TargetIP: "10.0.1.20", SecondaryIPs: []string{"10.0.1.20"}, Tags: map[string]string{}}
	h.cloud.registered = map[string]bool{"10.0.1.20": true, "10.0.1.99": true} // .99 is not this cluster's

	h.reconcile()
	p, _ := get()
	if !slices.Contains(p.Finalizers, targetsFinalizer) || p.Annotations[AnnotationTargetGroup] != lbARN {
		t.Fatalf("pool not held for its targets: finalizers %v annotations %v", p.Finalizers, p.Annotations)
	}

	// Out of the mode: deregistered and released.
	p.Spec = v1.EgressPoolSpec{}
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	p, _ = get()
	if slices.Contains(p.Finalizers, targetsFinalizer) || h.cloud.registered["10.0.1.20"] || !h.cloud.registered["10.0.1.99"] {
		t.Fatalf("leaving the mode: finalizers %v, registered %v; want this cluster's target deregistered and the pool released", p.Finalizers, h.cloud.registered)
	}

	// Back in the mode, then deleted: deregistered, then gone.
	p.Spec = lbSpec
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.cloud.registered["10.0.1.20"] = true
	h.reconcile()
	if err := k8s.Delete(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, ok := get(); !ok {
		t.Fatal("the pool was deleted without waiting for its targets")
	}
	h.reconcile()
	if _, ok := get(); ok {
		t.Fatal("the pool is still there after its targets were deregistered")
	}
	if h.cloud.registered["10.0.1.20"] {
		t.Fatalf("registered %v after the pool was deleted", h.cloud.registered)
	}
}

// Two pools behind one target group: the older keeps it and the other is
// refused, with a condition and one Warning event. Deleting or switching
// either pool deregisters only its own slots' targets, never the other
// pool's in the shared group.
func TestPoolsInOneTargetGroup(t *testing.T) {
	h := newHarness(t, "lbshare")
	rec := h.r.Recorder.(*events.FakeRecorder)
	spec := func(p string) v1.EgressPoolSpec {
		return v1.EgressPoolSpec{
			RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: lbARN, HealthCheckPort: 6088},
			Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: p}},
		}
	}
	a := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbshare-a"}, Spec: spec("a")}
	h.create(a)
	b := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbshare-b"}, Spec: spec("b")}
	h.create(b)
	get := func(name string) (*v1.EgressPool, bool) {
		t.Helper()
		p := &v1.EgressPool{}
		err := k8s.Get(h.ctx, client.ObjectKey{Name: name}, p)
		if apierrors.IsNotFound(err) {
			return nil, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return p, true
	}
	h.cloud.slots["eni-sa"] = &cloud.Slot{ID: "eni-sa", Zone: "us-east-1a", TargetIP: "10.0.1.21", SecondaryIPs: []string{"10.0.1.21"}, Tags: map[string]string{v1.TagPool: "a"}}
	h.cloud.slots["eni-sb"] = &cloud.Slot{ID: "eni-sb", Zone: "us-east-1a", TargetIP: "10.0.1.22", SecondaryIPs: []string{"10.0.1.22"}, Tags: map[string]string{v1.TagPool: "b"}}
	h.cloud.registered = map[string]bool{"10.0.1.21": true, "10.0.1.22": true}

	h.reconcile()
	h.reconcile()
	pb, _ := get("lbshare-b")
	c := meta.FindStatusCondition(pb.Status.Conditions, v1.ConditionTargetGroupShared)
	if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "lbshare-a") {
		t.Fatalf("pool b's TargetGroupShared condition %+v; want true, naming pool a", c)
	}
	pa, _ := get("lbshare-a")
	if c := meta.FindStatusCondition(pa.Status.Conditions, v1.ConditionTargetGroupShared); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("pool a's TargetGroupShared condition %+v; want false", c)
	}
	if n := drainEvents(rec, "TargetGroupShared"); n != 1 {
		t.Fatalf("%d TargetGroupShared events over two passes; want one", n)
	}

	// Neither pool's gateway serves here, so the planner deregisters pool
	// a's target as well, in a call of its own after the pools settle:
	// the first call is the departing pool's, and holds only its target.
	settled := func(want string) {
		t.Helper()
		if len(h.cloud.deregistered) == 0 || !slices.Equal(h.cloud.deregistered[0], []string{want}) {
			t.Fatalf("deregistered %v; want the departing pool's %s alone first", h.cloud.deregistered, want)
		}
	}

	// Pool b leaves the mode: only its slot's target goes.
	pb.Spec.RouteMode, pb.Spec.GatewayLoadBalancer = v1.RouteModeDirect, nil
	if err := k8s.Update(h.ctx, pb); err != nil {
		t.Fatal(err)
	}
	h.cloud.registered = map[string]bool{"10.0.1.21": true, "10.0.1.22": true}
	h.cloud.deregistered = nil
	h.reconcile()
	settled("10.0.1.22")
	pb, _ = get("lbshare-b")
	if meta.FindStatusCondition(pb.Status.Conditions, v1.ConditionTargetGroupShared) != nil || meta.FindStatusCondition(pb.Status.Conditions, v1.ConditionUntargetedSlots) != nil {
		t.Fatalf("a Direct pool keeps load balancer conditions: %+v", pb.Status.Conditions)
	}

	// Back in the mode, then pool a is deleted: only its slot's target goes.
	pb.Spec = spec("b")
	if err := k8s.Update(h.ctx, pb); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	pa, _ = get("lbshare-a")
	if err := k8s.Delete(h.ctx, pa); err != nil {
		t.Fatal(err)
	}
	h.cloud.registered = map[string]bool{"10.0.1.21": true, "10.0.1.22": true}
	h.cloud.deregistered = nil
	h.reconcile()
	if _, ok := get("lbshare-a"); ok {
		t.Fatal("pool a is still there after its targets were deregistered")
	}
	settled("10.0.1.21")
	// Pool b keeps the group now.
	h.reconcile()
	pb, _ = get("lbshare-b")
	if c := meta.FindStatusCondition(pb.Status.Conditions, v1.ConditionTargetGroupShared); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("pool b's TargetGroupShared condition %+v once alone; want false", c)
	}
}

// A slot of a GatewayLoadBalancer pool without a target address is named in
// a condition and one Warning event, though its gateway may report serving.
func TestUntargetedSlotIsReported(t *testing.T) {
	h := newHarness(t, "lbuntargeted")
	rec := h.r.Recorder.(*events.FakeRecorder)
	pool := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbuntargeted"}, Spec: v1.EgressPoolSpec{
		RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: lbARN, HealthCheckPort: 6088},
		Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: "untargeted"}},
	}}
	h.create(pool)
	h.cloud.slots["eni-ut"] = &cloud.Slot{ID: "eni-ut", Zone: "us-east-1a", Tags: map[string]string{v1.TagPool: "untargeted"}}
	h.reconcile()
	h.reconcile()
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbuntargeted"}, p); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionUntargetedSlots)
	if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "eni-ut: no natterjack.io/target-ip tag") {
		t.Fatalf("UntargetedSlots %+v; want true, naming eni-ut", c)
	}
	if n := drainEvents(rec, "NoTargetAddress"); n != 1 {
		t.Fatalf("%d NoTargetAddress events over two passes; want one", n)
	}
	// Tagged and holding its address: the condition clears.
	h.cloud.slots["eni-ut"].TargetIP, h.cloud.slots["eni-ut"].SecondaryIPs = "10.0.1.30", []string{"10.0.1.30"}
	h.reconcile()
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbuntargeted"}, p); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionUntargetedSlots); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("UntargetedSlots %+v once tagged; want false", c)
	}
}

// A route table that sends traffic to a slot but lacks this cluster's routes
// tag (Terraform's next apply stripped it, say) makes the pool say so, in a
// condition and once in a Warning event, instead of failover silently
// stopping. Tagging the table again clears the condition.
func TestRouteTablesUntaggedIsReported(t *testing.T) {
	h := newHarness(t, "untagged")
	rec := h.r.Recorder.(*events.FakeRecorder)
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "untagged"}})
	route := cloud.Route{Table: "rtb-1", Destination: "0.0.0.0/0"}
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", RouteTarget: true, Routes: []cloud.Route{route}, Tags: map[string]string{}}
	condition := func() metav1.Condition {
		t.Helper()
		p := &v1.EgressPool{}
		if err := k8s.Get(h.ctx, client.ObjectKey{Name: "untagged"}, p); err != nil {
			t.Fatal(err)
		}
		c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionRouteTablesUntagged)
		if c == nil {
			t.Fatalf("no %s condition: %+v", v1.ConditionRouteTablesUntagged, p.Status.Conditions)
		}
		return *c
	}
	warnings := func() []string {
		var out []string
		for {
			select {
			case e := <-rec.Events:
				if strings.Contains(e, "RouteTablesUntagged") {
					out = append(out, e)
				}
				continue
			default:
			}
			return out
		}
	}

	// Tagged: nothing to report.
	h.reconcile()
	if c := condition(); c.Status != metav1.ConditionFalse {
		t.Fatalf("tagged table: %+v", c)
	}
	if w := warnings(); len(w) != 0 {
		t.Fatalf("tagged table warned: %v", w)
	}

	// The tag is stripped: the route is no longer the controller's to move.
	setRoutes := func(routes, untagged []cloud.Route) {
		h.cloud.mu.Lock()
		defer h.cloud.mu.Unlock()
		h.cloud.slots["eni-1"].Routes, h.cloud.slots["eni-1"].UntaggedRoutes = routes, untagged
	}
	setRoutes(nil, []cloud.Route{route})
	h.reconcile()
	if c := condition(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "rtb-1 (0.0.0.0/0 to eni-1)") {
		t.Fatalf("stripped tag: %+v", c)
	}
	if w := warnings(); len(w) != 1 || !strings.HasPrefix(w[0], corev1.EventTypeWarning) || !strings.Contains(w[0], "rtb-1") {
		t.Fatalf("stripped tag: events %v; want one Warning naming rtb-1", w)
	}
	// Once per change, not once per reconcile.
	h.reconcile()
	if w := warnings(); len(w) != 0 {
		t.Fatalf("repeated warning: %v", w)
	}

	// Tagged again.
	setRoutes([]cloud.Route{route}, nil)
	h.reconcile()
	if c := condition(); c.Status != metav1.ConditionFalse {
		t.Fatalf("tagged again: %+v", c)
	}
	if w := warnings(); len(w) != 0 {
		t.Fatalf("tagged again warned: %v", w)
	}
}

// A registered target ELBv2 reports as unused (the zone left the load
// balancer, or no listener uses the group) is still deregistered when its
// pool leaves the mode, before the pool is released.
func TestUnusedTargetIsDeregisteredWhenThePoolLeaves(t *testing.T) {
	h := newHarness(t, "lbunused")
	pool := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbunused"}, Spec: v1.EgressPoolSpec{
		RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: lbARN, HealthCheckPort: 6088},
		Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: "unused"}},
	}}
	h.create(pool)
	h.cloud.slots["eni-un"] = &cloud.Slot{ID: "eni-un", Zone: "us-east-1a", TargetIP: "10.0.1.40", SecondaryIPs: []string{"10.0.1.40"}, Tags: map[string]string{v1.TagPool: "unused"}}
	h.reconcile()
	h.cloud.registered = map[string]bool{"10.0.1.40": true}
	h.cloud.health = map[string]string{"10.0.1.40": "unused"}
	h.cloud.deregistered = nil
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbunused"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.RouteMode, p.Spec.GatewayLoadBalancer = v1.RouteModeDirect, nil
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if h.cloud.registered["10.0.1.40"] || len(h.cloud.deregistered) != 1 || !slices.Equal(h.cloud.deregistered[0], []string{"10.0.1.40"}) {
		t.Fatalf("registered %v, deregistered %v; want the unused target deregistered", h.cloud.registered, h.cloud.deregistered)
	}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbunused"}, p); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(p.Finalizers, targetsFinalizer) {
		t.Fatal("pool still held")
	}
}

// A pool naming a target group that does not exist is told so in a
// condition and one Warning event; the reconcile itself succeeds, as no
// retry fixes it.
func TestMissingTargetGroupIsReported(t *testing.T) {
	h := newHarness(t, "lbmissing")
	rec := h.r.Recorder.(*events.FakeRecorder)
	const other = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/gone/fedcba9876543210"
	pool := &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "lbmissing"}, Spec: v1.EgressPoolSpec{
		RouteMode: v1.RouteModeGatewayLoadBalancer, GatewayLoadBalancer: &v1.GatewayLoadBalancerSpec{TargetGroupARN: other, HealthCheckPort: 6088},
		Discovery: v1.Discovery{ExtraTags: map[string]string{v1.TagPool: "missing"}},
	}}
	h.create(pool)
	h.reconcile()
	h.reconcile()
	p := &v1.EgressPool{}
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbmissing"}, p); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing)
	if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "does not exist") {
		t.Fatalf("TargetGroupMissing %+v; want true, saying it does not exist", c)
	}
	if n := drainEvents(rec, "TargetGroupMissing"); n != 1 {
		t.Fatalf("%d TargetGroupMissing events over two passes; want one", n)
	}
	p.Spec.GatewayLoadBalancer.TargetGroupARN = lbARN
	if err := k8s.Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if err := k8s.Get(h.ctx, client.ObjectKey{Name: "lbmissing"}, p); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, v1.ConditionTargetGroupMissing); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("TargetGroupMissing %+v once the group exists; want false", c)
	}
}
