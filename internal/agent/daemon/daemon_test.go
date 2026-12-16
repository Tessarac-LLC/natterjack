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
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
)

const ns = "natterjack"

var (
	k8s        client.Client
	restCfg    *rest.Config
	testScheme *runtime.Scheme
)

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		println("KUBEBUILDER_ASSETS is not set; run `make test`")
		os.Exit(1)
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "config", "crd")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		panic(err)
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := v1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	restCfg, testScheme = cfg, scheme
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

// fakeDataplane records what the agent applies.
type fakeDataplane struct {
	mu      sync.Mutex
	applied []agent.Desired
	status  dataplane.Status
	fail    error
	dialed  []string
	// healthy is what the load balancer's health check would answer;
	// healthSet whether the agent ever set it.
	healthy, healthSet bool
	// onApply, if set, runs at each Apply, before it returns.
	onApply func()
	// inUse are the marks MarksInUse says flows carry; marksAsked what it
	// was asked.
	inUse      map[uint32]bool
	marksAsked [][]uint32
}

func (f *fakeDataplane) MarksInUse(marks []uint32) (map[uint32]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marksAsked = append(f.marksAsked, slices.Clone(marks))
	if f.fail != nil {
		return nil, f.fail
	}
	out := map[uint32]bool{}
	for _, m := range marks {
		out[m] = f.inUse[m]
	}
	return out, nil
}

func (f *fakeDataplane) SetHealthy(h bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.healthy, f.healthSet = h, true
}

func (f *fakeDataplane) health() (healthy, set bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.healthy, f.healthSet
}

func (f *fakeDataplane) Apply(want *agent.Desired) (dataplane.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, *want)
	if f.onApply != nil {
		f.onApply()
	}
	return f.status, f.fail
}

func (*fakeDataplane) WireGuardKey() string { return "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" }

func (*fakeDataplane) ListenPorts() []uint16 { return []uint16{6081, 6181} }

func (*fakeDataplane) NodeIPv4(internal netip.Addr) (netip.Addr, error) {
	if internal.Is4() {
		return internal, nil
	}
	return netip.MustParseAddr("10.99.0.195"), nil
}

func (f *fakeDataplane) DialGateway(_ context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dialed = append(f.dialed, network+" "+addr)
	return nil, errors.New("not used")
}

func (f *fakeDataplane) last() agent.Desired {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied[len(f.applied)-1]
}

func create(t *testing.T, obj client.Object) {
	t.Helper()
	if err := k8s.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
}

func node(t *testing.T, name, addr string) {
	t.Helper()
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{corev1.LabelTopologyZone: "zone-a"}}}
	create(t, n)
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr}}
	if err := k8s.Status().Update(t.Context(), n); err != nil {
		t.Fatal(err)
	}
}

var agentLabels = map[string]string{"app.kubernetes.io/name": "natterjack-agent", "app.kubernetes.io/component": "agent"}

func agentPod(t *testing.T, nodeName string, gw *v1.Gateway) *corev1.Pod {
	t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "agent-" + nodeName, Labels: map[string]string{}, Annotations: map[string]string{}},
		Spec:       corev1.PodSpec{NodeName: nodeName, HostNetwork: true, Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
	}
	for k, v := range agentLabels {
		p.Labels[k] = v
	}
	if gw != nil {
		raw, err := json.Marshal(gw)
		if err != nil {
			t.Fatal(err)
		}
		p.Labels[v1.LabelGateway], p.Labels[v1.LabelPool] = "true", gw.Pool
		p.Annotations[v1.AnnotationGateway] = string(raw)
	}
	create(t, p)
	return p
}

func condition(t *testing.T, name string) *corev1.PodCondition {
	t.Helper()
	return podCondition(t, name, v1.ConditionGatewayReady)
}

func podCondition(t *testing.T, name string, typ corev1.PodConditionType) *corev1.PodCondition {
	t.Helper()
	p := &corev1.Pod{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: name}, p); err != nil {
		t.Fatal(err)
	}
	for i := range p.Status.Conditions {
		if p.Status.Conditions[i].Type == typ {
			return &p.Status.Conditions[i]
		}
	}
	return nil
}

// selfTests hands out the result of each self-test as the test sends it.
type selfTests chan error

func (s selfTests) run(ctx context.Context, _ agent.Dialer, _ string, _ netip.Addr) error {
	select {
	case err := <-s:
		return err
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // test double
	}
}

func TestGatewayLifecycle(t *testing.T) {
	node(t, "src-1", "10.0.1.50")
	node(t, "gw-1", "10.0.1.10")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{IntervalMilliseconds: 40, FailureThreshold: 5}}})
	gw := v1.Gateway{Pool: "web", SlotID: "eni-1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9", Tunnel: v1.TunnelGeneve}
	self := agentPod(t, "gw-1", &gw)
	// A pod outside the agent selector cannot pose as a gateway.
	impostor := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "impostor", Labels: map[string]string{v1.LabelGateway: "true", v1.LabelPool: "web"}},
		Spec:       corev1.PodSpec{NodeName: "src-1", Containers: []corev1.Container{{Name: "x", Image: "x"}}},
	}
	create(t, impostor)

	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	// No tunnel here: every probe goes unanswered, so the gateway is soon
	// down from this node, at the pool's probe settings.
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("no tunnel in this test")
	}, netip.MustParseAddrPort("169.254.73.2:6086"))
	tests := make(selfTests)
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "gw-1", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: 20 * time.Millisecond,
		SelfTest: tests.run, Resync: time.Minute, Log: logr.Discard(),
		wake: make(chan event.GenericEvent, 1),
	}
	defer a.Close()
	reconcileOnce := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(status corev1.ConditionStatus, reason, msg string) {
		t.Helper()
		c := condition(t, self.Name)
		if c == nil || c.Status != status || c.Reason != reason || (msg != "" && c.Message != msg) {
			t.Fatalf("gateway readiness %+v; want %s %s %q", c, status, reason, msg)
		}
		// A load balancer's health check answers healthy exactly when the
		// gateway reports itself ready.
		if healthy, set := dp.health(); !set || healthy != (status == corev1.ConditionTrue) {
			t.Fatalf("health check healthy=%v (set %v) with readiness %s %s", healthy, set, status, reason)
		}
	}

	reconcileOnce()
	p := &corev1.Pod{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: self.Name}, p); err != nil {
		t.Fatal(err)
	}
	if got := v1.WireGuardKey(p); got != dp.WireGuardKey() {
		t.Fatalf("published WireGuard key %q, want the node's %q", got, dp.WireGuardKey())
	}
	if got := v1.TunnelPorts(p); !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("published tunnel ports %v; want 6081,6181", got)
	}
	if down, _, ok := v1.GatewaysDown(p); !ok || len(down) != 0 {
		t.Fatalf("published gateways down %v (published %v); want none, published", down, ok)
	}
	d := dp.last()
	if d.Gateway == nil || d.Gateway.SlotID != "eni-1" || d.Gateway.Public != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("gateway role %+v", d.Gateway)
	}
	if len(d.Gateways) != 1 || d.Gateways[0x00010000] != netip.MustParseAddr("10.0.1.10") {
		t.Fatalf("gateways %v; want only the agent gateway, not the impostor", d.Gateways)
	}
	want(corev1.ConditionFalse, "SelfTestPending", "")

	// One pass is not enough: a fresh attachment can pass once and then
	// drop the next flow. A failure starts the count again.
	tests <- nil
	tests <- nil
	reconcileOnce()
	want(corev1.ConditionFalse, "SelfTestPending", "")
	boom := errors.New("checkip unreachable")
	tests <- boom
	<-a.wake
	reconcileOnce()
	want(corev1.ConditionFalse, "SelfTestFailed", boom.Error())
	tests <- nil
	tests <- nil
	reconcileOnce()
	want(corev1.ConditionFalse, "SelfTestPending", "")

	// Three passes in a row: the gateway is ready, for this slot only.
	tests <- nil
	<-a.wake
	reconcileOnce()
	want(corev1.ConditionTrue, "Serving", v1.GatewayReadyMessage("eni-1"))

	// One failed self-test is not enough to leave service; three are.
	tests <- boom
	tests <- boom
	reconcileOnce()
	want(corev1.ConditionTrue, "Serving", "")
	tests <- boom
	<-a.wake
	reconcileOnce()
	want(corev1.ConditionFalse, "SelfTestFailed", boom.Error())
	tests <- nil
	<-a.wake
	reconcileOnce()
	want(corev1.ConditionTrue, "Serving", "")

	// Probes through the (absent) tunnel fail, at the pool's settings.
	deadline := time.Now().Add(2 * time.Second)
	for !prober.Down()[netip.MustParseAddr("10.0.1.10")] {
		if time.Now().After(deadline) {
			t.Fatal("unanswered probes never marked the gateway down")
		}
		time.Sleep(10 * time.Millisecond)
	}
	reconcileOnce()
	if d := dp.last(); len(d.Failed) != 1 {
		t.Fatalf("failed marks %v; flows pinned to a down gateway must be flushed", d.Failed)
	}

	// Draining: not ready for new flows.
	self = &corev1.Pod{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: "agent-gw-1"}, self); err != nil {
		t.Fatal(err)
	}
	self.Annotations[v1.AnnotationDrainStarted] = time.Now().UTC().Format(time.RFC3339)
	if err := k8s.Update(t.Context(), self); err != nil {
		t.Fatal(err)
	}
	reconcileOnce()
	want(corev1.ConditionFalse, "Draining", "")

	// Unassigned: the condition says so and probes go unanswered.
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: ns, Name: "agent-gw-1"}, self); err != nil {
		t.Fatal(err)
	}
	delete(self.Annotations, v1.AnnotationGateway)
	delete(self.Annotations, v1.AnnotationDrainStarted)
	delete(self.Labels, v1.LabelGateway)
	delete(self.Labels, v1.LabelPool)
	if err := k8s.Update(t.Context(), self); err != nil {
		t.Fatal(err)
	}
	reconcileOnce()
	want(corev1.ConditionFalse, "NotAssigned", "")
	if dp.last().Gateway != nil {
		t.Fatal("an unassigned agent kept its gateway role")
	}

	// A failed apply is reported and retried.
	dp.fail = errors.New("nftables: operation not permitted")
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err == nil {
		t.Fatal("apply failure not returned for retry")
	}
	want(corev1.ConditionFalse, "ApplyFailed", "")
}

func TestNonGatewayReportsOnlyItsDataPath(t *testing.T) {
	node(t, "plain-1", "10.0.1.60")
	self := agentPod(t, "plain-1", nil)
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	dp := &fakeDataplane{}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
			return nil, errors.New("no tunnel in this test")
		}, netip.AddrPort{}),
		Node: "plain-1", Namespace: ns, Pod: self.Name, Resync: time.Minute, Log: logr.Discard(),
	}
	defer a.Close()
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if c := condition(t, self.Name); c != nil {
		t.Fatalf("an agent that never served wrote %+v", c)
	}
	if c := podCondition(t, self.Name, v1.ConditionDataplaneReady); c == nil || c.Status != corev1.ConditionTrue || c.Reason != "Applied" {
		t.Fatalf("data path condition %+v, want true after an apply", c)
	}
	if err := a.Ready(nil); err != nil {
		t.Fatal(err)
	}

	// A failed apply names the error on the pod, where doctor and kubectl
	// find it, and still writes no gateway condition.
	dp.fail = errors.New("net.ipv4.conf.all.rp_filter is 1 (strict)")
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err == nil {
		t.Fatal("apply failure not returned for retry")
	}
	c := podCondition(t, self.Name, v1.ConditionDataplaneReady)
	if c == nil || c.Status != corev1.ConditionFalse || c.Reason != "ApplyFailed" || c.Message != dp.fail.Error() {
		t.Fatalf("data path condition %+v, want false naming the error", c)
	}
	if c := condition(t, self.Name); c != nil {
		t.Fatalf("an agent that never served wrote %+v", c)
	}

	// Recovery flips it back.
	dp.fail = nil
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if c := podCondition(t, self.Name, v1.ConditionDataplaneReady); c == nil || c.Status != corev1.ConditionTrue {
		t.Fatalf("data path condition %+v, want true after recovery", c)
	}
}

func TestRestartedAgentKeepsServing(t *testing.T) {
	node(t, "gw-r", "10.0.1.70")
	gw := v1.Gateway{Pool: "web-r", SlotID: "eni-r", MAC: "02:00:00:00:00:0a", PrivateIP: "10.0.9.30", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.30", Tunnel: v1.TunnelGeneve}
	old := agentPod(t, "gw-r", &gw)
	dir := t.TempDir()
	tests := make(selfTests)
	newAgent := func(pod, inherited string, until time.Time) (*Agent, *fakeDataplane) {
		marks, err := agent.NewMarks(0x00ff0000)
		if err != nil {
			t.Fatal(err)
		}
		dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
		a := &Agent{
			Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
			Dataplane: dp, Marks: marks, Prober: agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
				return nil, errors.New("no tunnel in this test")
			}, netip.AddrPort{}),
			Node: "gw-r", Namespace: ns, Pod: pod, Excluded: agent.DefaultExcluded,
			SelfTestURL: "https://checkip.example", SelfTestInterval: time.Hour, SelfTest: tests.run,
			Resync: time.Minute, Log: logr.Discard(), StateDir: dir, Inherited: inherited, InheritUntil: until,
		}
		t.Cleanup(a.Close)
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
		return a, dp
	}
	serving := func(dp *fakeDataplane) string {
		t.Helper()
		if g := dp.last().Gateway; g != nil {
			return g.SlotID
		}
		return ""
	}

	// The serving agent records its assignment.
	_, dp := newAgent(old.Name, "", time.Time{})
	if got := serving(dp); got != "eni-r" {
		t.Fatalf("serving %q, want eni-r", got)
	}
	saved, err := dataplane.LoadRole(dir)
	if err != nil || saved != old.Annotations[v1.AnnotationGateway] {
		t.Fatalf("saved assignment %q, %v; want the pod's", saved, err)
	}

	// Its replacement has no assignment yet and keeps serving the slot.
	fresh := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "agent-gw-r-new", Labels: map[string]string{}},
		Spec:       corev1.PodSpec{NodeName: "gw-r", HostNetwork: true, Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
	}
	for k, v := range agentLabels {
		fresh.Labels[k] = v
	}
	create(t, fresh)
	a, dp := newAgent(fresh.Name, saved, time.Now().Add(time.Minute))
	if got := serving(dp); got != "eni-r" {
		t.Fatalf("the new agent serves %q, want the inherited eni-r", got)
	}
	if got, _ := dataplane.LoadRole(dir); got != saved {
		t.Fatalf("the new agent saved %q, want the inherited assignment kept", got)
	}

	// The controller's assignment on the new pod replaces the inherited one.
	moved := gw
	moved.SlotID, moved.PublicIP = "eni-r2", "203.0.113.31"
	raw, err := json.Marshal(moved)
	if err != nil {
		t.Fatal(err)
	}
	assign := func(gateway, pool, role string) {
		t.Helper()
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(fresh), fresh); err != nil {
			t.Fatal(err)
		}
		fresh.Labels[v1.LabelGateway], fresh.Labels[v1.LabelPool] = gateway, pool
		fresh.Annotations = map[string]string{}
		if role != "" {
			fresh.Annotations[v1.AnnotationGateway] = role
		}
		if err := k8s.Update(t.Context(), fresh); err != nil {
			t.Fatal(err)
		}
	}
	assign("true", moved.Pool, string(raw))
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := serving(dp); got != "eni-r2" {
		t.Fatalf("serving %q after the controller assigned eni-r2", got)
	}
	if a.Inherited != "" {
		t.Fatal("the inherited assignment outlived the controller's")
	}

	// An inheritance past its deadline is not served, and the record goes.
	assign("false", "", "")
	_, dp = newAgent(fresh.Name, saved, time.Now().Add(-time.Second))
	if got := serving(dp); got != "" {
		t.Fatalf("an expired inheritance still serves %q", got)
	}
	if got, _ := dataplane.LoadRole(dir); got != "" {
		t.Fatalf("the record %q outlived the slot", got)
	}
}

// TestReportPathsLogsTransitions checks that a gateway this node cannot reach,
// and a pool sent to another zone, are logged once when they start and once
// when they end.
func TestReportPathsLogsTransitions(t *testing.T) {
	var lines []string
	a := &Agent{Log: funcr.New(func(_, args string) { lines = append(lines, args) }, funcr.Options{})}
	gw := netip.MustParseAddr("10.0.1.10")

	a.reportPaths(map[netip.Addr]bool{gw: true}, []string{"default"})
	a.reportPaths(map[netip.Addr]bool{gw: true}, []string{"default"})
	a.reportPaths(nil, nil)

	want := []string{
		`"level"=0 "msg"="gateway unreachable from this node; new flows avoid it" "gateway"="10.0.1.10"`,
		`"level"=0 "msg"="no live gateway in this node's zone; new flows use other zones" "pool"="default"`,
		`"level"=0 "msg"="gateway reachable again" "gateway"="10.0.1.10"`,
		`"level"=0 "msg"="a gateway in this node's zone is live again; new flows stay in the zone" "pool"="default"`,
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("logged:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestGatewaysPublishedDownAtOnceAndUpAfterAHold(t *testing.T) {
	a := &Agent{}
	gw := netip.MustParseAddr("10.0.0.1")
	t0 := time.Unix(1000, 0)
	if got, next := a.publishedDown(map[netip.Addr]bool{gw: true}, t0); !slices.Equal(got, []netip.Addr{gw}) || next != 0 {
		t.Fatalf("down: published %v, next %v; want it at once", got, next)
	}
	// Back up: still published until the hold ends, with a wake-up for then.
	if got, next := a.publishedDown(nil, t0.Add(3*time.Second)); !slices.Equal(got, []netip.Addr{gw}) || next != 7*time.Second {
		t.Fatalf("up 3s: published %v, next %v; want it held 7s more", got, next)
	}
	// A flap restarts the hold.
	a.publishedDown(map[netip.Addr]bool{gw: true}, t0.Add(5*time.Second))
	if got, _ := a.publishedDown(nil, t0.Add(14*time.Second)); !slices.Equal(got, []netip.Addr{gw}) {
		t.Fatalf("published %v 9s after the flap; want it held", got)
	}
	if got, next := a.publishedDown(nil, t0.Add(15*time.Second)); len(got) != 0 || next != 0 {
		t.Fatalf("after the hold: published %v, next %v; want none", got, next)
	}
}

// TestReportRingsLogsChanges checks that the gateways a pool spreads new
// flows over are logged when they change, and not again while they stay.
func TestReportRingsLogsChanges(t *testing.T) {
	var lines []string
	a := &Agent{Log: funcr.New(func(_, args string) { lines = append(lines, args) }, funcr.Options{})}
	a1, b1 := netip.MustParseAddr("10.0.1.10"), netip.MustParseAddr("10.0.2.10")
	both := agent.Ring(map[netip.Addr]uint32{a1: 1, b1: 2}, netip.Addr{})
	one := agent.Ring(map[netip.Addr]uint32{a1: 1}, netip.Addr{})
	gws := map[uint32]netip.Addr{1: a1, 2: b1}

	a.reportRings(&agent.Desired{Rings: map[string][agent.Buckets]uint32{"default": both}, Gateways: gws})
	a.reportRings(&agent.Desired{Rings: map[string][agent.Buckets]uint32{"default": both}, Gateways: gws})
	a.reportRings(&agent.Desired{Rings: map[string][agent.Buckets]uint32{"default": one}, Gateways: gws})
	a.reportRings(&agent.Desired{Gateways: gws})

	want := []string{
		`"level"=0 "msg"="new flows spread over gateways" "pool"="default" "gateways"="10.0.1.10,10.0.2.10"`,
		`"level"=0 "msg"="new flows spread over gateways" "pool"="default" "gateways"="10.0.1.10"`,
		`"level"=0 "msg"="no gateway for new flows; they use the node's own routes" "pool"="default"`,
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("logged:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// TestConditionClearsItsMessage checks that publishing an empty message
// clears the one before it. A condition's message is omitted from its JSON
// when empty, and a strategic merge patch keeps what it omits: the gateways
// an agent saw down stayed published after they came back, and the
// controller kept route-table traffic off a serving gateway.
func TestConditionClearsItsMessage(t *testing.T) {
	p := agentPod(t, "clears", nil)
	a := &Agent{Client: k8s, Log: logr.Discard()}
	self := func() *corev1.Pod {
		t.Helper()
		got := &corev1.Pod{}
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(p), got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	a.setCondition(t.Context(), self(), v1.ConditionGatewaysDown, true, corev1.ConditionTrue, "Probing2", "172.18.0.4")
	if c := podCondition(t, p.Name, v1.ConditionGatewaysDown); c == nil || c.Message != "172.18.0.4" {
		t.Fatalf("condition %+v; want the gateway published down", c)
	}
	a.setCondition(t.Context(), self(), v1.ConditionGatewaysDown, true, corev1.ConditionTrue, "Probing2", "")
	if c := podCondition(t, p.Name, v1.ConditionGatewaysDown); c == nil || c.Message != "" || c.Reason != "Probing2" {
		t.Fatalf("condition %+v; want the gateway no longer published down", c)
	}
	// An empty reason clears too.
	a.setCondition(t.Context(), self(), v1.ConditionGatewaysDown, true, corev1.ConditionTrue, "", "")
	if c := podCondition(t, p.Name, v1.ConditionGatewaysDown); c == nil || c.Reason != "" {
		t.Fatalf("condition %+v; want its reason cleared", c)
	}
}

// A node's published tunnel ports are remembered through its agent pod's
// replacement, and a finished pod's are never recorded.
func TestRememberPorts(t *testing.T) {
	sel := labels.SelectorFromSet(labels.Set{"app": "agent"})
	a := &Agent{AgentSelector: sel}
	nodes := []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}, {ObjectMeta: metav1.ObjectMeta{Name: "n2"}}}
	agentOn := func(node string, phase corev1.PodPhase, ports ...uint16) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Labels: map[string]string{"app": "agent"}}, Spec: corev1.PodSpec{NodeName: node}}
		p.Status.Phase = phase
		p.Status.Conditions = []corev1.PodCondition{{Type: v1.ConditionTunnelPorts, Status: corev1.ConditionTrue, Message: v1.FormatTunnelPorts(ports)}}
		return p
	}
	now := time.Unix(1000, 0)
	got := a.rememberPorts(nodes, []corev1.Pod{agentOn("n1", corev1.PodRunning, 6081, 6181), agentOn("n2", corev1.PodFailed, 6081, 6181)}, now)
	if !slices.Equal(got["n1"], []uint16{6081, 6181}) || got["n2"] != nil {
		t.Fatalf("remembered %v; want n1's ports and nothing from n2's failed pod", got)
	}
	// n1's agent is replaced: its ports are still known a moment later.
	got = a.rememberPorts(nodes, nil, now.Add(time.Second))
	if !slices.Equal(got["n1"], []uint16{6081, 6181}) {
		t.Fatalf("remembered %v while n1's agent is replaced; want its last ports", got)
	}
}

// The snapshot a reconcile computes from carries the tunnel ports agents
// publish, remembered: the path TestRememberPorts does not take.
func TestSnapshotRemembersTunnelPorts(t *testing.T) {
	node(t, "ports-1", "10.0.1.91")
	p := agentPod(t, "ports-1", nil)
	p.Status.Phase = corev1.PodRunning
	p.Status.Conditions = []corev1.PodCondition{{Type: v1.ConditionTunnelPorts, Status: corev1.ConditionTrue, Message: v1.FormatTunnelPorts([]uint16{6081, 6181})}}
	if err := k8s.Status().Update(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels), Node: "ports-1", Namespace: ns, Pod: p.Name, Log: logr.Discard(),
		Prober: agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) { return nil, errors.New("no tunnel") }, netip.AddrPort{}),
	}
	defer a.Close()
	s, _, err := a.snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.RememberedPorts["ports-1"]; !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("the snapshot remembers ports %v for ports-1; want 6081,6181", got)
	}
}

// A gateway in another zone is probed at most once a second while the
// node's flows stay in its zone; once the pool's ring leaves the zone, which
// the planner decides from readiness, probes and drains (d.CrossZone), even
// with the zone's dead gateway pod still listed, it is probed at the pool's
// rate. A pool slower than a second is not slowed further.
func TestRemoteGatewaysAreProbedLessOften(t *testing.T) {
	mkNode := func(name, zone, ip string) corev1.Node {
		return corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{corev1.LabelTopologyZone: zone}},
			Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}}},
		}
	}
	gw := func(node string) corev1.Pod {
		return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Labels: map[string]string{v1.LabelPool: "p"}}, Spec: corev1.PodSpec{NodeName: node}}
	}
	self := mkNode("self", "a", "10.0.0.1")
	nodes := []corev1.Node{self, mkNode("gw-a", "a", "10.0.0.2"), mkNode("gw-b", "b", "10.0.0.3")}
	pool := func(ms int32) v1.EgressPool {
		return v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{IntervalMilliseconds: ms, FailureThreshold: 3}}}
	}
	local, remote := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	d := &agent.Desired{Gateways: map[uint32]netip.Addr{1 << 16: local, 2 << 16: remote}}
	s := &agent.Snapshot{Node: &self, Nodes: nodes, Gateways: []corev1.Pod{gw("gw-a"), gw("gw-b")}}
	a := &Agent{}

	got := a.targets(s, d, []v1.EgressPool{pool(100)})
	if got[local].Interval != 100*time.Millisecond || got[local].Threshold != 3 {
		t.Fatalf("the zone's own gateway: %+v; want the pool's 100ms and 3", got[local])
	}
	if r := got[remote]; r.Interval != time.Second || r.Threshold != 2 {
		t.Fatalf("a gateway in another zone: %+v; want 1s and 2 misses", r)
	}
	// The zone's gateway is dead but its pod is still listed: the planner
	// already sends the node's flows to zone b, which is probed at full rate.
	d.CrossZone = []string{"p"}
	if r := a.targets(s, d, []v1.EgressPool{pool(100)})[remote]; r.Interval != 100*time.Millisecond || r.Threshold != 3 {
		t.Fatalf("with the node's flows in another zone, its gateway: %+v; want 100ms and 3", r)
	}
	// A pool probing every 2s is not slowed further.
	d.CrossZone = nil
	if r := a.targets(s, d, []v1.EgressPool{pool(2000)})[remote]; r.Interval != 2*time.Second || r.Threshold != 3 {
		t.Fatalf("a 2s pool's remote gateway: %+v; want the pool's 2s and 3 misses", r)
	}
}

// A starting agent withdraws a slot-held claim left from before (its node
// rebooted, say) before it applies anything: until its gateway namespace
// holds the slot again, the slot's untracked security group must come off.
func TestStartWithdrawsTheSlotHeldClaim(t *testing.T) {
	node(t, "gw-h", "10.0.1.71")
	gw := v1.Gateway{Pool: "web-h", SlotID: "eni-h", MAC: "02:00:00:00:00:0b", PrivateIP: "10.0.9.31", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.32", Tunnel: v1.TunnelGeneve}
	p := agentPod(t, "gw-h", &gw)
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionSlotHeld, Status: corev1.ConditionTrue, Reason: "InGatewayNamespace", Message: "eni-h", LastTransitionTime: metav1.NewTime(time.Now().Add(-time.Hour))})
	if err := k8s.Status().Update(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	var atApply []string
	dp.onApply = func() {
		if c := podCondition(t, p.Name, v1.ConditionSlotHeld); c != nil {
			atApply = append(atApply, string(c.Status)+"/"+c.Reason)
		}
	}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
			return nil, errors.New("no tunnel in this test")
		}, netip.AddrPort{}),
		Node: "gw-h", Namespace: ns, Pod: p.Name, Excluded: agent.DefaultExcluded,
		SelfTestURL: "https://checkip.example", SelfTestInterval: time.Hour, SelfTest: make(selfTests).run,
		Resync: time.Minute, Log: logr.Discard(), StateDir: t.TempDir(),
	}
	t.Cleanup(a.Close)
	if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if len(atApply) == 0 || atApply[0] != "False/AgentStarted" {
		t.Fatalf("slot-held at the first apply: %v; want the old claim withdrawn first", atApply)
	}
	if c := podCondition(t, p.Name, v1.ConditionSlotHeld); c == nil || c.Status != corev1.ConditionTrue || c.LastTransitionTime.Before(&metav1.Time{Time: time.Now().Add(-time.Minute)}) {
		t.Fatalf("slot-held after serving: %+v; want a fresh True", c)
	}
}

// A slot whose attachment has long settled when its self-tests start, as
// when its egress address comes home from a stand-in, serves after one pass,
// and is retried quickly until then: nothing answers for its egress address
// while it waits.
func TestSettledSlotServesAfterOneQuickPass(t *testing.T) {
	node(t, "gw-q", "10.0.1.11")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "quick"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{IntervalMilliseconds: 40, FailureThreshold: 5}}})
	gw := v1.Gateway{Pool: "quick", SlotID: "eni-q", MAC: "02:00:00:00:00:0a", PrivateIP: "10.0.9.21", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.10", Tunnel: v1.TunnelGeneve}
	self := agentPod(t, "gw-q", &gw)
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("no tunnel in this test")
	}, netip.MustParseAddrPort("169.254.73.2:6086"))
	tests := make(selfTests)
	calls := make(chan time.Time, 16)
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "gw-q", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: time.Minute,
		SelfTest: func(ctx context.Context, d agent.Dialer, url string, want netip.Addr) error {
			calls <- time.Now()
			return tests.run(ctx, d, url, want)
		},
		Resync: time.Minute, Log: logr.Discard(),
		wake: make(chan event.GenericEvent, 1),
	}
	defer a.Close()
	// The slot has been in the gateway namespace for a minute.
	a.servingSlot, a.servingSince = "eni-q", time.Now().Add(-time.Minute)
	reconcileOnce := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(status corev1.ConditionStatus, reason, msg string) {
		t.Helper()
		c := condition(t, self.Name)
		if c == nil || c.Status != status || c.Reason != reason || (msg != "" && c.Message != msg) {
			t.Fatalf("gateway readiness %+v; want %s %s %q", c, status, reason, msg)
		}
	}

	reconcileOnce()
	want(corev1.ConditionFalse, "SelfTestPending", "waiting for a self-test through the slot")

	// A failed test is retried within selfTestQuickEvery, not a second later.
	first := <-calls
	tests <- errors.New("address not associated yet")
	<-a.wake
	second := <-calls
	if gap := second.Sub(first); gap > selfTestQuickEvery+300*time.Millisecond {
		t.Fatalf("retried after %v; want about %v", gap, selfTestQuickEvery)
	}
	// One pass and it serves.
	tests <- nil
	<-a.wake
	reconcileOnce()
	want(corev1.ConditionTrue, "Serving", v1.GatewayReadyMessage("eni-q"))
}

// A slot that has just moved into the gateway namespace takes new flows only
// once its attachment has settled, however many self-tests it passes before:
// on EKS, replies to some flows a moved interface starts in its first seconds
// never arrive, while its self-tests pass.
func TestMovedSlotServesOnlyOnceSettled(t *testing.T) {
	node(t, "gw-m", "10.0.1.12")
	create(t, &v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "moved"}, Spec: v1.EgressPoolSpec{Probe: v1.Probe{IntervalMilliseconds: 40, FailureThreshold: 5}}})
	gw := v1.Gateway{Pool: "moved", SlotID: "eni-m", MAC: "02:00:00:00:00:0b", PrivateIP: "10.0.9.22", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.11", Tunnel: v1.TunnelGeneve}
	self := agentPod(t, "gw-m", &gw)
	marks, err := agent.NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	prober := agent.NewProber(func(context.Context, uint32, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("no tunnel in this test")
	}, netip.MustParseAddrPort("169.254.73.2:6086"))
	const settle = 6 * time.Second
	tests := make(selfTests)
	dp := &fakeDataplane{status: dataplane.Status{Serving: true}}
	a := &Agent{
		Client: k8s, Agents: k8s, AgentSelector: labels.SelectorFromSet(agentLabels),
		Dataplane: dp, Marks: marks, Prober: prober,
		Node: "gw-m", Namespace: ns, Pod: self.Name,
		Excluded: agent.DefaultExcluded, SelfTestURL: "https://checkip.example", SelfTestInterval: 20 * time.Millisecond,
		SelfTest: tests.run, AttachSettle: settle,
		Resync: time.Minute, Log: logr.Discard(),
		wake: make(chan event.GenericEvent, 1),
	}
	defer a.Close()
	reconcileOnce := func() {
		t.Helper()
		if _, err := a.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	reconcileOnce()
	if c := condition(t, self.Name); c == nil || c.Reason != "SelfTestPending" {
		t.Fatalf("gateway readiness %+v; want SelfTestPending", c)
	}

	// Three passes in a row, and a fourth to be sure the third was counted:
	// still waiting, for the attachment.
	for range 4 {
		tests <- nil
	}
	reconcileOnce()
	c := condition(t, self.Name)
	if elapsed := time.Since(start); elapsed >= settle {
		t.Fatalf("4 passes took %v, longer than the %v this test waits for", elapsed, settle)
	}
	if c == nil || c.Status != corev1.ConditionFalse || c.Reason != "SelfTestPending" || !strings.Contains(c.Message, "attachment to settle") {
		t.Fatalf("gateway readiness %+v after 4 passes in %v; want SelfTestPending, waiting for the attachment to settle", c, time.Since(start))
	}

	// Passing on, it serves once the attachment has settled, not before.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for {
			select {
			case tests <- nil:
			case <-ctx.Done():
				return
			}
		}
	}()
	select {
	case <-a.wake:
	case <-time.After(settle + 5*time.Second):
		t.Fatal("never passed")
	}
	if waited := time.Since(start); waited < settle {
		t.Fatalf("passed after %v; want no sooner than %v", waited, settle)
	}
	reconcileOnce()
	if c := condition(t, self.Name); c == nil || c.Status != corev1.ConditionTrue || c.Reason != "Serving" {
		t.Fatalf("gateway readiness %+v; want Serving", c)
	}
}
