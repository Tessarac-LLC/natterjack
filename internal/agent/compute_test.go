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
	"encoding/json"
	"maps"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

var ip = netip.MustParseAddr

func node(name, zone, addr string) corev1.Node {
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{corev1.LabelTopologyZone: zone}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr}}},
	}
}

// gatewayPod is a gateway of the "web" pool.
func gatewayPod(nodeName string, ready bool) corev1.Pod {
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	slot := "eni-" + nodeName
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "agent-" + nodeName,
			Labels:      map[string]string{v1.LabelGateway: "true", v1.LabelPool: "web"},
			Annotations: map[string]string{v1.AnnotationGateway: `{"pool":"web","slotID":"` + slot + `"}`},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			{Type: v1.ConditionGatewayReady, Status: st, Message: v1.GatewayReadyMessage(slot)},
		}},
	}
}

func pod(ns, name, addr string, lbls map[string]string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: lbls},
		Spec:       corev1.PodSpec{ServiceAccountName: "default"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: addr}, {IP: "fd00::1"}}},
	}
}

func cluster() *Snapshot {
	nodes := []corev1.Node{
		node("a1", "zone-a", "10.0.1.10"), node("a2", "zone-a", "10.0.1.11"),
		node("b1", "zone-b", "10.0.2.10"), node("src", "zone-a", "10.0.1.50"),
	}
	return &Snapshot{
		Node: &nodes[3], Nodes: nodes, Excluded: DefaultExcluded,
		Gateways: []corev1.Pod{gatewayPod("a1", true), gatewayPod("a2", true), gatewayPod("b1", true)},
	}
}

func mustMarks(t *testing.T) *Marks {
	t.Helper()
	m, err := NewMarks(0x00ff0000)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// ringGateways are the gateways in the "web" pool's ring.
func ringGateways(d Desired) []netip.Addr {
	var out []netip.Addr
	for _, m := range d.Rings["web"] {
		out = append(out, d.Gateways[m])
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

func TestRingPrefersOwnZone(t *testing.T) {
	d, problems := Compute(cluster(), mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10"), ip("10.0.1.11")}) {
		t.Fatalf("ring uses %v; want only zone-a gateways", got)
	}
	if len(d.Gateways) != 3 {
		t.Fatalf("every gateway needs a mark so its flows survive: %v", d.Gateways)
	}
	if d.NodeIP != ip("10.0.1.50") || len(d.Nodes) != 4 {
		t.Fatalf("node %v nodes %v", d.NodeIP, d.Nodes)
	}
	if len(d.CrossZone) != 0 {
		t.Fatalf("cross-zone pools %v with live gateways in the zone", d.CrossZone)
	}
}

func TestRingFallsBackAcrossZones(t *testing.T) {
	s := cluster()
	s.Down = map[netip.Addr]bool{ip("10.0.1.10"): true}
	s.Gateways[1].Annotations[v1.AnnotationDrainStarted] = "2026-11-14T00:00:00Z"
	d, _ := Compute(s, mustMarks(t))
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.2.10")}) {
		t.Fatalf("ring uses %v; want the other zone when this zone has no live gateway", got)
	}
	if want := slices.Collect(maps.Keys(d.Rings)); !slices.Equal(d.CrossZone, want) {
		t.Fatalf("cross-zone pools %v, want %v", d.CrossZone, want)
	}
	if len(d.Gateways) != 3 {
		t.Fatal("down and draining gateways keep their marks")
	}
	if len(d.Failed) != 1 || d.Gateways[d.Failed[0]] != ip("10.0.1.10") {
		t.Fatalf("failed marks %v; want only the down gateway's, not the draining one's", d.Failed)
	}
}

// A terminated instance can lose its slot while it still answers probes for
// the rest of its shutdown; its kubelet says so first.
func TestGatewayOnAShuttingDownNodeTakesNoNewFlows(t *testing.T) {
	s := cluster()
	ready := func(status corev1.ConditionStatus, msg string) []corev1.NodeCondition {
		return []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status, Reason: "KubeletNotReady", Message: msg}}
	}
	s.Nodes[0].Status.Conditions = ready(corev1.ConditionFalse, "node is shutting down")
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.11")}) {
		t.Fatalf("ring uses %v; a gateway whose node is shutting down must take no new flows", got)
	}
	if len(d.Gateways) != 3 || len(d.Failed) != 0 {
		t.Fatalf("marks %v failed %v; the gateway keeps its mark and its flows are not flushed", d.Gateways, d.Failed)
	}
	// Any other reason for NotReady, such as a kubelet that lost the API
	// server, says nothing about the slot: the probes decide.
	for _, c := range [][]corev1.NodeCondition{
		ready(corev1.ConditionUnknown, "Kubelet stopped posting node status."),
		ready(corev1.ConditionFalse, "container runtime network not ready"),
		ready(corev1.ConditionTrue, "kubelet is posting ready status"),
	} {
		s.Nodes[0].Status.Conditions = c
		d, _ = Compute(s, mustMarks(t))
		if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10"), ip("10.0.1.11")}) {
			t.Fatalf("Ready %s %q: ring uses %v", c[0].Status, c[0].Message, got)
		}
	}
}

func TestNoLiveGatewayMeansNoRing(t *testing.T) {
	s := cluster()
	for i := range s.Gateways {
		s.Gateways[i].Status.Conditions[1].Status = corev1.ConditionFalse
	}
	// A condition left from the agent's previous slot vouches for nothing.
	s.Gateways[0].Status.Conditions[1] = corev1.PodCondition{Type: v1.ConditionGatewayReady, Status: corev1.ConditionTrue, Message: v1.GatewayReadyMessage("eni-old")}
	d, _ := Compute(s, mustMarks(t))
	if _, ok := d.Rings["web"]; ok {
		t.Fatal("a pool with no ready gateway must have no ring")
	}
}

func TestMarksAreStable(t *testing.T) {
	m := mustMarks(t)
	s := cluster()
	d1, _ := Compute(s, m)
	s.Gateways = s.Gateways[1:]
	d2, _ := Compute(s, m)
	for mark, addr := range d2.Gateways {
		if d1.Gateways[mark] != addr {
			t.Fatalf("mark %#x moved from %v to %v", mark, d1.Gateways[mark], addr)
		}
	}
	if len(d2.Gateways) != 2 {
		t.Fatal("a removed gateway must release its mark")
	}
}

func TestMarksRestoreAndCapacity(t *testing.T) {
	m, err := NewMarks(0x000f0000)
	if err != nil {
		t.Fatal(err)
	}
	m.Restore(map[uint32]netip.Addr{0x00070000: ip("10.0.0.7"), 0x01000000: ip("10.0.0.8")})
	var want []netip.Addr
	for i := range 20 {
		want = append(want, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
	}
	got, full := m.Assign(want)
	if got[0x00070000] != ip("10.0.0.7") {
		t.Fatal("a restored mark must be kept")
	}
	if len(got) != 15 || len(full) != 5 {
		t.Fatalf("a 4-bit mask holds 15 gateways: got %d, %d left out", len(got), len(full))
	}
	for mark := range got {
		if mark&^0x000f0000 != 0 || mark == 0 {
			t.Fatalf("mark %#x outside the mask", mark)
		}
	}
}

func TestNewMarksRejectsBadMasks(t *testing.T) {
	for _, mask := range []uint32{0, 0x0f0f0000, 0x00070000} {
		if _, err := NewMarks(mask); err == nil {
			t.Errorf("mask %#x accepted", mask)
		}
	}
}

// shares returns the fewest and most buckets any gateway in the ring holds.
func shares(r [Buckets]uint32) (lo, hi int) {
	count := map[uint32]int{}
	for _, m := range r {
		count[m]++
	}
	lo = Buckets
	for _, c := range count {
		lo, hi = min(lo, c), max(hi, c)
	}
	return lo, hi
}

// The busiest gateway caps a pool: each must hold its share of the buckets,
// within one. The two gateways of the 100 Gbps bench held 28 and 36 under
// plain rendezvous hashing, which held the pair near 178 Gbps.
func TestRingIsEven(t *testing.T) {
	bench := Ring(map[netip.Addr]uint32{ip("10.40.21.120"): 1, ip("10.40.25.127"): 2}, netip.Addr{})
	if lo, hi := shares(bench); lo != 32 || hi != 32 {
		t.Fatalf("the bench's two gateways hold %d and %d buckets; want 32 each", lo, hi)
	}
	for n := 1; n <= 32; n++ {
		g := map[netip.Addr]uint32{}
		for i := range n {
			g[netip.AddrFrom4([4]byte{10, 0, byte(i), byte(3 * i)})] = uint32(i + 1) //nolint:gosec // < 33
		}
		if lo, hi := shares(Ring(g, netip.Addr{})); hi-lo > 1 || hi > (Buckets+n-1)/n {
			t.Errorf("%d gateways hold between %d and %d buckets each; want within one, at most %d", n, lo, hi, (Buckets+n-1)/n)
		}
	}
}

// Removing a gateway moves its buckets and, on average, few of the others':
// measured at up to 5.2 of 64 over random gateway sets of 2 to 32. No hard
// bound holds for every set (a searched set of 20 moved 17), so the test
// bounds the average.
func TestRingMovesLittle(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := 2; n <= 32; n++ {
		const trials = 500
		total := 0
		for range trials {
			g := map[netip.Addr]uint32{}
			for len(g) < n {
				a := netip.AddrFrom4([4]byte{10, byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256))})
				if g[a] == 0 {
					g[a] = uint32(len(g) + 1) //nolint:gosec // < 33
				}
			}
			self := netip.AddrFrom4([4]byte{10, 99, byte(r.IntN(256)), byte(r.IntN(256))})
			before := Ring(g, self)
			gone := uint32(r.IntN(n) + 1) //nolint:gosec // < 33
			for a, m := range g {
				if m == gone {
					delete(g, a)
				}
			}
			after := Ring(g, self)
			for b := range before {
				if after[b] == gone {
					t.Fatalf("bucket %d stayed on the removed gateway", b)
				}
				if before[b] != gone && before[b] != after[b] {
					total++
				}
			}
		}
		if avg := float64(total) / trials; avg > 8 {
			t.Errorf("%d gateways: removing one moved %.1f of the others' buckets on average; want at most 8", n, avg)
		}
	}
}

// The extra buckets (Buckets%n of them) fall on different gateways from node
// to node, so no gateway carries more than its share cluster-wide.
func TestRingSpreadsExtrasAcrossNodes(t *testing.T) {
	g := map[netip.Addr]uint32{}
	for i := range 24 {
		g[netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)})] = uint32(i + 1) //nolint:gosec // < 25
	}
	extra := map[uint32]int{}
	const nodes = 300
	for i := range nodes {
		count := map[uint32]int{}
		for _, m := range Ring(g, netip.AddrFrom4([4]byte{10, 0, byte(2 + i/256), byte(i % 256)})) {
			count[m]++
		}
		for m, c := range count {
			if c > Buckets/len(g) {
				extra[m]++
			}
		}
	}
	// 16 of 24 gateways get an extra bucket on each node: two-thirds of the
	// nodes on average for each gateway.
	for m := uint32(1); m <= 24; m++ {
		if share := float64(extra[m]) / nodes; share < 0.5 || share > 0.85 {
			t.Errorf("gateway %d got an extra bucket on %.0f%% of nodes; want near two-thirds", m, 100*share)
		}
	}
}

func TestPolicySelection(t *testing.T) {
	s := cluster()
	s.Namespaces = []corev1.Namespace{
		{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"egress": "yes"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "batch"}},
	}
	s.Pods = []corev1.Pod{
		pod("shop", "web", "192.168.0.1", map[string]string{"app": "web"}),
		pod("shop", "db", "192.168.0.2", map[string]string{"app": "db"}),
		pod("batch", "job", "192.168.0.3", nil),
	}
	hostNet := pod("shop", "host", "10.0.1.50", map[string]string{"app": "web"})
	hostNet.Spec.HostNetwork = true
	done := pod("shop", "done", "192.168.0.4", map[string]string{"app": "web"})
	done.Status.Phase = corev1.PodSucceeded
	other := pod("shop", "robot", "192.168.0.5", map[string]string{"app": "web"})
	other.Spec.ServiceAccountName = "robot"
	s.Pods = append(s.Pods, hostNet, done, other)
	s.Policies = []v1.EgressPolicy{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: v1.EgressPolicySpec{
			PoolName: "web", PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			ServiceAccountNames: []string{"default"}, ExcludedCIDRs: []string{"198.51.100.0/24"},
		},
	}}
	s.ClusterPolicies = []v1.ClusterEgressPolicy{
		{ObjectMeta: metav1.ObjectMeta{Name: "labeled"}, Spec: v1.ClusterEgressPolicySpec{PoolName: "web", NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"egress": "yes"}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "nodes"}, Spec: v1.ClusterEgressPolicySpec{PoolName: "web", NodeTraffic: true}},
	}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	got := map[string]Steer{}
	for _, st := range d.Steers {
		got[st.Name] = st
	}
	if src := got["ns/shop/web"].Sources; !slices.Equal(src, []netip.Addr{ip("192.168.0.1")}) {
		t.Errorf("EgressPolicy selects %v; want only the running, non-host-network web pod running as default", src)
	}
	if ex := got["ns/shop/web"].Excluded; len(ex) != 1 || ex[0].String() != "198.51.100.0/24" {
		t.Errorf("excluded %v", ex)
	}
	if src := got["cluster/labeled"].Sources; len(src) != 3 {
		t.Errorf("ClusterEgressPolicy selects %v; want every live pod in labeled namespaces", src)
	}
	if st := got["cluster/nodes"]; !st.Node || len(st.Sources) != 0 {
		t.Errorf("an unset namespace selector selects no pods, only node traffic: %+v", st)
	}
}

// TestPoolAllowedNamespaces checks that a pool naming the namespaces
// whose EgressPolicies it takes steers nothing for a policy elsewhere, so
// one team cannot leave from another's addresses, while a
// ClusterEgressPolicy and a pool that names none are not limited.
func TestPoolAllowedNamespaces(t *testing.T) {
	s := cluster()
	s.Namespaces = []corev1.Namespace{
		{ObjectMeta: metav1.ObjectMeta{Name: "payments", Labels: map[string]string{"team": "payments"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "intruder"}},
	}
	s.Pods = []corev1.Pod{
		pod("payments", "api", "192.168.0.1", nil),
		pod("intruder", "x", "192.168.0.2", nil),
	}
	policy := func(ns string) v1.EgressPolicy {
		return v1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "out"}, Spec: v1.EgressPolicySpec{PoolName: "web"}}
	}
	s.Policies = []v1.EgressPolicy{policy("payments"), policy("intruder")}
	s.Pools = []v1.EgressPool{{ObjectMeta: metav1.ObjectMeta{Name: "web"}}}
	s.ClusterPolicies = []v1.ClusterEgressPolicy{{
		ObjectMeta: metav1.ObjectMeta{Name: "everyone"},
		Spec:       v1.ClusterEgressPolicySpec{PoolName: "web", NamespaceSelector: &metav1.LabelSelector{}},
	}}
	steered := func(t *testing.T) map[string][]netip.Addr {
		t.Helper()
		d, problems := Compute(s, mustMarks(t))
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		got := map[string][]netip.Addr{}
		for _, st := range d.Steers {
			got[st.Name] = st.Sources
		}
		return got
	}
	// Unset: every namespace's policy steers, as before.
	if got := steered(t); len(got["ns/intruder/out"]) != 1 || len(got["ns/payments/out"]) != 1 {
		t.Fatalf("with no allowedNamespaces, steers %v; want both policies", got)
	}
	s.Pools[0].Spec.AllowedNamespaces = &metav1.LabelSelector{MatchLabels: map[string]string{"team": "payments"}}
	got := steered(t)
	if src := got["ns/payments/out"]; !slices.Equal(src, []netip.Addr{ip("192.168.0.1")}) {
		t.Errorf("an allowed namespace's policy steers %v; want its pod", src)
	}
	if src, ok := got["ns/intruder/out"]; ok {
		t.Errorf("a namespace the pool does not allow steers %v through it; want no steer", src)
	}
	if src := got["cluster/everyone"]; len(src) != 2 {
		t.Errorf("a ClusterEgressPolicy steers %v; want every pod, not limited by the pool", src)
	}
	// A selector that does not parse allows none, and says why.
	s.Pools[0].Spec.AllowedNamespaces = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "team", Operator: "Bogus"}}}
	d, problems := Compute(s, mustMarks(t))
	for _, st := range d.Steers {
		if strings.HasPrefix(st.Name, "ns/") {
			t.Errorf("an unreadable allowedNamespaces let %s steer", st.Name)
		}
	}
	if len(problems) == 0 || !strings.Contains(strings.Join(problems, "; "), "allowedNamespaces") {
		t.Errorf("problems %v; want the unreadable allowedNamespaces named", problems)
	}
}

func gatewayAnnotation(t *testing.T, g v1.Gateway) string {
	t.Helper()
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestGatewayRole(t *testing.T) {
	s := cluster()
	self := gatewayPod("src", false)
	self.Annotations = map[string]string{v1.AnnotationGateway: gatewayAnnotation(t, v1.Gateway{
		Pool: "web", SlotID: "eni-1", MAC: "02:AA:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9",
		RoutedSources: []string{"10.0.0.0/16", "100.64.0.0/16"},
	})}
	s.Self = &self
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	want := GatewayRole{
		Pool: "web", SlotID: "eni-1", MAC: "02:aa:00:00:00:01", Address: netip.MustParsePrefix("10.0.9.20/24"), Router: ip("10.0.9.1"), Public: ip("203.0.113.9"),
		Routed: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("100.64.0.0/16")},
	}
	if d.Gateway == nil || !reflect.DeepEqual(*d.Gateway, want) {
		t.Fatalf("role %+v", d.Gateway)
	}

	// A routed source the agent cannot read would otherwise be dropped from
	// the set silently; refusing the role keeps the old ruleset in place.
	for _, bad := range []string{"10.0.0.0", "2001:db8::/32", "::ffff:10.0.0.0/104", "10.0.0.0/33"} {
		self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, v1.Gateway{
			Pool: "web", SlotID: "eni-1", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9", RoutedSources: []string{bad},
		})
		d, problems = Compute(s, mustMarks(t))
		if d.Gateway != nil || len(problems) != 1 || !strings.Contains(problems[0], "invalid routed source") {
			t.Fatalf("routed source %q: role %+v problems %v", bad, d.Gateway, problems)
		}
	}

	// A Gateway Load Balancer: targets sorted and deduplicated, a bare
	// source address is one host, and an unset health port is the default.
	lbGateway := func(lb *v1.GatewayLoadBalancer) v1.Gateway {
		return v1.Gateway{
			Pool: "web", SlotID: "eni-1", MAC: "02:aa:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9",
			LoadBalancer: lb,
		}
	}
	self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, lbGateway(&v1.GatewayLoadBalancer{
		TargetIPs: []string{"10.0.9.31", "10.0.9.30", "10.0.9.31"}, Sources: []string{"10.0.32.0/28", "10.0.33.7", "10.0.34.9/24"},
	}))
	d, problems = Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	wantLB := &LoadBalancer{
		Targets:    []netip.Addr{ip("10.0.9.30"), ip("10.0.9.31")},
		Sources:    []netip.Prefix{netip.MustParsePrefix("10.0.32.0/28"), netip.MustParsePrefix("10.0.33.7/32"), netip.MustParsePrefix("10.0.34.0/24")},
		HealthPort: DefaultHealthCheckPort,
	}
	if d.Gateway == nil || !reflect.DeepEqual(d.Gateway.LoadBalancer, wantLB) {
		t.Fatalf("load balancer %+v, want %+v", d.Gateway, wantLB)
	}
	self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, lbGateway(&v1.GatewayLoadBalancer{TargetIPs: []string{"10.0.9.30"}, HealthCheckPort: 7000}))
	if d, problems = Compute(s, mustMarks(t)); len(problems) != 0 || d.Gateway.LoadBalancer.HealthPort != 7000 || len(d.Gateway.LoadBalancer.Sources) != 0 {
		t.Fatalf("health port 7000: %+v %v", d.Gateway, problems)
	}
	for name, lb := range map[string]v1.GatewayLoadBalancer{
		"target outside the subnet": {TargetIPs: []string{"10.0.8.30"}},
		"target is the slot":        {TargetIPs: []string{"10.0.9.20"}},
		"target is the router":      {TargetIPs: []string{"10.0.9.1"}},
		"IPv6 target":               {TargetIPs: []string{"fd00::1"}},
		"mapped target":             {TargetIPs: []string{"::ffff:10.0.9.30"}},
		"bad source":                {TargetIPs: []string{"10.0.9.30"}, Sources: []string{"10.0.32.0/33"}},
		"IPv6 source":               {TargetIPs: []string{"10.0.9.30"}, Sources: []string{"2001:db8::/64"}},
		"every source":              {TargetIPs: []string{"10.0.9.30"}, Sources: []string{"0.0.0.0/0"}},
		"a source wider than a VPC": {TargetIPs: []string{"10.0.9.30"}, Sources: []string{"10.0.0.0/15"}},
		"health port too high":      {TargetIPs: []string{"10.0.9.30"}, HealthCheckPort: 70000},
		"negative health port":      {TargetIPs: []string{"10.0.9.30"}, HealthCheckPort: -1},
	} {
		self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, lbGateway(&lb))
		d, problems = Compute(s, mustMarks(t))
		if d.Gateway != nil || len(problems) != 1 || !strings.Contains(problems[0], "gateway assignment for eni-1") {
			t.Fatalf("%s: role %+v problems %v", name, d.Gateway, problems)
		}
	}

	self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, v1.Gateway{Pool: "web", SlotID: "eni-1", PrivateIP: "10.0.8.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9"})
	d, problems = Compute(s, mustMarks(t))
	if d.Gateway != nil || len(problems) != 1 || !strings.Contains(problems[0], "inconsistent") {
		t.Fatalf("an address outside its subnet must be refused: %+v %v", d.Gateway, problems)
	}

	delete(self.Labels, v1.LabelGateway)
	if d, _ = Compute(s, mustMarks(t)); d.Gateway != nil {
		t.Fatal("without the gateway label the node is not a gateway")
	}
}

// withKey publishes a WireGuard key on an agent pod.
func withKey(p corev1.Pod, key string) corev1.Pod {
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionWireGuardKey, Status: corev1.ConditionTrue, Message: key})
	return p
}

const (
	keyA1  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	keyA2  = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	keySrc = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
)

func TestWireGuardGateways(t *testing.T) {
	s := cluster()
	for i := range s.Gateways[:2] {
		s.Gateways[i].Annotations[v1.AnnotationGateway] = `{"pool":"web","slotID":"eni-` + s.Gateways[i].Spec.NodeName + `","tunnel":"WireGuard"}`
	}
	// a1 has published its key; a2 has not yet.
	s.Agents = []corev1.Pod{withKey(s.Gateways[0], keyA1), s.Gateways[1], s.Gateways[2], withKey(pod("", "agent-src", "", nil), keySrc)}
	s.Agents[3].Spec.NodeName = "src"
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10")}) {
		t.Fatalf("ring uses %v; a WireGuard gateway without a key cannot take flows", got)
	}
	keys := map[netip.Addr]string{}
	for m, k := range d.WireGuard {
		keys[d.Gateways[m]] = k
	}
	want := map[netip.Addr]string{ip("10.0.1.10"): keyA1, ip("10.0.1.11"): ""}
	if len(keys) != len(want) || keys[ip("10.0.1.10")] != keyA1 || keys[ip("10.0.1.11")] != "" {
		t.Fatalf("WireGuard gateways %v, want %v; the GENEVE gateway b1 must not appear", keys, want)
	}
	if _, ok := keys[ip("10.0.1.11")]; !ok {
		t.Fatal("a WireGuard gateway without a key must still be marked as WireGuard, or it would be reached unencrypted")
	}
}

func TestWireGuardGatewayPeers(t *testing.T) {
	s := cluster()
	self := gatewayPod("a1", true)
	self.Annotations[v1.AnnotationGateway] = `{"pool":"web","slotID":"eni-a1","mac":"02:00:00:00:00:01","privateIP":"10.0.9.10",` +
		`"subnetCIDR":"10.0.9.0/24","publicIP":"198.51.100.7","tunnel":"WireGuard"}`
	s.Node, s.Self = &s.Nodes[0], &self
	src := withKey(pod("", "agent-src", "", nil), keySrc)
	src.Spec.NodeName = "src"
	gone := withKey(pod("", "agent-a2", "", nil), keyA2)
	gone.Spec.NodeName = "a2"
	gone.DeletionTimestamp = &metav1.Time{}
	bad := withKey(pod("", "agent-b1", "", nil), "not-a-key")
	bad.Spec.NodeName = "b1"
	s.Agents = []corev1.Pod{withKey(self, keyA1), src, gone, bad}
	d, problems := Compute(s, mustMarks(t))
	if d.Gateway == nil || !d.Gateway.WireGuard {
		t.Fatalf("gateway role %+v; want WireGuard", d.Gateway)
	}
	want := map[netip.Addr]string{ip("10.0.1.50"): keySrc}
	if len(d.Gateway.Peers) != 1 || d.Gateway.Peers[ip("10.0.1.50")] != keySrc {
		t.Fatalf("peers %v, want %v: not itself, not a terminating agent, not an invalid key", d.Gateway.Peers, want)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "agent-b1 publishes an invalid WireGuard key") {
		t.Fatalf("problems %q", problems)
	}
}

// A gateway of an encrypted pool keeps a node as a peer while the node's
// agent pod is replaced, by the key it last published; a key a live agent
// publishes wins, and a node with neither is no peer.
func TestWireGuardPeerThroughAgentRestart(t *testing.T) {
	s := cluster()
	self := gatewayPod("a1", true)
	self.Annotations[v1.AnnotationGateway] = `{"pool":"web","slotID":"eni-a1","mac":"02:00:00:00:00:01","privateIP":"10.0.9.10",` +
		`"subnetCIDR":"10.0.9.0/24","publicIP":"198.51.100.7","tunnel":"WireGuard"}`
	s.Node, s.Self = &s.Nodes[0], &self
	// src's old agent pod is terminating and its new one has not published.
	old := withKey(pod("", "agent-src-old", "", nil), keySrc)
	old.Spec.NodeName = "src"
	old.DeletionTimestamp = &metav1.Time{}
	fresh := pod("", "agent-src-new", "", nil)
	fresh.Spec.NodeName = "src"
	s.Agents = []corev1.Pod{withKey(self, keyA1), old, fresh}
	s.RememberedKeys = map[string]string{"src": keySrc}
	d, _ := Compute(s, mustMarks(t))
	if d.Gateway == nil || d.Gateway.Peers[ip("10.0.1.50")] != keySrc || len(d.Gateway.Peers) != 1 {
		t.Fatalf("peers %v; want src kept by its remembered key", d.Gateway.Peers)
	}
	// The new agent publishes: its key wins over the memory.
	s.Agents[2] = withKey(fresh, keyA2)
	d, _ = Compute(s, mustMarks(t))
	if d.Gateway.Peers[ip("10.0.1.50")] != keyA2 {
		t.Fatalf("peers %v; want the key src's live agent publishes", d.Gateway.Peers)
	}
	// Without the memory, the node is no peer until it publishes.
	s.Agents[2], s.RememberedKeys = fresh, nil
	d, _ = Compute(s, mustMarks(t))
	if len(d.Gateway.Peers) != 0 {
		t.Fatalf("peers %v; want none", d.Gateway.Peers)
	}
}

// The bench's two gateways, as one node deals them: pins the dealing order
// (highest score first), which the balance and movement tests do not.
func TestRingKnownAnswer(t *testing.T) {
	got := Ring(map[netip.Addr]uint32{ip("10.40.21.120"): 1, ip("10.40.25.127"): 2}, netip.Addr{})
	want := [Buckets]uint32{
		2, 2, 2, 2, 2, 2, 1, 2, 1, 2, 1, 2, 1, 1, 1, 2, 2, 2, 2, 1, 1, 1, 1, 2, 1, 1, 1, 2, 1, 2, 2, 1,
		2, 2, 2, 1, 1, 2, 1, 1, 1, 1, 2, 2, 1, 2, 1, 1, 1, 2, 2, 2, 1, 1, 2, 2, 2, 1, 1, 2, 1, 1, 1, 2,
	}
	if got != want {
		t.Fatalf("ring %v\nwant %v", got, want)
	}
}

// Three gateways and a real node address, so one bucket is an extra and
// the node's ranking decides who gets it: pins that ranking.
func TestRingKnownAnswerWithExtras(t *testing.T) {
	g := map[netip.Addr]uint32{ip("10.0.1.10"): 1, ip("10.0.1.11"): 2, ip("10.0.2.10"): 3}
	got := Ring(g, ip("10.0.3.7"))
	want := [Buckets]uint32{
		2, 2, 2, 2, 3, 1, 3, 3, 1, 3, 1, 1, 3, 2, 3, 1, 1, 2, 1, 2, 1, 3, 2, 1, 3, 2, 3, 1, 1, 1, 1, 1,
		2, 3, 1, 3, 1, 1, 1, 1, 3, 3, 3, 2, 2, 3, 2, 3, 3, 2, 1, 2, 2, 2, 2, 3, 3, 1, 2, 2, 2, 3, 3, 2,
	}
	if got != want {
		t.Fatalf("ring %v\nwant %v", got, want)
	}
}

// A second node, whose ranking gives the extra bucket to another gateway:
// pins the ranking's hash, not only its order.
func TestRingKnownAnswerAnotherNode(t *testing.T) {
	g := map[netip.Addr]uint32{ip("10.0.1.10"): 1, ip("10.0.1.11"): 2, ip("10.0.2.10"): 3}
	got := Ring(g, ip("10.0.3.8"))
	want := [Buckets]uint32{
		2, 2, 2, 2, 3, 1, 3, 3, 1, 3, 1, 1, 3, 2, 3, 1, 1, 1, 1, 2, 1, 3, 2, 1, 3, 2, 3, 1, 1, 1, 1, 1,
		2, 3, 1, 3, 1, 1, 1, 1, 3, 3, 3, 2, 2, 3, 2, 3, 3, 2, 3, 2, 2, 2, 2, 3, 3, 1, 2, 2, 2, 3, 3, 2,
	}
	if got != want {
		t.Fatalf("ring %v\nwant %v", got, want)
	}
}

// withPorts publishes the tunnel ports an agent's node receives on.
func withPorts(p corev1.Pod, ports ...uint16) corev1.Pod {
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionTunnelPorts, Status: corev1.ConditionTrue, Message: v1.FormatTunnelPorts(ports)})
	return p
}

// Every node's published tunnel ports reach the data path by node address,
// so it can send to a peer's next port; a node that publishes nothing, an
// agent being deleted and an agent without a known node address do not.
func TestTunnelPortsByNode(t *testing.T) {
	s := cluster()
	src := withPorts(pod("", "agent-src", "", nil), 6081, 6181)
	src.Spec.NodeName = "src"
	gone := withPorts(pod("", "agent-a2", "", nil), 6081, 6181)
	gone.Spec.NodeName = "a2"
	gone.DeletionTimestamp = &metav1.Time{}
	nowhere := withPorts(pod("", "agent-x", "", nil), 6081, 6181)
	nowhere.Spec.NodeName = "no-such-node"
	s.Agents = []corev1.Pod{withPorts(s.Gateways[0], 6081, 6181), s.Gateways[1], src, gone, nowhere}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	want := map[netip.Addr][]uint16{ip("10.0.1.10"): {6081, 6181}, ip("10.0.1.50"): {6081, 6181}}
	if len(d.TunnelPorts) != len(want) {
		t.Fatalf("tunnel ports %v, want %v", d.TunnelPorts, want)
	}
	for addr, ports := range want {
		if !slices.Equal(d.TunnelPorts[addr], ports) {
			t.Fatalf("tunnel ports %v, want %v", d.TunnelPorts, want)
		}
	}
}

// A node keeps its published tunnel ports in the data path while its agent
// pod is replaced, by the ports it published last; ports a live agent
// publishes win. Without it, every agent restart would switch its peers'
// routes to the first port and back.
func TestTunnelPortsThroughAgentRestart(t *testing.T) {
	s := cluster()
	src := withPorts(pod("", "agent-src", "", nil), 6081)
	src.Spec.NodeName = "src"
	s.Agents = []corev1.Pod{src}
	s.RememberedPorts = map[string][]uint16{"a1": {6081, 6181}, "src": {6081, 6181}}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got := d.TunnelPorts[ip("10.0.1.10")]; !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("a1, whose agent is being replaced, has ports %v; want its last published 6081,6181", got)
	}
	if got := d.TunnelPorts[ip("10.0.1.50")]; !slices.Equal(got, []uint16{6081}) {
		t.Fatalf("src has ports %v; want what its live agent publishes now, 6081", got)
	}
}

// A finished agent pod, as one left over from another release, publishes
// nothing that counts.
func TestTunnelPortsIgnoreFinishedPods(t *testing.T) {
	s := cluster()
	failed := withPorts(pod("", "agent-old", "", nil), 6081, 6181)
	failed.Spec.NodeName = "src"
	failed.Status.Phase = corev1.PodFailed
	s.Agents = []corev1.Pod{failed}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got, ok := d.TunnelPorts[ip("10.0.1.50")]; ok {
		t.Fatalf("a failed agent pod published ports %v", got)
	}
}

// A ready agent that publishes no ports, as one of a release before the
// next tunnel port, is the truth for its node: what its newer predecessor
// published is no longer remembered, or peers would keep sending to a port
// the node no longer routes.
func TestTunnelPortsOfAReadyAgentOverrideRemembered(t *testing.T) {
	s := cluster()
	old := pod("", "agent-a1", "", nil)
	old.Spec.NodeName = "a1"
	old.Status.Conditions = append(old.Status.Conditions, corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionTrue})
	s.Agents = []corev1.Pod{old}
	s.RememberedPorts = map[string][]uint16{"a1": {6081, 6181}}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got, ok := d.TunnelPorts[ip("10.0.1.10")]; ok {
		t.Fatalf("a1, whose ready agent publishes no ports, has %v; want none", got)
	}
}

// An agent that is live but not ready yet, as one restarting, has not
// published its ports: what its node published last still holds.
func TestTunnelPortsOfAnAgentNotReadyYetKeepRemembered(t *testing.T) {
	s := cluster()
	starting := pod("", "agent-a1", "", nil)
	starting.Spec.NodeName = "a1"
	starting.Status.Conditions = append(starting.Status.Conditions, corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionFalse})
	s.Agents = []corev1.Pod{starting}
	s.RememberedPorts = map[string][]uint16{"a1": {6081, 6181}}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if got := d.TunnelPorts[ip("10.0.1.10")]; !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("a1, whose agent is not ready yet, has ports %v; want the remembered 6081,6181", got)
	}
}

// Egress addresses must be other addresses of the slot's subnet, and never
// a load balancer target as well.
func TestGatewayRoleEgressAddresses(t *testing.T) {
	base := v1.Gateway{Pool: "p", SlotID: "eni-1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9"}
	role := func(g v1.Gateway) (*GatewayRole, error) {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{v1.LabelGateway: "true"}, Annotations: map[string]string{v1.AnnotationGateway: string(raw)}}}
		return gatewayRole(p)
	}
	g := base
	g.EgressIP, g.EgressIPs = "10.0.9.30", []string{"10.0.9.31", "10.0.9.30", "10.0.9.31"}
	r, err := role(g)
	if err != nil {
		t.Fatal(err)
	}
	if r.Egress != netip.MustParseAddr("10.0.9.30") || len(r.Held) != 2 || r.Held[0] != r.Egress || r.EgressAway() || r.SNATTo() != r.Egress {
		t.Fatalf("role %+v", r)
	}
	// Its own address taken over: it translates to the first it holds.
	g.EgressIPs = []string{"10.0.9.32", "10.0.9.31"}
	if r, err = role(g); err != nil || !r.EgressAway() || r.Standby() || r.SNATTo() != netip.MustParseAddr("10.0.9.31") {
		t.Fatalf("away: %+v %v", r, err)
	}
	// Holding none, it stands by, and would translate to its private address.
	g.EgressIPs = nil
	if r, err = role(g); err != nil || !r.EgressAway() || !r.Standby() || r.SNATTo() != netip.MustParseAddr("10.0.9.20") {
		t.Fatalf("standby: %+v %v", r, err)
	}
	if r, err = role(base); err != nil || r.Egress.IsValid() || r.EgressAway() || r.SNATTo() != netip.MustParseAddr("10.0.9.20") {
		t.Fatalf("without an egress address: %+v %v", r, err)
	}
	for _, bad := range []string{"10.0.8.30", "10.0.9.20", "10.0.9.0", "10.0.9.1", "2001:db8::1", "x"} {
		g := base
		g.EgressIP = bad
		if _, err := role(g); err == nil {
			t.Errorf("egress address %q accepted", bad)
		}
		g = base
		g.EgressIPs = []string{bad}
		if _, err := role(g); err == nil {
			t.Errorf("held address %q accepted", bad)
		}
	}
	g = base
	g.EgressIPs = []string{"10.0.9.40"}
	g.LoadBalancer = &v1.GatewayLoadBalancer{TargetIPs: []string{"10.0.9.40"}, Sources: []string{"10.0.9.5"}}
	if _, err := role(g); err == nil {
		t.Error("an address both a target and an egress address accepted")
	}
}

// State sync peers must be IPv4 addresses, named once, and hold only
// addresses of the slot's subnet.
func TestGatewayRoleStateSyncPeers(t *testing.T) {
	base := v1.Gateway{Pool: "p", SlotID: "eni-1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9"}
	role := func(peers ...v1.StateSyncPeer) (*GatewayRole, error) {
		g := base
		g.StateSync = &v1.GatewayStateSync{Peers: peers}
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{v1.LabelGateway: "true"}, Annotations: map[string]string{v1.AnnotationGateway: string(raw)}}}
		return gatewayRole(p)
	}
	r, err := role(v1.StateSyncPeer{Node: "gw-2", Address: "10.0.1.2", EgressIPs: []string{"10.0.9.31", "10.0.9.30", "10.0.9.31"}}, v1.StateSyncPeer{Node: "gw-3", Address: "10.0.1.3", EgressIPs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	p := r.StateSync.Peers["gw-2"]
	if p.Addr != netip.MustParseAddr("10.0.1.2") || !slices.Equal(p.Egress, []netip.Addr{netip.MustParseAddr("10.0.9.30"), netip.MustParseAddr("10.0.9.31")}) || len(r.StateSync.Peers) != 2 {
		t.Fatalf("peers %+v", r.StateSync.Peers)
	}
	if r, err := role(); err != nil || r.StateSync == nil || len(r.StateSync.Peers) != 0 {
		t.Fatalf("no peers: %+v %v", r, err)
	}
	for name, bad := range map[string][]v1.StateSyncPeer{
		"an IPv6 address":           {{Node: "gw-2", Address: "2001:db8::2"}},
		"no address":                {{Node: "gw-2"}},
		"no name":                   {{Address: "10.0.1.2"}},
		"twice":                     {{Node: "gw-2", Address: "10.0.1.2"}, {Node: "gw-2", Address: "10.0.1.3"}},
		"an egress outside":         {{Node: "gw-2", Address: "10.0.1.2", EgressIPs: []string{"10.0.8.30"}}},
		"an egress that is no addr": {{Node: "gw-2", Address: "10.0.1.2", EgressIPs: []string{"x"}}},
	} {
		if _, err := role(bad...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every slot of every pool is guarded in the host namespace, once each,
// whatever its state; a MAC that does not parse is left out.
func TestSlotMACsFromEveryPool(t *testing.T) {
	pools := []v1.EgressPool{
		{Status: v1.EgressPoolStatus{Slots: []v1.SlotStatus{{ID: "eni-2", MAC: "02:00:00:00:00:02"}, {ID: "eni-1", MAC: "02:00:00:00:00:01", State: v1.SlotSpare}}}},
		{Status: v1.EgressPoolStatus{Slots: []v1.SlotStatus{{ID: "eni-1", MAC: "02:00:00:00:00:01"}, {ID: "eni-x", MAC: "not a mac"}, {ID: "eni-old"}}}},
	}
	var got []string
	for _, m := range slotMACs(pools) {
		got = append(got, m.String())
	}
	if want := []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}; !slices.Equal(got, want) {
		t.Fatalf("slot MACs %v, want %v", got, want)
	}
}
