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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// withNodeIPv4 publishes a node IPv4 address on an agent pod.
func withNodeIPv4(p corev1.Pod, addr string) corev1.Pod {
	p.Status.Conditions = append(slices.Clone(p.Status.Conditions), corev1.PodCondition{
		Type: v1.ConditionNodeIPv4, Status: corev1.ConditionTrue, Reason: "Published", Message: addr,
	})
	return p
}

func agentPod(nodeName string) corev1.Pod {
	return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + nodeName}, Spec: corev1.PodSpec{NodeName: nodeName}}
}

// ipv6Cluster is cluster() as on an IPv6 EKS cluster: every InternalIP is
// IPv6, and agents publish their nodes' IPv4 addresses.
func ipv6Cluster() *Snapshot {
	s := cluster()
	v4 := map[string]string{}
	for i := range s.Nodes {
		n := &s.Nodes[i]
		v4[n.Name] = n.Status.Addresses[0].Address
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "2600:1f18::" + strings.ReplaceAll(v4[n.Name], ".", ":")}}
	}
	s.Node = &s.Nodes[3]
	for i := range s.Gateways {
		s.Gateways[i] = withNodeIPv4(s.Gateways[i], v4[s.Gateways[i].Spec.NodeName])
		s.Agents = append(s.Agents, s.Gateways[i])
	}
	s.NodeIPv4 = ip(v4["src"])
	return s
}

func TestNodeAddrs(t *testing.T) {
	nodes := []corev1.Node{
		node("v4", "z", "10.0.0.1"),
		node("v6", "z", "2600:1f18::1"),
		node("v6-unpublished", "z", "2600:1f18::2"),
		node("v6-bad", "z", "2600:1f18::3"),
		node("v6-deleting", "z", "2600:1f18::4"),
	}
	deleting := withNodeIPv4(agentPod("v6-deleting"), "10.0.0.4")
	deleting.DeletionTimestamp = &metav1.Time{}
	agents := []corev1.Pod{
		withNodeIPv4(agentPod("v4"), "10.9.9.9"), // the InternalIP wins
		withNodeIPv4(agentPod("v6"), "10.0.0.2"),
		withNodeIPv4(agentPod("v6-bad"), "2600:1f18::3"),
		deleting,
		withNodeIPv4(agentPod("gone"), "10.0.0.5"), // an agent pod outliving its node
		withNodeIPv4(agentPod("v6-unpublished"), "not an address"),
	}
	got := NodeAddrs(nodes, agents, nil)
	want := map[string]netip.Addr{"v4": ip("10.0.0.1"), "v6": ip("10.0.0.2")}
	if len(got) != len(want) {
		t.Fatalf("NodeAddrs = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("NodeAddrs = %v, want %v", got, want)
		}
	}

	// A published address another node has is never used: the InternalIP
	// wins, and two published claims to one address cancel out.
	dupes := NodeAddrs(
		[]corev1.Node{node("real", "z", "10.0.0.7"), node("liar", "z", "2600:1f18::9"), node("a", "z", "2600:1f18::a"), node("b", "z", "2600:1f18::b")},
		[]corev1.Pod{withNodeIPv4(agentPod("liar"), "10.0.0.7"), withNodeIPv4(agentPod("a"), "10.0.0.8"), withNodeIPv4(agentPod("b"), "10.0.0.8")},
		nil,
	)
	if len(dupes) != 1 || dupes["real"] != ip("10.0.0.7") {
		t.Fatalf("NodeAddrs with colliding claims = %v; want only the InternalIP owner", dupes)
	}

	// While a node's agent pod is replaced, its remembered address keeps
	// it in; a fresh publication wins over a remembered one; a remembered
	// address another node has is still refused.
	restarting := NodeAddrs(
		[]corev1.Node{node("v6", "z", "2600:1f18::1"), node("moved", "z", "2600:1f18::2"), node("other", "z", "10.0.0.3")},
		[]corev1.Pod{withNodeIPv4(agentPod("moved"), "10.0.0.22")},
		map[string]netip.Addr{"v6": ip("10.0.0.2"), "moved": ip("10.0.0.99"), "gone": ip("10.0.0.5"), "other": ip("10.0.0.9")},
	)
	want = map[string]netip.Addr{"v6": ip("10.0.0.2"), "moved": ip("10.0.0.22"), "other": ip("10.0.0.3")}
	if len(restarting) != len(want) || restarting["v6"] != want["v6"] || restarting["moved"] != want["moved"] || restarting["other"] != want["other"] {
		t.Fatalf("NodeAddrs with remembered addresses = %v, want %v", restarting, want)
	}
	if clash := NodeAddrs([]corev1.Node{node("v6", "z", "2600:1f18::1"), node("v4", "z", "10.0.0.2")}, nil, map[string]netip.Addr{"v6": ip("10.0.0.2")}); len(clash) != 1 {
		t.Fatalf("a remembered address another node holds was used: %v", clash)
	}

	// A condition that is not true is not an address.
	p := withNodeIPv4(agentPod("v6"), "10.0.0.2")
	p.Status.Conditions[0].Status = corev1.ConditionFalse
	if got := NodeAddrs(nodes[1:2], []corev1.Pod{p}, nil); len(got) != 0 {
		t.Fatalf("a false condition counted: %v", got)
	}
}

func TestComputeOnIPv6Cluster(t *testing.T) {
	s := ipv6Cluster()
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if d.NodeIP != ip("10.0.1.50") {
		t.Fatalf("NodeIP = %s", d.NodeIP)
	}
	// Gateways and the node set come from the published addresses.
	if got := ringGateways(d); !slices.Equal(got, []netip.Addr{ip("10.0.1.10"), ip("10.0.1.11")}) {
		t.Fatalf("ring gateways %v", got)
	}
	if !slices.Contains(d.Nodes, ip("10.0.1.50")) || !slices.Contains(d.Nodes, ip("10.0.2.10")) {
		t.Fatalf("nodes %v", d.Nodes)
	}

	// Without an address found on the host the node does nothing.
	s.NodeIPv4 = netip.Addr{}
	d, problems = Compute(s, mustMarks(t))
	if d.NodeIP.IsValid() || len(problems) != 1 || !strings.Contains(problems[0], "has no IPv4 address") {
		t.Fatalf("NodeIP %s problems %v", d.NodeIP, problems)
	}
}

func nat64Pool(name, prefix string, enabled bool) v1.EgressPool {
	return v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1.EgressPoolSpec{NAT64: v1.NAT64{Enabled: enabled, Prefix: prefix}}}
}

func TestNAT64Pools(t *testing.T) {
	s := ipv6Cluster()
	s.Pools = []v1.EgressPool{
		nat64Pool("web", "", true),
		nat64Pool("local", "64:ff9b:1::/96", true),
		nat64Pool("off", "64:ff9b::/96", false),
		nat64Pool("bad", "64:ff9b::/64", true),
		nat64Pool("loopback", "::/96", true),
	}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 2 || !strings.Contains(strings.Join(problems, "\n"), "EgressPool bad") || !strings.Contains(strings.Join(problems, "\n"), "EgressPool loopback") {
		t.Fatalf("problems %v", problems)
	}
	want := map[string]netip.Prefix{"web": netip.MustParsePrefix("64:ff9b::/96"), "local": netip.MustParsePrefix("64:ff9b:1::/96")}
	if len(d.NAT64) != len(want) || d.NAT64["web"] != want["web"] || d.NAT64["local"] != want["local"] {
		t.Fatalf("NAT64 = %v, want %v", d.NAT64, want)
	}

	// A gateway of a translating pool carries its prefix and IPv6 routing.
	self := withNodeIPv4(gatewayPod("src", false), "10.0.1.50")
	self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, v1.Gateway{
		Pool: "web", SlotID: "eni-1", MAC: "02:aa:00:00:00:01", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9",
		RoutedSources: []string{"10.0.0.0/16"}, RoutedSources6: []string{"2600:1f18:29d5:1300::/56"}, Router6: "fe80:ec2::1",
	})
	s.Self = &self
	d, _ = Compute(s, mustMarks(t))
	if d.Gateway == nil || d.Gateway.NAT64 != want["web"] || d.Gateway.Router6 != ip("fe80:ec2::1") ||
		!slices.Contains(d.Gateway.Routed, netip.MustParsePrefix("2600:1f18:29d5:1300::/56")) {
		t.Fatalf("role %+v", d.Gateway)
	}
	// Each list holds its own family only: an agent that predates NAT64
	// refuses an IPv6 entry in routedSources, so the controller never sends
	// one there, and this agent holds it to the same contract.
	for _, mixed := range []v1.Gateway{
		{RoutedSources: []string{"2600:1f18:29d5:1300::/56"}},
		{RoutedSources6: []string{"10.0.0.0/16"}},
	} {
		mixed.Pool, mixed.SlotID, mixed.PrivateIP, mixed.SubnetCIDR, mixed.PublicIP = "web", "eni-1", "10.0.9.20", "10.0.9.0/24", "203.0.113.9"
		self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, mixed)
		d, problems = Compute(s, mustMarks(t))
		if d.Gateway != nil || !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "invalid routed source") }) {
			t.Fatalf("routed sources %v / %v of the wrong family: role %+v problems %v", mixed.RoutedSources, mixed.RoutedSources6, d.Gateway, problems)
		}
	}
	for _, bad := range []string{"10.0.0.1", "fe80::1%eth0", "::ffff:10.0.0.1", "ff02::1", "nope"} {
		self.Annotations[v1.AnnotationGateway] = gatewayAnnotation(t, v1.Gateway{
			Pool: "web", SlotID: "eni-1", PrivateIP: "10.0.9.20", SubnetCIDR: "10.0.9.0/24", PublicIP: "203.0.113.9", Router6: bad,
		})
		d, problems = Compute(s, mustMarks(t))
		if d.Gateway != nil || !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "invalid IPv6 router") }) {
			t.Fatalf("router %q: role %+v problems %v", bad, d.Gateway, problems)
		}
	}
}

func TestPolicySelectsIPv6Pods(t *testing.T) {
	s := ipv6Cluster()
	web := pod("shop", "web", "192.168.0.1", map[string]string{"app": "web"})
	web.Status.PodIPs = []corev1.PodIP{{IP: "2600:1f18::a"}, {IP: "fe80::1%eth0"}, {IP: "::ffff:1.2.3.4"}}
	dual := pod("shop", "dual", "192.168.0.2", map[string]string{"app": "web"})
	dual.Status.PodIPs = []corev1.PodIP{{IP: "192.168.0.2"}, {IP: "2600:1f18::b"}}
	s.Pods = []corev1.Pod{web, dual}
	s.Policies = []v1.EgressPolicy{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: v1.EgressPolicySpec{
			PoolName: "web", PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			ExcludedCIDRs: []string{"64:ff9b::cb00:7100/120", "198.51.100.0/24"},
		},
	}}
	d, problems := Compute(s, mustMarks(t))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	st := d.Steers[0]
	if !slices.Equal(st.Sources, []netip.Addr{ip("192.168.0.2")}) {
		t.Fatalf("IPv4 sources %v", st.Sources)
	}
	// A zoned or IPv4-mapped address is never a pod's IPv6 address.
	if !slices.Equal(st.Sources6, []netip.Addr{ip("2600:1f18::a"), ip("2600:1f18::b")}) {
		t.Fatalf("IPv6 sources %v", st.Sources6)
	}
	if len(st.Excluded) != 2 {
		t.Fatalf("excluded %v", st.Excluded)
	}
}

// A node whose own IPv4 address another node has or publishes steers
// nothing and says why: every other node refuses its tunnel traffic. An
// agent pod that outlived its node does not count.
func TestOwnIPv4Claimed(t *testing.T) {
	s := ipv6Cluster()
	gone := withNodeIPv4(agentPod("gone"), s.NodeIPv4.String())
	s.Agents = append(s.Agents, gone)
	d, problems := Compute(s, mustMarks(t))
	if !d.NodeIP.IsValid() || slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "also claimed") }) {
		t.Fatalf("an agent pod without a node took the address: NodeIP %s, problems %v", d.NodeIP, problems)
	}
	other := s.Nodes[0].Name
	s.Agents = append(s.Agents, withNodeIPv4(agentPod(other), s.NodeIPv4.String()))
	d, problems = Compute(s, mustMarks(t))
	if d.NodeIP.IsValid() {
		t.Fatalf("NodeIP %s with the address claimed by %s", d.NodeIP, other)
	}
	if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "also claimed by node "+other) }) {
		t.Fatalf("problems %v; want one naming %s", problems, other)
	}
}
