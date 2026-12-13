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

package v1alpha1

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestTunnelPorts(t *testing.T) {
	pod := func(status corev1.ConditionStatus, msg string) *corev1.Pod {
		return &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
			{Type: ConditionTunnelPorts, Status: status, Message: msg},
		}}}
	}
	for _, c := range []struct {
		name string
		pod  *corev1.Pod
		want []uint16
	}{
		{"none published (an older agent)", &corev1.Pod{}, nil},
		{"both ports", pod(corev1.ConditionTrue, "6081,6181"), []uint16{6081, 6181}},
		{"spaces", pod(corev1.ConditionTrue, " 6181 , 6081"), []uint16{6181, 6081}},
		{"junk and zero skipped", pod(corev1.ConditionTrue, "6081,x,0,70000,6181"), []uint16{6081, 6181}},
		{"not true", pod(corev1.ConditionFalse, "6081,6181"), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := TunnelPorts(c.pod); !slices.Equal(got, c.want) {
				t.Fatalf("TunnelPorts = %v; want %v", got, c.want)
			}
		})
	}
	if got := FormatTunnelPorts([]uint16{6081, 6181}); got != "6081,6181" {
		t.Fatalf("FormatTunnelPorts = %q", got)
	}
	if got := TunnelPorts(pod(corev1.ConditionTrue, FormatTunnelPorts([]uint16{6081, 6181}))); !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("round trip %v", got)
	}
}

func TestGatewaysDown(t *testing.T) {
	cond := func(status corev1.ConditionStatus, reason, msg string) *corev1.Pod {
		return &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
			{Type: ConditionGatewaysDown, Status: status, Reason: reason, Message: msg},
		}}}
	}
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	reason, msg := FormatGatewaysDown([]netip.Addr{a, b}, 3)
	if reason != "Probing3" || msg != "10.0.0.1,10.0.0.2" {
		t.Fatalf("format: %q %q", reason, msg)
	}
	for _, c := range []struct {
		name   string
		pod    *corev1.Pod
		down   []netip.Addr
		probed int
		ok     bool
	}{
		{"nothing published", &corev1.Pod{}, nil, 0, false},
		{"round trip", cond(corev1.ConditionTrue, reason, msg), []netip.Addr{a, b}, 3, true},
		{"none down", cond(corev1.ConditionTrue, "Probing2", ""), nil, 2, true},
		{"junk addresses skipped", cond(corev1.ConditionTrue, "Probing2", "x,10.0.0.1,"), []netip.Addr{a}, 2, true},
		{"bad reason", cond(corev1.ConditionTrue, "Nope", "10.0.0.1"), nil, 0, false},
		{"negative count", cond(corev1.ConditionTrue, "Probing-1", "10.0.0.1"), nil, 0, false},
		{"not true", cond(corev1.ConditionFalse, "Probing2", "10.0.0.1"), nil, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			down, probed, ok := GatewaysDown(c.pod)
			if !slices.Equal(down, c.down) || probed != c.probed || ok != c.ok {
				t.Fatalf("GatewaysDown = %v, %d, %v; want %v, %d, %v", down, probed, ok, c.down, c.probed, c.ok)
			}
		})
	}
}

// A gateway outside a Gateway Load Balancer pool is written as before, so
// an agent from before the route mode reads it unchanged; with one, the
// settings round-trip.
func TestGatewayLoadBalancerJSON(t *testing.T) {
	raw, err := json.Marshal(Gateway{Pool: "p", SlotID: "eni-1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "loadBalancer") {
		t.Fatalf("a direct-mode gateway carries load balancer settings: %s", raw)
	}
	in := Gateway{Pool: "p", SlotID: "eni-1", LoadBalancer: &GatewayLoadBalancer{TargetIPs: []string{"10.0.1.20"}, Sources: []string{"10.0.1.5"}, HealthCheckPort: 6088}}
	raw, err = json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Gateway
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip: %+v, want %+v", out, in)
	}
}
