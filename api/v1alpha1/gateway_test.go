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
	"slices"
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
