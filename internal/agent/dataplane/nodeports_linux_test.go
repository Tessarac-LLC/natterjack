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

package dataplane

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNodeOnlyPorts checks that every port a node sends its tunnel or
// state sync to is closed to what it forwards, both of each move's ports
// whether or not this node uses them yet, each once, and none that is off.
func TestNodeOnlyPorts(t *testing.T) {
	cfg := DefaultConfig()
	got := nodeOnlyPorts(cfg, cfg.NextWireGuardPort)
	want := []protoPort{
		{unix.IPPROTO_UDP, 6081},
		{unix.IPPROTO_UDP, 6181},
		{unix.IPPROTO_UDP, 51871},
		{unix.IPPROTO_UDP, 51881},
		{unix.IPPROTO_TCP, 6087},
	}
	if !slices.Equal(got, want) {
		t.Errorf("node-only ports %v; want %v", got, want)
	}
	cfg.NextTunnelPort, cfg.NextWireGuardPort, cfg.StateSyncPort = 0, 0, 0
	got = nodeOnlyPorts(cfg, 0)
	want = []protoPort{{unix.IPPROTO_UDP, 6081}, {unix.IPPROTO_UDP, 51871}}
	if !slices.Equal(got, want) {
		t.Errorf("with the moves and state sync off: node-only ports %v; want %v", got, want)
	}
}
