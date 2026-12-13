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

package main

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The probe tells an answer (a listener, a refusal) from silence.
func TestProbe(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	open := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	closed, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := strconv.Itoa(closed.Addr().(*net.TCPAddr).Port)
	_ = closed.Close()
	var out bytes.Buffer
	if err := runProbe([]string{"-target", "127.0.0.1", "-tcp", open + "," + refused, "-udp", refused, "-wait", "500ms"}, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "127.0.0.1:"+open+": connected") || !strings.Contains(got, "tcp 127.0.0.1:"+refused+": refused") || !strings.Contains(got, "udp 127.0.0.1:"+refused+": refused") {
		t.Fatalf("probe said:\n%s", got)
	}
	// An address nothing answers (TEST-NET, unrouted here or dropped).
	out.Reset()
	start := time.Now()
	if err := runProbe([]string{"-target", "192.0.2.123", "-tcp", "22", "-wait", "300ms"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "connected") || time.Since(start) > 5*time.Second {
		t.Fatalf("probe of silence said:\n%s", out.String())
	}
}
