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
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The stream client sees one source for a flow that keeps it, and every
// answer; a server that goes away mid-stream ends the TCP stream with an
// error.
func TestStream(t *testing.T) {
	tcp, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serveStream(t.Context(), tcp, udp)
	for _, proto := range []string{"tcp", "udp"} {
		var out bytes.Buffer
		first := t.TempDir() + "/first"
		if err := runStream([]string{"-proto", proto, "-target", tcp.Addr().String(), "-duration", "600ms", "-interval", "20ms", "-first", first}, &out); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(first); err != nil || !strings.HasPrefix(string(b), "127.0.0.1:") {
			t.Fatalf("%s: first source %q, %v", proto, b, err)
		}
		var res StreamResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.Err != "" || len(res.Sources) != 1 || !strings.HasPrefix(res.Sources[0], "127.0.0.1:") || res.Received < res.Sent/2 || res.Received < 5 || res.MaxGapMs > 1000 {
			t.Fatalf("%s: %+v", proto, res)
		}
	}
	// The server goes away.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
		_ = c.Close()
	}()
	res := streamFlow("tcp", ln.Addr().String(), 500*time.Millisecond, 20*time.Millisecond, nil)
	if res.Err == "" {
		t.Fatalf("a closed stream reported no error: %+v", res)
	}
}
