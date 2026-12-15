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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// The next self-tests from an address fail as asked; others, and the ones
// after, are answered.
func TestSelfTestFaults(t *testing.T) {
	h := selfTest(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	get := func(from string) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://203.0.113.1/", nil)
		r.RemoteAddr = from
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code
	}
	ip := netip.MustParseAddr("198.51.100.11")
	failSelfTests(ip, 1)
	if c := get("198.51.100.12:1000"); c != http.StatusOK {
		t.Fatalf("another address's self-test: %d", c)
	}
	if c := get("198.51.100.11:1000"); c != http.StatusServiceUnavailable {
		t.Fatalf("the failed self-test answered %d", c)
	}
	if left := selfTestFaultsLeft(ip); left != 0 {
		t.Fatalf("%d left", left)
	}
	if c := get("198.51.100.11:1001"); c != http.StatusOK {
		t.Fatalf("the next self-test: %d", c)
	}
}
