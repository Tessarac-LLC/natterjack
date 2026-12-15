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
	"net/netip"
	"sync"
)

// selfTestFaults fail the next self-tests (the internet host's TLS whoami)
// from a public address: POST /_fake/fail-self-test?ip=&count=. A gateway's
// self-test can fail on EKS just as its Elastic IP comes home.
var selfTestFaults = struct {
	sync.Mutex
	left map[netip.Addr]int
}{left: map[netip.Addr]int{}}

func failSelfTests(ip netip.Addr, n int) {
	selfTestFaults.Lock()
	defer selfTestFaults.Unlock()
	selfTestFaults.left[ip] = n
}

// selfTestFaultsLeft is how many of the failures asked for from ip have
// not happened yet.
func selfTestFaultsLeft(ip netip.Addr) int {
	selfTestFaults.Lock()
	defer selfTestFaults.Unlock()
	return selfTestFaults.left[ip]
}

// takeSelfTestFault reports whether this self-test from ip fails.
func takeSelfTestFault(ip netip.Addr) bool {
	selfTestFaults.Lock()
	defer selfTestFaults.Unlock()
	if selfTestFaults.left[ip] <= 0 {
		return false
	}
	selfTestFaults.left[ip]--
	return true
}

// selfTest answers a self-test as whoami does, or fails it as asked.
func selfTest(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && takeSelfTestFault(ap.Addr().Unmap()) {
			http.Error(w, "self-test failed on purpose", http.StatusServiceUnavailable)
			return
		}
		next(w, r)
	}
}
