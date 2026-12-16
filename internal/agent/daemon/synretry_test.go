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
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

type fakeSynRetry struct {
	mu      sync.Mutex
	egress  []netip.Addr
	running bool
}

func (f *fakeSynRetry) Run(ctx context.Context) error {
	f.mu.Lock()
	f.running = true
	f.mu.Unlock()
	<-ctx.Done()
	f.mu.Lock()
	f.running = false
	f.mu.Unlock()
	return nil
}

func (f *fakeSynRetry) SetEgress(a []netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.egress = slices.Clone(a)
}

// The re-port runs while the node serves a slot, in any pool, with the
// addresses the gateway translates to and holds; it starts afresh for
// another slot or a gateway namespace made again, and stops with the role.
func TestSynRetrierLifecycle(t *testing.T) {
	var made []*fakeSynRetry
	ns := "ns-1"
	s := &SynRetrier{
		Log: logr.Discard(),
		New: func(netns.NsHandle, statesync.SynRetryConfig) SynRetryRunner {
			f := &fakeSynRetry{}
			made = append(made, f)
			return f
		},
		Namespace: func() (string, error) { return ns, nil },
	}
	ctx := context.Background()
	egress, target, held := netip.MustParseAddr("10.40.0.92"), netip.MustParseAddr("10.40.0.210"), netip.MustParseAddr("10.40.0.75")
	d := &agent.Desired{Gateway: &agent.GatewayRole{SlotID: "eni-a", Egress: egress, Address: netip.PrefixFrom(target, 24), Held: []netip.Addr{egress, held}}}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Ensure(ctx, &agent.Desired{}, true))
	if len(made) != 0 {
		t.Fatal("ran without a gateway role")
	}
	must(s.Ensure(ctx, d, false))
	if len(made) != 0 {
		t.Fatal("ran while not serving")
	}
	must(s.Ensure(ctx, d, true))
	must(s.Ensure(ctx, d, true))
	if len(made) != 1 {
		t.Fatalf("%d runs for one slot", len(made))
	}
	made[0].mu.Lock()
	got := slices.Clone(made[0].egress)
	made[0].mu.Unlock()
	slices.SortFunc(got, netip.Addr.Compare)
	want := []netip.Addr{held, egress, egress}
	slices.SortFunc(want, netip.Addr.Compare)
	if !slices.Equal(got, want) {
		t.Fatalf("egress %v, want the held addresses and the one translated to", got)
	}
	ns = "ns-2"
	must(s.Ensure(ctx, d, true))
	if len(made) != 2 {
		t.Fatalf("a gateway namespace made again kept the old run (%d runs)", len(made))
	}
	other := *d.Gateway
	other.SlotID = "eni-b"
	must(s.Ensure(ctx, &agent.Desired{Gateway: &other}, true))
	if len(made) != 3 {
		t.Fatalf("another slot kept the old run (%d runs)", len(made))
	}
	must(s.Ensure(ctx, &agent.Desired{}, true))
	for i, f := range made {
		f.mu.Lock()
		if f.running {
			t.Errorf("run %d still running after the role ended", i)
		}
		f.mu.Unlock()
	}
	s.Stop()
}
