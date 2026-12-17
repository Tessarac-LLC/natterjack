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
	"net/netip"
	"slices"
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// A slot with an egress address translates every new flow to it while the
// slot holds it, and holds every egress address it is given, one host
// each. Without its own address it translates to the slot's, as before.
func TestGatewayTranslatesToItsEgressAddress(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	seen, _ := world(t)
	p := pod(t)
	want := desired(nodeAddr(t))
	const own, taken = "10.0.9.77", "10.0.9.78"
	g := *want.Gateway
	g.Egress = netip.MustParseAddr(own)
	g.Held = []netip.Addr{netip.MustParseAddr(own), netip.MustParseAddr(taken)}
	want.Gateway = &g

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	// First, as the cloud would: the slot is detached, so the teardown
	// releases the gateway namespace and the state directory can go.
	t.Cleanup(func() {
		if gw := dp.Gateway(); gw != nil {
			_ = gw.Do(func() error {
				if l, err := netlink.LinkByName(EgressLink); err == nil {
					return netlink.LinkDel(l)
				}
				return nil
			})
		}
	})
	st, err := dp.Apply(want)
	must(t, err)
	if !st.Serving {
		t.Fatalf("not serving: %s", st.Reason)
	}
	addrs := func() []string {
		t.Helper()
		var got []string
		gwDo(t, dp, func() error {
			slot, err := netlink.LinkByName(EgressLink)
			if err != nil {
				return err
			}
			as, err := netlink.AddrList(slot, netlink.FAMILY_V4)
			if err != nil {
				return err
			}
			for _, a := range as {
				got = append(got, a.IPNet.String())
			}
			return nil
		})
		slices.Sort(got)
		return got
	}
	if got, w := addrs(), []string{slotIP + "/24", own + "/32", taken + "/32"}; !slices.Equal(got, w) {
		t.Fatalf("%s addresses %v, want %v", EgressLink, got, w)
	}
	var fromPod string
	inNS(t, p, func() error { fromPod = echo(t, seen); return nil })
	if fromPod != own {
		t.Fatalf("pod traffic reached the internet from %q, want the egress address %s\n%s", fromPod, own, nftDump())
	}
	// The self-test, dialed from the gateway namespace (from the slot's
	// primary address), leaves from the egress address too: the Elastic IP
	// is there, not on the primary.
	must(t, agent.SelfTest(t.Context(), dp.DialGateway, "http://"+internet+"/", netip.MustParseAddr(own)))

	// Its own address taken over elsewhere, one it took over still here:
	// new flows leave from that one, and the addresses it no longer holds
	// leave the interface.
	g.Held = []netip.Addr{netip.MustParseAddr(taken)}
	_, err = dp.Apply(want)
	must(t, err)
	if got, w := addrs(), []string{slotIP + "/24", taken + "/32"}; !slices.Equal(got, w) {
		t.Fatalf("%s addresses %v, want %v", EgressLink, got, w)
	}
	inNS(t, p, func() error { fromPod = echo(t, seen); return nil })
	if fromPod != taken {
		t.Fatalf("pod traffic reached the internet from %q, want %s, the address it holds, while its own is away\n%s", fromPod, taken, nftDump())
	}
	must(t, agent.SelfTest(t.Context(), dp.DialGateway, "http://"+internet+"/", netip.MustParseAddr(taken)))

	// Holding none, it stands by: what leaves goes from the slot's address.
	g.Held = nil
	_, err = dp.Apply(want)
	must(t, err)
	if got, w := addrs(), []string{slotIP + "/24"}; !slices.Equal(got, w) {
		t.Fatalf("%s addresses %v, want %v", EgressLink, got, w)
	}
	inNS(t, p, func() error { fromPod = echo(t, seen); return nil })
	if fromPod != slotIP {
		t.Fatalf("pod traffic reached the internet from %q, want the slot's %s while it holds no egress address\n%s", fromPod, slotIP, nftDump())
	}
}
