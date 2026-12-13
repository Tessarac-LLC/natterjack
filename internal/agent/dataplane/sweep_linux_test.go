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
	"net"
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// probeFlow is a probe from node to the gateway namespace whose replies go
// to replyTo: the node itself, or the host end of the link when a source
// NAT rewrote it on the way in.
func probeFlow(cfg Config, node string, sport uint16, replyTo net.IP) *netlink.ConntrackFlow {
	gw := net.IP(cfg.GatewayAddr().AsSlice())
	return &netlink.ConntrackFlow{
		FamilyType: unix.AF_INET, TimeOut: 120,
		Forward: netlink.IPTuple{Protocol: unix.IPPROTO_UDP, SrcIP: net.ParseIP(node).To4(), DstIP: gw, SrcPort: sport, DstPort: cfg.ProbePort},
		Reverse: netlink.IPTuple{Protocol: unix.IPPROTO_UDP, SrcIP: gw, DstIP: replyTo.To4(), SrcPort: cfg.ProbePort, DstPort: sport},
	}
}

func haveFlow(t *testing.T, cfg Config, node string) bool {
	t.Helper()
	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
	must(t, err)
	for _, f := range flows {
		if f.Forward.SrcIP.Equal(net.ParseIP(node)) && f.Forward.DstIP.Equal(net.IP(cfg.GatewayAddr().AsSlice())) {
			return true
		}
	}
	return false
}

// A probe flow another source NAT rewrote before the agent's rules were in
// place (a CNI's masquerade on a node that just booted) would keep its
// translation as long as probes come, and the gateway would answer none of
// them. A starting agent flushes such flows once it serves, and leaves
// correctly translated ones alone.
func TestGatewayFlowsRewrittenElsewhereAreFlushed(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	_, _ = world(t)
	want := desired(nodeAddr(t))
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	st, err := dp.Apply(want)
	must(t, err)
	if !st.Serving {
		t.Fatalf("not serving: %s", st.Reason)
	}
	const rewritten, fine = "192.0.2.50", "192.0.2.51"
	host := net.IP(cfg.HostAddr().AsSlice())
	must(t, netlink.ConntrackCreate(netlink.ConntrackTable, netlink.FAMILY_V4, probeFlow(cfg, rewritten, 40000, host)))
	must(t, netlink.ConntrackCreate(netlink.ConntrackTable, netlink.FAMILY_V4, probeFlow(cfg, fine, 40001, net.ParseIP(fine))))

	// The same agent swept when it started serving; it does not dump the
	// table on every apply.
	_, err = dp.Apply(want)
	must(t, err)
	if !haveFlow(t, cfg, rewritten) {
		t.Fatal("a serving agent swept the flows again on a later apply")
	}

	// A restarted agent sweeps once it serves.
	next, err := New(cfg, testr.New(t))
	must(t, err)
	st, err = next.Apply(want)
	must(t, err)
	if !st.Serving {
		t.Fatalf("restarted agent not serving: %s", st.Reason)
	}
	if haveFlow(t, cfg, rewritten) {
		t.Fatal("a flow rewritten to the host end of the gateway link was kept")
	}
	if !haveFlow(t, cfg, fine) {
		t.Fatal("a correctly translated flow into the gateway namespace was flushed")
	}

	// The cloud detaches the slot, and the namespace goes.
	inNS(t, next.gw.ns, func() error {
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	unassigned := *want
	unassigned.Gateway = nil
	_, err = next.Apply(&unassigned)
	must(t, err)
	must(t, next.Teardown())
}
