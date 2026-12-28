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
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// routesOf prints a mark's table in one family, as ip(8) does.
func routesOf(t *testing.T, dp *Dataplane, family string, mark uint32) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "ip", family, "route", "show", "table", fmt.Sprint(dp.table(mark))).CombinedOutput()
	if err != nil && strings.Contains(string(out), "does not exist") {
		return "" // a table with no route
	}
	if err != nil {
		t.Fatalf("ip %s route show table %d: %v: %s", family, dp.table(mark), err, out)
	}
	return string(out)
}

// defaultOf is the default route's line of a table as routesOf prints it.
func defaultOf(table string) string {
	for _, l := range strings.Split(table, "\n") {
		if strings.HasPrefix(l, "default") || strings.HasPrefix(l, "blackhole default") {
			return l
		}
	}
	return ""
}

// markFlow creates a UDP conntrack entry of family carrying mark.
func markFlow(t *testing.T, family netlink.InetFamily, src, dst string, sport uint16, mark uint32) {
	t.Helper()
	s, d := net.ParseIP(src), net.ParseIP(dst)
	if family == netlink.FAMILY_V4 {
		s, d = s.To4(), d.To4()
	}
	must(t, netlink.ConntrackCreate(netlink.ConntrackTable, family, &netlink.ConntrackFlow{
		FamilyType: uint8(family),
		Forward:    netlink.IPTuple{SrcIP: s, DstIP: d, Protocol: 17, SrcPort: sport, DstPort: 53},
		Reverse:    netlink.IPTuple{SrcIP: d, DstIP: s, Protocol: 17, SrcPort: 53, DstPort: sport},
		Mark:       mark, TimeOut: 120,
	}))
}

// The source node's side of steered flows following a lost gateway's
// egress address (agent.Follow): an armed mark's flows are never flushed,
// even when its gateway is failed; a redirected mark's tables go the way
// its holder's go, in both families and through its holder's WireGuard
// device; a waiting ghost, or one whose holder's route is empty, is a
// blackhole and never falls through to the node's own routes; and the
// kernel says which marks flows still carry.
func TestFollowedMarks(t *testing.T) {
	privileged(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	node := nodeAddr(t)
	const (
		lost   = firstMark     // a gateway lost without warning
		holder = 2 * firstMark // the gateway holding its address
		ghost  = 3 * firstMark // a lost gateway whose pod is gone
		idle   = 4 * firstMark // a mark no flow carries
		own    = 5 * firstMark // this node's own gateway, not serving
		dead   = "192.0.2.77"  // lost's node
		taker  = "192.0.2.78"  // holder's node
		gone   = "192.0.2.79"  // ghost's node
		other  = "192.0.2.80"  // idle's node
		pod6   = "fd00:10:244::9"
		dst6   = "64:ff9b::cb00:7101"
	)
	gw := netip.MustParseAddr
	want := &agent.Desired{
		NodeIP: node, Nodes: []netip.Addr{node, gw(dead), gw(taker), gw(gone), gw(other)},
		Gateways: map[uint32]netip.Addr{lost: gw(dead), holder: gw(taker), ghost: gw(gone), idle: gw(other), own: node},
		NAT64:    map[string]netip.Prefix{poolName: netip.MustParsePrefix("64:ff9b::/96")},
	}
	_, err = dp.Apply(want)
	must(t, err)
	markFlow(t, netlink.FAMILY_V4, "10.244.0.9", internet, 4001, lost)
	markFlow(t, netlink.FAMILY_V6, pod6, dst6, 4002, ghost)

	// lost is failed and armed: no flush. It follows its address to holder,
	// ghost waits.
	want.Failed = []uint32{lost}
	want.Armed = []uint32{lost, ghost}
	want.Ghosts = []uint32{ghost}
	want.Redirects = map[uint32]uint32{lost: holder}
	_, err = dp.Apply(want)
	must(t, err)
	used, err := dp.MarksInUse([]uint32{lost, ghost, idle})
	must(t, err)
	if !used[lost] || !used[ghost] || used[idle] {
		t.Fatalf("marks in use %v; want lost's (IPv4) and ghost's (IPv6) flows, none of idle's", used)
	}
	for _, family := range []string{"-4", "-6"} {
		r := defaultOf(routesOf(t, dp, family, lost))
		if !strings.Contains(r, "encap ip id ") || !strings.Contains(r, "dst "+taker) || strings.Contains(r, dead) {
			t.Fatalf("%s: lost's table %q; want it tunneled to the holder %s", family, r, taker)
		}
		if g := routesOf(t, dp, family, ghost); !strings.Contains(g, "blackhole default") || strings.Contains(g, gone) {
			t.Fatalf("%s: the waiting ghost's table %q; want a blackhole, never its gone gateway's tunnel", family, g)
		}
	}
	if r := routesOf(t, dp, "-4", lost); !strings.Contains(r, "throw "+taker) {
		t.Fatalf("lost's table %q: the holder's own address must be thrown past it", r)
	}
	// Its probes still go to its own gateway: answered by the holder, they
	// would call the lost gateway up.
	probe := cfg.GatewayAddr().String()
	probeRe := regexp.MustCompile(regexp.QuoteMeta(probe) + `\s+encap ip id \d+ (src \S+ )?dst ` + regexp.QuoteMeta(dead) + ` `)
	if r := routesOf(t, dp, "-4", lost); !probeRe.MatchString(r) || !strings.Contains(r, "throw "+dead) {
		t.Fatalf("lost's table %q: its probes (to %s) must be tunneled to its own gateway %s", r, probe, dead)
	}
	if g := routesOf(t, dp, "-4", ghost); strings.Contains(g, probe) {
		t.Fatalf("the ghost's table %q routes probes: a ghost is not probed", g)
	}

	// Waiting with its pod present: a blackhole too, not its own gateway,
	// which may be up again without the flows committed.
	want.Redirects = nil
	_, err = dp.Apply(want)
	must(t, err)
	for _, family := range []string{"-4", "-6"} {
		if r := defaultOf(routesOf(t, dp, family, lost)); !strings.Contains(r, "blackhole default") || strings.Contains(r, dead) {
			t.Fatalf("%s: waiting lost's table %q; want a blackhole", family, r)
		}
	}

	// The holder is this node, whose gateway does not serve: never through
	// the node's own routes.
	want.Redirects = map[uint32]uint32{lost: own}
	_, err = dp.Apply(want)
	must(t, err)
	for _, family := range []string{"-4", "-6"} {
		if r := routesOf(t, dp, family, lost); !strings.Contains(r, "blackhole default") {
			t.Fatalf("%s: lost's table %q with its holder's route empty; want a blackhole", family, r)
		}
		if r := routesOf(t, dp, family, own); strings.TrimSpace(r) != "" {
			t.Fatalf("%s: this node's own unarmed table %q; want it empty, as before", family, r)
		}
	}

	// An encrypted holder: lost's table uses the holder's WireGuard device.
	key, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	want.WireGuard = map[uint32]string{holder: key.PublicKey().String()}
	want.Redirects = map[uint32]uint32{lost: holder}
	_, err = dp.Apply(want)
	must(t, err)
	dev := dp.wireGuardName(holder)
	for _, family := range []string{"-4", "-6"} {
		r := routesOf(t, dp, family, lost)
		if !strings.Contains(r, "default dev "+dev) || strings.Contains(r, "encap ip id 1 dst "+taker) {
			t.Fatalf("%s: lost's table %q; want the holder's WireGuard device %s and no GENEVE to it", family, r, dev)
		}
	}

	// The wait ends (the expiry): no longer armed, failed. Flushed in that
	// very apply, as without state sync, with nothing between: the mark
	// was failed but armed until now, which must not count as flushed.
	want.Armed, want.Ghosts, want.Redirects = nil, nil, nil
	_, err = dp.Apply(want)
	must(t, err)
	if used, err = dp.MarksInUse([]uint32{lost}); err != nil || used[lost] {
		t.Fatalf("lost's flows %v (%v) once it is failed and not armed; want them flushed", used, err)
	}
}

// A flush that fails fails the apply and is tried again by the next one,
// for the same marks: an expired lost gateway's flows are never left on a
// mark whose table may route elsewhere. Needs no privilege: the kernel is
// not asked.
func TestFailedFlushIsRetried(t *testing.T) {
	cfg := DefaultConfig()
	dp := &Dataplane{cfg: cfg, log: testr.New(t), failed: map[uint32]bool{}}
	gone := netip.MustParseAddr("192.0.2.77")
	dp.lastMark = map[uint32]netip.Addr{firstMark: gone}
	var asked []map[uint32]bool
	fail := true
	deleteFlows = func(_ netlink.ConntrackTableType, _ netlink.InetFamily, filters ...netlink.CustomConntrackFilter) (uint, error) {
		asked = append(asked, filters[0].(recordingFilter).filter.(markFilter).marks)
		if fail {
			return 0, fmt.Errorf("netlink: interrupted")
		}
		return 1, nil
	}
	t.Cleanup(func() { deleteFlows = netlink.ConntrackDeleteFilters })
	// The gateway's mark is released (an expired ghost) and another is
	// newly failed.
	want := &agent.Desired{Gateways: map[uint32]netip.Addr{2 * firstMark: netip.MustParseAddr("192.0.2.78")}, Failed: []uint32{2 * firstMark}}
	if err := dp.flushStale(want); err == nil {
		t.Fatal("a failed flush reported success")
	}
	fail = false
	if err := dp.flushStale(want); err != nil {
		t.Fatal(err)
	}
	last := asked[len(asked)-1]
	if !last[firstMark] || !last[2*firstMark] {
		t.Fatalf("the retry flushed marks %v; want both the released and the failed one", last)
	}
	n := len(asked)
	if err := dp.flushStale(want); err != nil || len(asked) != n {
		t.Fatalf("flushed again (%v, %d asks) once done", err, len(asked)-n)
	}
}
