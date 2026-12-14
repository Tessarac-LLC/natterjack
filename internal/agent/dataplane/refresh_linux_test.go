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
	"context"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// tableObjectRE finds the table, and each chain, set or map in it, with
// its handle in `nft -a list table`.
var tableObjectRE = regexp.MustCompile(`(?m)^\t?(table|chain|set|map) (\S+(?: \S+)?) \{ # handle (\d+)$`)

// tableObjects lists a table and its chains, sets and maps, as "table
// FAMILY NAME", "chain NAME" and so on, with their handles, in the namespace
// in runs commands in. An object deleted and added again comes back with a
// new handle: a table, a handle no table had; a chain or set, one no object
// of its table had, unless the table itself is new.
func tableObjects(t *testing.T, family, table string, in func(func() error)) map[string]string {
	t.Helper()
	var out []byte
	in(func() error {
		var err error
		out, err = exec.CommandContext(context.Background(), "nft", "-a", "list", "table", family, table).CombinedOutput()
		if err != nil {
			t.Fatalf("list table %s %s: %v: %s", family, table, err, out)
		}
		return nil
	})
	objects := map[string]string{}
	for _, m := range tableObjectRE.FindAllStringSubmatch(string(out), -1) {
		objects[m[1]+" "+m[2]] = m[3]
	}
	if len(objects) == 0 {
		t.Fatalf("nothing in table %s %s:\n%s", family, table, out)
	}
	return objects
}

// TestApplyKeepsTables: an apply replaces the agent's rules in one
// transaction and keeps its chains and sets, whatever changed and whichever
// agent applies; a set it keeps has its elements replaced. A packet still
// running the rules of the generation before looks up the sets those rules
// name: when the apply deleted them (with the whole table, as it once did),
// the lookup found nothing, and a new connection's first packet left
// unsteered or was refused, as one did while every agent restarted.
func TestApplyKeepsTables(t *testing.T) {
	privileged(t)
	testApplyKeepsTables(t, false)
}

// TestApplyKeepsTablesNAT64 is TestApplyKeepsTables with the ip6 tables a
// translating pool adds.
func TestApplyKeepsTablesNAT64(t *testing.T) {
	privileged(t)
	testApplyKeepsTables(t, true)
}

func testApplyKeepsTables(t *testing.T, nat64 bool) {
	t.Helper()
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	// Not t.TempDir: the gateway namespace stays pinned at exit, with the
	// slot inside, as it would on a node.
	state, err := os.MkdirTemp("", "natterjack")
	must(t, err)
	cfg.StateDir = state
	seen, _ := world(t)
	p := pod(t)
	node := nodeAddr(t)
	want := desired(node)
	families := []string{"ip"}
	if nat64 {
		hostIPv6(t)
		want = desired64(node)
		families = append(families, "ip6")
	}
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	apply := func(dp *Dataplane, want *agent.Desired) {
		t.Helper()
		st, err := dp.Apply(want)
		must(t, err)
		if !st.Serving {
			t.Fatalf("not serving: %s", st.Reason)
		}
	}
	host := func(fn func() error) { must(t, fn()) }
	gateway := func(fn func() error) { gwDo(t, dp, fn) }
	type tables map[string]map[string]string // "host ip" and so on, then object to handle
	read := func() tables {
		t.Helper()
		h := tables{"host slot guard": tableObjects(t, "inet", SlotGuardTable, host)}
		for _, fam := range families {
			h["host "+fam] = tableObjects(t, fam, TableName, host)
			h["gateway "+fam] = tableObjects(t, fam, TableName, gateway)
		}
		return h
	}
	// same checks that every object of before is still there, the same
	// object, and, unless grown, that nothing else is.
	same := func(step string, before tables, grown bool) {
		t.Helper()
		after := read()
		for where, objects := range before {
			for o, handle := range objects {
				if after[where][o] != handle {
					t.Errorf("%s: %s in the %s table was replaced or removed (handle %s, now %q)", step, o, where, handle, after[where][o])
				}
			}
			if !grown && !maps.Equal(objects, after[where]) {
				t.Errorf("%s: the %s table has %v, want %v", step, where, after[where], objects)
			}
		}
	}

	apply(dp, want)
	first := read()

	apply(dp, want)
	same("the same apply again", first, false)

	// More gateways, a second steer and another ring: new sets, maps and
	// regular chains, replaced around the same base chains.
	second := uint32(0x00020000)
	other := netip.MustParseAddr("10.0.7.7")
	grown := *want
	grown.Gateways = map[uint32]netip.Addr{firstMark: node, second: other}
	grown.Nodes = []netip.Addr{node, other}
	var ring [agent.Buckets]uint32
	for i := range ring {
		ring[i] = firstMark
		if i%2 == 1 {
			ring[i] = second
		}
	}
	grown.Rings = map[string][agent.Buckets]uint32{poolName: ring}
	grown.Steers = append(append([]agent.Steer(nil), want.Steers...), agent.Steer{
		Name: "app/other", Pool: poolName, Sources: []netip.Addr{netip.MustParseAddr("10.244.0.99")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	})
	apply(dp, &grown)
	same("an apply that adds a gateway and a steer", first, true)
	if rs := nftDump(); !strings.Contains(rs, "chain pick_00020000") || !strings.Contains(rs, "set excl_1") {
		t.Fatalf("the grown ruleset was not applied:\n%s", rs)
	}
	apply(dp, want)
	same("an apply that removes them again", first, false)
	if rs := nftDump(); strings.Contains(rs, "pick_00020000") || strings.Contains(rs, "excl_1") {
		t.Fatalf("the removed gateway's chains or the removed steer's set are still there:\n%s", rs)
	}

	// A restarted agent: a new process, nothing in memory.
	again, err := New(cfg, testr.New(t))
	must(t, err)
	again.SetMarks(want.Gateways)
	apply(again, want)
	same("a restarted agent's first apply", first, false)

	// Still steered and translated after all of it.
	var from string
	inNS(t, p, func() error { from = echo(t, seen); return nil })
	if from != slotIP {
		t.Fatalf("pod traffic reached the internet from %q after the applies, want %s\n%s", from, slotIP, nftDump())
	}
}

// TestTableRefresh: a base chain the new ruleset no longer has is removed;
// one an earlier release put on another hook or priority is replaced, as
// are its sets and regular chains, and whatever else is in the table goes.
func TestTableRefresh(t *testing.T) {
	privileged(t)
	cmd := exec.CommandContext(t.Context(), "nft", "-f", "-")
	// What an earlier release might have left.
	cmd.Stdin = strings.NewReader(`table ip ` + TableName + ` {
	set stale {
		type ipv4_addr
		elements = { 192.0.2.1 }
	}
	chain legacy {
		ip daddr @stale drop
	}
	chain forward {
		type filter hook forward priority 5; policy accept;
		jump legacy
	}
	chain gone {
		type filter hook input priority 0; policy accept;
	}
}
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install the earlier table: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), "nft", "delete", "table", "ip", TableName).Run() })

	build := func(withGone bool) {
		t.Helper()
		c, err := nftables.New()
		must(t, err)
		r := replaceTable(c, 0, false)
		set, err := r.addrSet("nodes", []netip.Addr{netip.MustParseAddr("192.0.2.2")})
		must(t, err)
		fwd := r.base("forward", nftables.ChainTypeFilter, nftables.ChainHookForward, prioFilter-10, nil)
		r.rule(fwd, addrIn(true, set, false), verdict(expr.VerdictDrop))
		if withGone {
			r.base("gone", nftables.ChainTypeFilter, nftables.ChainHookInput, prioFilter, nil)
		}
		r.finish()
		must(t, c.Flush())
	}
	host := func(fn func() error) { must(t, fn()) }

	build(true)
	rs := nftDump()
	for _, stale := range []string{"set stale", "chain legacy", "priority 5", "jump legacy"} {
		if strings.Contains(rs, stale) {
			t.Errorf("%q from the earlier table is still there:\n%s", stale, rs)
		}
	}
	if !regexp.MustCompile(`chain forward \{\n\t\ttype filter hook forward priority filter - 10; policy accept;`).MatchString(rs) {
		t.Errorf("the forward chain was not moved to its priority:\n%s", rs)
	}
	before := tableObjects(t, "ip", TableName, host)
	if _, ok := before["chain gone"]; !ok {
		t.Fatalf("the kept input chain is missing: %v\n%s", before, rs)
	}

	build(false)
	after := tableObjects(t, "ip", TableName, host)
	if _, ok := after["chain gone"]; ok {
		t.Errorf("a base chain the ruleset no longer has is still there: %v\n%s", after, nftDump())
	}
	if after["chain forward"] != before["chain forward"] || after["set nodes"] != before["set nodes"] {
		t.Errorf("the forward chain or the nodes set was replaced: %v, then %v", before, after)
	}
	if !strings.Contains(nftDump(), "set nodes") {
		t.Errorf("the new set is missing:\n%s", nftDump())
	}
}
