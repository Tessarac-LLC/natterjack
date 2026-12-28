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
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

const (
	secondMark = 2 * firstMark
	streamPort = 7000
)

// streamServer answers each line on internet:streamPort with the same line,
// from the world namespace.
func streamServer(t *testing.T, w netns.NsHandle) {
	t.Helper()
	var l net.Listener
	inNS(t, w, func() error {
		var err error
		l, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp4", net.JoinHostPort(internet, strconv.Itoa(streamPort)))
		return err
	})
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewScanner(c)
				for r.Scan() {
					if _, err := fmt.Fprintln(c, r.Text()); err != nil {
						return
					}
				}
			}()
		}
	}()
}

// trackingFirewall makes the world drop every TCP reset it sends, as an
// EC2 security group drops a server's reset to an interface that never saw
// the connection start: without the node's own reset, a flushed
// connection's client waits for its timeout.
func trackingFirewall(t *testing.T, w netns.NsHandle) {
	t.Helper()
	inNS(t, w, func() error {
		cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
		cmd.Stdin = strings.NewReader("table inet standin {\n\tchain out {\n\t\ttype filter hook output priority 0;\n\t\ttcp flags & rst != 0 drop\n\t}\n}\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %w: %s", err, out)
		}
		return nil
	})
}

// dialIn opens a connection from ns, from laddr when it is set.
func dialIn(t *testing.T, ns netns.NsHandle, network, laddr, raddr string) (net.Conn, error) {
	t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second}
	if laddr != "" {
		var err error
		if strings.HasPrefix(network, "tcp") {
			d.LocalAddr, err = net.ResolveTCPAddr(network, laddr)
		} else {
			d.LocalAddr, err = net.ResolveUDPAddr(network, laddr)
		}
		must(t, err)
	}
	var c net.Conn
	var err error
	run := func() error {
		c, err = d.DialContext(context.Background(), network, raddr)
		return nil // the caller judges the dial
	}
	if ns == netns.None() {
		must(t, run())
	} else {
		inNS(t, ns, run)
	}
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err //nolint:wrapcheck // test helper
}

// roundTrip sends one line and waits a second for its echo.
func roundTrip(c net.Conn, msg string) error {
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := fmt.Fprintln(c, msg); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	b := make([]byte, 64)
	n, err := c.Read(b)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if got := strings.TrimSpace(string(b[:n])); got != msg && !strings.HasPrefix(got, slotIP) {
		return fmt.Errorf("answered %q", got)
	}
	return nil
}

// markOf is the agent mark bits of the conntrack entry of conn, seen from
// its client.
func markOf(t *testing.T, c net.Conn, cfg Config) uint32 {
	t.Helper()
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	must(t, err)
	fam := netlink.InetFamily(netlink.FAMILY_V4)
	if local.Addr().Unmap().Is6() {
		fam = netlink.FAMILY_V6
	}
	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, fam)
	must(t, err)
	for _, f := range flows {
		if f.Forward.SrcPort == local.Port() && net.IP.Equal(f.Forward.SrcIP, local.Addr().Unmap().AsSlice()) {
			return f.Mark & cfg.MarkMask
		}
	}
	t.Fatalf("no flow from %s", local)
	return 0
}

// resetWorld is one node serving its own pod and itself through two marks
// to its own gateway, to the internet behind a firewall that drops the
// server's resets.
type resetWorld struct {
	cfg    Config
	dp     *Dataplane
	pod    netns.NsHandle
	want   *agent.Desired
	target string // where clients dial, IPv4 or NAT64
	tcp    string // tcp4 or tcp6
	udp    string
	echoTo string // the UDP echo service
}

func newResetWorld(t *testing.T, mode Mode, v6 bool) *resetWorld {
	t.Helper()
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	r := &resetWorld{cfg: DefaultConfig(), tcp: "tcp4", udp: "udp4"}
	r.cfg.StateDir = t.TempDir()
	r.cfg.Mode = mode
	_, w := world(t)
	streamServer(t, w)
	trackingFirewall(t, w)
	node := nodeAddr(t)
	r.target = net.JoinHostPort(internet, strconv.Itoa(streamPort))
	r.echoTo = net.JoinHostPort(internet, strconv.Itoa(echoPort))
	if v6 {
		hostIPv6(t)
		r.pod = pod6(t)
		r.want = desired64(node)
		r.target = net.JoinHostPort(synth64(internet), strconv.Itoa(streamPort))
		r.echoTo = net.JoinHostPort(synth64(internet), strconv.Itoa(echoPort))
		r.tcp, r.udp = "tcp6", "udp6"
	} else {
		r.pod = pod(t)
		r.want = desired(node)
	}
	if mode == ModeEBPF {
		bypassNetfilter(t, r.pod, v6)
	}
	r.want.Gateways = map[uint32]netip.Addr{firstMark: node, secondMark: node}
	var err error
	r.dp, err = New(r.cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = r.dp.Teardown() })
	// First (cleanups run last first): the cloud detaches the slot, and
	// the gateway namespace goes on the next apply, so that the test's
	// directory holds no namespace when it is removed.
	t.Cleanup(func() {
		if gw := r.dp.Gateway(); gw != nil {
			_ = gw.Do(func() error {
				l, err := netlink.LinkByName(EgressLink)
				if err != nil {
					return err //nolint:wrapcheck // test cleanup
				}
				return netlink.LinkDel(l) //nolint:wrapcheck // test cleanup
			})
		}
		_, _ = r.dp.Apply(&agent.Desired{NodeIP: node, Nodes: []netip.Addr{node}, Excluded: agent.DefaultExcluded})
	})
	r.apply(t, r.want)
	return r
}

func (r *resetWorld) apply(t *testing.T, want *agent.Desired) Status {
	t.Helper()
	st, err := r.dp.Apply(want)
	must(t, err)
	if !st.Serving || st.Mode != r.cfg.Mode {
		t.Fatalf("serving %v in mode %s, want %s: %s", st.Serving, st.Mode, r.cfg.Mode, st.Reason)
	}
	return st
}

// ringTo deals every bucket to mark.
func ringTo(want *agent.Desired, mark uint32) *agent.Desired {
	next := *want
	var ring [agent.Buckets]uint32
	for i := range ring {
		ring[i] = mark
	}
	next.Rings = map[string][agent.Buckets]uint32{poolName: ring}
	return &next
}

// bypassNetfilter redirects everything the pod sends to the uplink, as a
// CNI's program on the pod's device does (TestEBPFFastPath,
// TestEBPFFastPathNAT64): IPv4 to eth0; IPv6 to the IPv6 uplink, with
// static neighbors, so no neighbor discovery crosses the bypass.
func bypassNetfilter(t *testing.T, p netns.NsHandle, v6 bool) {
	t.Helper()
	dev, up, proto := "vpod", "eth0", unix.ETH_P_IP
	if v6 {
		dev, up, proto = "vpod6", "vpcv6", unix.ETH_P_IPV6
	}
	vpod, err := netlink.LinkByName(dev)
	must(t, err)
	uplink, err := netlink.LinkByName(up)
	must(t, err)
	if v6 {
		var podMAC net.HardwareAddr
		inNS(t, p, func() error {
			eth, err := netlink.LinkByName("eth0")
			if err != nil {
				return err
			}
			podMAC = eth.Attrs().HardwareAddr
			return netlink.NeighSet(&netlink.Neigh{LinkIndex: eth.Attrs().Index, Family: unix.AF_INET6, State: netlink.NUD_PERMANENT, IP: net.ParseIP(pod6GW), HardwareAddr: vpod.Attrs().HardwareAddr})
		})
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: vpod.Attrs().Index, Family: unix.AF_INET6, State: netlink.NUD_PERMANENT, IP: net.ParseIP(pod6IP), HardwareAddr: podMAC}))
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "bypass", Type: ebpf.SchedCLS, License: "Apache-2.0",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 16, asm.Word), // skb->protocol
			asm.JNE.Imm(asm.R2, int32(htons(uint16(proto))), "pass"),
			asm.Mov.Imm(asm.R1, int32(uplink.Attrs().Index)),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRedirect.Call(),
			asm.Return(),
			asm.Mov.Imm(asm.R0, -1).WithSymbol("pass"),
			asm.Return(),
		},
	})
	must(t, err)
	t.Cleanup(func() { _ = prog.Close() })
	l, err := link.AttachTCX(link.TCXOptions{Interface: vpod.Attrs().Index, Program: prog, Attach: ebpf.AttachTCXIngress})
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })
}

// resetSetDump lists the reset set of the family's table.
func resetSetDump(t *testing.T, v6 bool) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "nft", "list", "set", tableFamily(v6), TableName, resetSet).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list set: %v: %s\n%s", err, out, nftDump())
	}
	return string(out)
}

func isConnReset(err error) bool { return errors.Is(err, syscall.ECONNRESET) }

// The connections a flush ends are reset at their next packet, from the
// pod and from the node; nothing else is: not a connection through another
// gateway open at the same time, not a UDP flow, not a new connection that
// reuses an ended one's address and port.
func testFlushedConnectionsAreReset(t *testing.T, mode Mode, v6 bool) {
	r := newResetWorld(t, mode, v6)
	open := func(name string, ns netns.NsHandle, laddr string) net.Conn {
		t.Helper()
		c, err := dialIn(t, ns, r.tcp, laddr, r.target)
		if err != nil {
			t.Fatalf("%s: dial: %v\n%s", name, err, nftDump())
		}
		if err := roundTrip(c, name); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, nftDump())
		}
		return c
	}
	// Through the first mark: a pod's and the node's connections, and a
	// pod's UDP flow.
	fromPod := open("pod", r.pod, "")
	fromNode := open("node", netns.None(), "")
	udp, err := dialIn(t, r.pod, r.udp, "", r.echoTo)
	must(t, err)
	if err := roundTrip(udp, "udp"); err != nil {
		t.Fatalf("udp: %v", err)
	}
	for name, c := range map[string]net.Conn{"pod": fromPod, "node": fromNode, "udp": udp} {
		if m := markOf(t, c, r.cfg); m != firstMark {
			t.Fatalf("%s's flow carries mark %#x, want %#x", name, m, firstMark)
		}
	}
	// Through the second: a pod's connection that has nothing to do with
	// the failure.
	second := ringTo(r.want, secondMark)
	r.apply(t, second)
	other := open("other", r.pod, "")
	if m := markOf(t, other, r.cfg); m != secondMark {
		t.Fatalf("the unrelated connection carries mark %#x, want %#x", m, secondMark)
	}

	// The first gateway fails.
	failed := *second
	failed.Failed = []uint32{firstMark}
	r.apply(t, &failed)
	for name, c := range map[string]net.Conn{"pod": fromPod, "node": fromNode} {
		start := time.Now()
		err := roundTrip(c, name)
		if !isConnReset(err) {
			t.Fatalf("the %s's flushed connection: %v, want a reset\n%s", name, err, nftDump())
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("the %s's reset took %v", name, took)
		}
	}
	if err := roundTrip(other, "other"); err != nil {
		t.Fatalf("the connection through the live gateway: %v\n%s", err, nftDump())
	}
	if err := roundTrip(udp, "udp"); err != nil {
		t.Fatalf("the UDP flow is not steered again: %v", err)
	}
	if m := markOf(t, udp, r.cfg); m != secondMark {
		t.Fatalf("the UDP flow carries mark %#x after the flush, want %#x", m, secondMark)
	}
	// A new connection from the ended one's address and port is not reset.
	again := open("again", r.pod, fromPod.LocalAddr().String())
	for i := range 3 {
		if err := roundTrip(again, "again"); err != nil {
			t.Fatalf("round %d of a new connection reusing a reset one's port: %v\n%s", i, err, nftDump())
		}
	}
	// The records outlive the table's refresh.
	if st := r.apply(t, &failed); mode == ModeEBPF && st.Diverted == 0 {
		t.Fatal("no packet went through the eBPF fast path: the bypass emulation proves nothing")
	}
	out := resetSetDump(t, v6)
	local, err := netip.ParseAddrPort(fromNode.LocalAddr().String())
	must(t, err)
	if !strings.Contains(out, " . "+strconv.Itoa(int(local.Port()))+" . ") {
		t.Fatalf("the node's ended connection (port %d) is no longer recorded after an apply:\n%s", local.Port(), out)
	}
	if ResetsRecorded() == 0 {
		t.Fatal("nothing counted as recorded")
	}
}

func tableFamily(v6 bool) string {
	if v6 {
		return "ip6"
	}
	return "ip"
}

func TestFlushedConnectionsAreReset(t *testing.T) {
	testFlushedConnectionsAreReset(t, ModeNFTables, false)
}

func TestFlushedConnectionsAreResetNAT64(t *testing.T) {
	testFlushedConnectionsAreReset(t, ModeNFTables, true)
}

func TestFlushedConnectionsAreResetEBPF(t *testing.T) {
	testFlushedConnectionsAreReset(t, ModeEBPF, false)
}

func TestFlushedConnectionsAreResetEBPFNAT64(t *testing.T) {
	testFlushedConnectionsAreReset(t, ModeEBPF, true)
}

// A gateway whose mark is taken by another (its pod gone or replaced) has
// its connections flushed, and reset, at once.
func TestConnectionsOfAReplacedGatewayAreReset(t *testing.T) {
	r := newResetWorld(t, ModeNFTables, false)
	c, err := dialIn(t, r.pod, r.tcp, "", r.target)
	must(t, err)
	must(t, roundTrip(c, "before"))
	gone := *ringTo(r.want, secondMark)
	gone.Gateways = map[uint32]netip.Addr{secondMark: r.want.Gateways[secondMark]}
	r.apply(t, &gone)
	if err := roundTrip(c, "after"); !isConnReset(err) {
		t.Fatalf("a gone gateway's connection: %v, want a reset\n%s", err, nftDump())
	}
}

// An agent that restarts flushes nothing, so it resets nothing: every
// connection open across it goes on.
func TestAgentRestartResetsNothing(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(tableFamily(v6), func(t *testing.T) {
			r := newResetWorld(t, ModeNFTables, v6)
			fromPod, err := dialIn(t, r.pod, r.tcp, "", r.target)
			must(t, err)
			fromNode, err := dialIn(t, netns.None(), r.tcp, "", r.target)
			must(t, err)
			must(t, roundTrip(fromPod, "pod"))
			must(t, roundTrip(fromNode, "node"))
			// The agent's process ends; the kernel's state stays.
			next, err := New(r.cfg, testr.New(t))
			must(t, err)
			r.dp = next
			for range 3 {
				r.apply(t, r.want)
			}
			for name, c := range map[string]net.Conn{"pod": fromPod, "node": fromNode} {
				if err := roundTrip(c, name); err != nil {
					t.Fatalf("the %s's connection across an agent restart: %v\n%s", name, err, nftDump())
				}
			}
			if out := resetSetDump(t, v6); strings.Contains(out, "elements") {
				t.Fatalf("an agent restart recorded connections to reset:\n%s", out)
			}
		})
	}
}

// A connection whose conntrack entry went for any other reason (it timed
// out, the node restarted, an operator flushed conntrack) was never
// flushed by the agent, and is never reset by the node: a rule that reset
// every unanswered non-SYN segment would end it.
func TestConnectionThatConntrackLostIsNotReset(t *testing.T) {
	r := newResetWorld(t, ModeNFTables, false)
	c, err := dialIn(t, r.pod, r.tcp, "", r.target)
	must(t, err)
	must(t, roundTrip(c, "before"))
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	must(t, err)
	n, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, netlink.FAMILY_V4, portFilter(local.Port()))
	must(t, err)
	if n == 0 {
		t.Fatal("the connection had no conntrack entry to lose")
	}
	if err := roundTrip(c, "after"); isConnReset(err) {
		t.Fatalf("the node reset a connection it never flushed: %v\n%s", err, nftDump())
	}
	if out := resetSetDump(t, false); strings.Contains(out, "elements") {
		t.Fatalf("a connection the agent did not flush was recorded:\n%s", out)
	}
}

// portFilter matches the flows from a source port.
type portFilter uint16

func (p portFilter) MatchConntrackFlow(f *netlink.ConntrackFlow) bool {
	return f.Forward.SrcPort == uint16(p)
}

// Many flushed connections at once: they are recorded in batches up to the
// set's bound, and the rest are counted and left to time out. Reports how
// long the flush and the records took and what the records cost the kernel.
func TestFlushedConnectionsAtScale(t *testing.T) {
	privileged(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	node := nodeAddr(t)
	gone := netip.MustParseAddr("192.0.2.77")
	want := &agent.Desired{NodeIP: node, Nodes: []netip.Addr{node, gone}, Gateways: map[uint32]netip.Addr{firstMark: gone}}
	_, err = dp.Apply(want)
	must(t, err)

	const flows = resetMax + 3000
	start := time.Now()
	for i := range flows {
		src := net.IPv4(10, 244, byte(i>>16), byte(i>>8)).To4()
		port := uint16(1024 + i%60000)
		f := &netlink.ConntrackFlow{
			FamilyType: netlink.FAMILY_V4,
			Forward:    netlink.IPTuple{SrcIP: src, DstIP: net.ParseIP(internet).To4(), Protocol: unix.IPPROTO_TCP, SrcPort: port, DstPort: 443},
			Reverse:    netlink.IPTuple{SrcIP: net.ParseIP(internet).To4(), DstIP: src, Protocol: unix.IPPROTO_TCP, SrcPort: 443, DstPort: port},
			Mark:       firstMark, TimeOut: 600,
			ProtoInfo: &netlink.ProtoInfoTCP{State: 3}, // established
		}
		must(t, netlink.ConntrackCreate(netlink.ConntrackTable, netlink.FAMILY_V4, f))
	}
	t.Logf("created %d flows in %v", flows, time.Since(start))

	recorded, dropped := ResetsRecorded(), ResetsDropped()
	want.Failed = []uint32{firstMark}
	start = time.Now()
	_, err = dp.Apply(want)
	must(t, err)
	took := time.Since(start)
	gotRecorded, gotDropped := ResetsRecorded()-recorded, ResetsDropped()-dropped
	t.Logf("flushed and recorded in %v: %d recorded, %d not", took, gotRecorded, gotDropped)
	if gotRecorded != resetMax || gotDropped != flows-resetMax {
		t.Fatalf("recorded %d and dropped %d of %d; want %d and %d", gotRecorded, gotDropped, flows, resetMax, flows-resetMax)
	}
	if took > 30*time.Second {
		t.Fatalf("flushing %d flows took %v", flows, took)
	}
	// An apply after it keeps the records and adds none.
	start = time.Now()
	_, err = dp.Apply(want)
	must(t, err)
	t.Logf("the next apply took %v", time.Since(start))
	if n := len(regexp.MustCompile(`\. 443\b`).FindAllString(resetSetDump(t, false), -1)); n != resetMax {
		t.Fatalf("%d records after the next apply, want %d", n, resetMax)
	}
}

// What a full set of records costs the kernel, alone: no conntrack entry
// is created or freed meanwhile.
func TestResetRecordsMemory(t *testing.T) {
	privileged(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	node := nodeAddr(t)
	_, err = dp.Apply(&agent.Desired{NodeIP: node, Nodes: []netip.Addr{node}})
	must(t, err)
	tuples := make([]resetTuple, resetMax)
	for i := range tuples {
		tuples[i] = resetTuple{src: netip.AddrFrom4([4]byte{10, 244, byte(i >> 8), byte(i)}), dst: netip.MustParseAddr(internet), srcPort: uint16(1024 + i), dstPort: 443}
	}
	before := slab(t)
	start := time.Now()
	dp.recordResets(unix.AF_INET, tuples)
	took := time.Since(start)
	grew := slab(t) - before
	t.Logf("%d records in %v; kernel slab +%d kB, %d bytes a record", resetMax, took, grew/1024, grew/resetMax)
	if grew > 64<<20 {
		t.Fatalf("a full set costs the kernel %d MB", grew>>20)
	}
}

// slab is the kernel's slab memory, in bytes.
func slab(t *testing.T) int64 {
	t.Helper()
	b, err := exec.CommandContext(context.Background(), "awk", "/^Slab:/ {print $2 * 1024}", "/proc/meminfo").Output()
	must(t, err)
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	must(t, err)
	return n
}

// A set that already holds some records takes as many more as it has room
// for, however the batches fall, and the rest are counted.
func TestResetRecordsFillAPartlyFullSet(t *testing.T) {
	privileged(t)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	node := nodeAddr(t)
	_, err = dp.Apply(&agent.Desired{NodeIP: node, Nodes: []netip.Addr{node}})
	must(t, err)
	tuple := func(i int) resetTuple {
		return resetTuple{src: netip.AddrFrom4([4]byte{10, 245, byte(i >> 8), byte(i)}), dst: netip.MustParseAddr(internet), srcPort: uint16(1024 + i%60000), dstPort: 443}
	}
	const first = 100
	var some []resetTuple
	for i := range first {
		some = append(some, tuple(i))
	}
	dp.recordResets(unix.AF_INET, some)
	recorded, dropped := ResetsRecorded(), ResetsDropped()
	var more []resetTuple
	for i := first; i < first+resetMax; i++ {
		more = append(more, tuple(i))
	}
	start := time.Now()
	dp.recordResets(unix.AF_INET, more)
	t.Logf("%d records into a set holding %d in %v", len(more), first, time.Since(start))
	if got, lost := ResetsRecorded()-recorded, ResetsDropped()-dropped; got != resetMax-first || lost != first {
		t.Fatalf("recorded %d and dropped %d; want %d and %d: a full set's room was left unused", got, lost, resetMax-first, first)
	}
}
