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
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEBPFFastPathNAT64 is TestEBPFFastPath for an IPv6 pod on a CNI that
// bypasses netfilter: its NAT64 flows are diverted to be steered.
func TestEBPFFastPathNAT64(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	hostIPv6(t)
	seen, _ := world(t)
	p := pod6(t)
	node := nodeAddr(t)
	want := desired64(node)

	// Static neighbours, so no neighbour discovery crosses the bypass.
	vpod, err := netlink.LinkByName("vpod6")
	must(t, err)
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

	// The bypass: everything IPv6 the pod sends is redirected to the IPv6
	// uplink at once, as the CNIs' programs on the pod's device do.
	up, err := netlink.LinkByName("vpcv6")
	must(t, err)
	bypass, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "bypass6", Type: ebpf.SchedCLS, License: "Apache-2.0",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 16, asm.Word), // skb->protocol
			asm.JNE.Imm(asm.R2, int32(htons(unix.ETH_P_IPV6)), "pass"),
			asm.Mov.Imm(asm.R1, int32(up.Attrs().Index)),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRedirect.Call(),
			asm.Return(),
			asm.Mov.Imm(asm.R0, -1).WithSymbol("pass"),
			asm.Return(),
		},
	})
	must(t, err)
	defer func() { _ = bypass.Close() }()
	bl, err := link.AttachTCX(link.TCXOptions{Interface: vpod.Attrs().Index, Program: bypass, Attach: ebpf.AttachTCXIngress})
	must(t, err)
	defer func() { _ = bl.Close() }()

	target := synth64(internet)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Mode = ModeNFTables
	nft, err := New(cfg, testr.New(t))
	must(t, err)
	_, err = nft.Apply(want)
	must(t, err)
	var fromPod string
	inNS(t, p, func() error { fromPod = echo6(t, nil, target, "bypass"); return nil })
	if fromPod == slotIP {
		t.Fatal("the bypass emulation did not bypass netfilter: the IPv6 pod was steered in nftables mode")
	}

	cfg.Mode = ModeEBPF
	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })
	st, err := dp.Apply(want)
	must(t, err)
	if !st.Serving || st.Mode != ModeEBPF {
		t.Fatalf("eBPF mode: serving %v, mode %s: %s", st.Serving, st.Mode, st.Reason)
	}
	before := st.Diverted
	inNS(t, p, func() error { fromPod = echo6(t, seen, target, "fast"); return nil })
	if fromPod != slotIP {
		t.Fatalf("IPv6 pod traffic through the fast path reached the internet from %q, want %s\n%s", fromPod, slotIP, fastPathDump(t))
	}
	st, err = dp.Apply(want)
	must(t, err)
	if st.Diverted == before {
		t.Fatal("the diverted count did not move for NAT64 traffic")
	}

	// A NAT64 address of an excluded (private) destination is not diverted.
	before = st.Diverted
	inNS(t, p, func() error {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "udp6", net.JoinHostPort(synth64(privateNode), strconv.Itoa(9)))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_, err = c.Write([]byte("excluded"))
		return err
	})
	st, err = dp.Apply(want)
	must(t, err)
	if st.Diverted != before {
		t.Fatalf("traffic to an excluded NAT64 destination was diverted: %d -> %d", before, st.Diverted)
	}

	gwDo(t, dp, func() error { // the cloud detaches the slot
		l, err := netlink.LinkByName(EgressLink)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
}
