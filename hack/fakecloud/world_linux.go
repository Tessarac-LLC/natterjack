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
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// The fake internet: one host that answers with the caller's address.
const (
	internetHost   = "203.0.113.1"
	internetRouter = "203.0.113.254"
	internetLink   = "njinet"
	internetNS     = "internet"
)

// World is the fake VPC's network, built in the container the fake runs
// in. Each subnet is a bridge holding the subnet's router address; each
// slot is a veth pair whose far end sits on its subnet's bridge and whose
// near end, with the slot's MAC, is moved into the node it is attached
// to. Traffic leaving a subnet for the internet is translated to the
// slot's Elastic IP; node traffic arriving from the kind network leaves
// from the node public address. Nothing comes in unless it answers
// something that went out, as with a slot's security group.
//
// An egress address and its Elastic IP are translated one to one, without
// state, as an internet gateway does, and the security group's connection
// tracking is modeled on its own: a flow's replies come in only if the
// flow started on the slot holding the address now (for TCP, with its SYN;
// for UDP, any datagram out), and moving the address loses what was
// tracked for it, as EC2 tracks per interface. A slot with an untracked
// group (SecurityGroup.Untracked) admits everything to its addresses.
type World struct {
	cfg   *Config
	world netns.NsHandle
	inet  netns.NsHandle

	// mu serializes moving slots; attached is each attached slot's node,
	// by slot index.
	mu       sync.Mutex
	attached map[int]string
}

// NewWorld builds the network. It must run in the container's own
// network namespace, with the host's process namespace visible.
func NewWorld(ctx context.Context, cfg *Config) (*World, error) {
	self, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("open own namespace: %w", err)
	}
	w := &World{cfg: cfg, world: self, attached: map[int]string{}}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600); err != nil {
		return nil, fmt.Errorf("enable forwarding: %w", err)
	}
	if err := w.enableIPv6(); err != nil {
		return nil, err
	}
	for i := range cfg.Subnets {
		if err := w.bridge(i); err != nil {
			return nil, err
		}
	}
	for i := range cfg.Slots {
		if err := w.ensurePair(i); err != nil {
			return nil, err
		}
	}
	if err := w.internet(); err != nil {
		return nil, err
	}
	if err := w.nat(ctx); err != nil {
		return nil, err
	}
	// Tracking starts only at a connection's start, for TCP its SYN: a
	// mid-stream packet out of an address that moved starts nothing, as on
	// an EC2 interface that did not see the connection begin.
	if err := os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_tcp_loose", []byte("0"), 0o600); err != nil {
		return nil, fmt.Errorf("strict TCP tracking: %w", err)
	}
	if err := w.ipv6(ctx); err != nil {
		return nil, err
	}
	if err := w.privateSubnets(ctx); err != nil {
		return nil, err
	}
	// The VPC delivers each egress address to the slot holding it.
	for _, s := range cfg.Slots {
		if s.EgressIP != "" {
			if err := w.MoveAddress(s.EgressIP, &s); err != nil {
				return nil, err
			}
		}
	}
	go w.replug(ctx)
	return w, nil
}

func bridgeName(i int) string { return fmt.Sprintf("njbr%d", i) }
func slotName(i int) string   { return fmt.Sprintf("njs%d", i) }
func peerName(i int) string   { return fmt.Sprintf("njw%d", i) }

// bridgeMAC is subnet i's bridge's fixed, locally administered address,
// apart from the slots' 02:4e:4a prefix.
func bridgeMAC(i int) net.HardwareAddr { return net.HardwareAddr{0x02, 0x4e, 0x42, 0, 0, byte(i)} } //nolint:gosec // a handful of subnets

func (w *World) bridge(i int) error {
	sn := w.cfg.Subnets[i]
	prefix, err := netip.ParsePrefix(sn.CIDR)
	if err != nil {
		return fmt.Errorf("subnet %s: %w", sn.ID, err)
	}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: bridgeName(i)}}
	if err := netlink.LinkAdd(br); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("add bridge for %s: %w", sn.ID, err)
	}
	// A bridge without an address of its own takes its lowest port's, and
	// changes it when ports come and go; a changed address flushes the
	// bridge's neighbors, the slots' permanent NAT64 next hops among them.
	// Once set, it stays: a slot reattached through a new port with a
	// lower MAC no longer loses its route.
	if err := netlink.LinkSetHardwareAddr(br, bridgeMAC(i)); err != nil {
		return fmt.Errorf("set the address of the bridge for %s: %w", sn.ID, err)
	}
	router := prefix.Masked().Addr().Next()
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: router.AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 32)}}
	if err := netlink.AddrReplace(br, addr); err != nil {
		return fmt.Errorf("address bridge for %s: %w", sn.ID, err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		return fmt.Errorf("bring up bridge for %s: %w", sn.ID, err)
	}
	return nil
}

func (w *World) slotIndex(s *Slot) int {
	for i := range w.cfg.Slots {
		if w.cfg.Slots[i].ID == s.ID {
			return i
		}
	}
	return -1
}

func (w *World) subnetIndex(id string) int {
	for i := range w.cfg.Subnets {
		if w.cfg.Subnets[i].ID == id {
			return i
		}
	}
	return -1
}

// ensurePair creates slot i's veth pair if its near end is not in the
// world. A pair is lost when the node namespace holding it is destroyed,
// as a stopped kind node's is.
func (w *World) ensurePair(i int) error {
	s := w.cfg.Slots[i]
	if _, err := netlink.LinkByName(slotName(i)); err == nil {
		return nil
	}
	if l, err := netlink.LinkByName(peerName(i)); err == nil {
		_ = netlink.LinkDel(l)
	}
	mac, err := net.ParseMAC(s.MAC)
	if err != nil {
		return fmt.Errorf("slot %s: %w", s.ID, err)
	}
	br, err := netlink.LinkByName(bridgeName(w.subnetIndex(s.Subnet)))
	if err != nil {
		return fmt.Errorf("slot %s bridge: %w", s.ID, err)
	}
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: slotName(i), HardwareAddr: mac, MTU: 1500},
		PeerName:  peerName(i),
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("add slot %s: %w", s.ID, err)
	}
	// A VPC carries packets with finished checksums. A veth carries what
	// its sender left to the hardware: a TCP checksum the kernel left for
	// an offload a veth never does reaches the far end unfinished, and an
	// encapsulated one stays so inside the payload, where nothing on the
	// way fixes it. So the slot computes its own, as a kernel does before
	// a device without the offload; the setting moves with the interface
	// into the node.
	if out, err := exec.Command("ethtool", "-K", slotName(i), "tx", "off", "tx-udp_tnl-segmentation", "off", "tx-udp_tnl-csum-segmentation", "off").CombinedOutput(); err != nil { //nolint:gosec,noctx // the fake's own command
		return fmt.Errorf("slot %s: checksum offload off: %w: %s", s.ID, err, out)
	}
	peer, err := netlink.LinkByName(peerName(i))
	if err != nil {
		return fmt.Errorf("slot %s peer: %w", s.ID, err)
	}
	if err := netlink.LinkSetMaster(peer, br); err != nil {
		return fmt.Errorf("slot %s onto its subnet: %w", s.ID, err)
	}
	if err := netlink.LinkSetUp(peer); err != nil {
		return fmt.Errorf("bring up slot %s peer: %w", s.ID, err)
	}
	return nil
}

func (w *World) internet() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := netlink.LinkByName(internetLink); err == nil {
		return errors.New("the internet already exists; start the fake in a fresh container")
	}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: internetLink}, PeerName: "njinet-peer"}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("add internet link: %w", err)
	}
	if err := setAddr(internetLink, internetRouter+"/24"); err != nil {
		return err
	}
	inet, err := netns.NewNamed(internetNS)
	if err != nil {
		return fmt.Errorf("create internet namespace: %w", err)
	}
	// NewNamed moved this thread into the new namespace.
	if err := netns.Set(w.world); err != nil {
		return fmt.Errorf("return to own namespace: %w", err)
	}
	w.inet = inet
	peer, err := netlink.LinkByName("njinet-peer")
	if err != nil {
		return fmt.Errorf("internet peer: %w", err)
	}
	if err := netlink.LinkSetNsFd(peer, int(inet)); err != nil {
		return fmt.Errorf("move internet peer: %w", err)
	}
	h, err := netlink.NewHandleAt(inet)
	if err != nil {
		return fmt.Errorf("open internet namespace: %w", err)
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("internet lo: %w", err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		return fmt.Errorf("internet lo: %w", err)
	}
	p, err := h.LinkByName("njinet-peer")
	if err != nil {
		return fmt.Errorf("internet peer: %w", err)
	}
	if err := h.LinkSetName(p, "eth0"); err != nil {
		return fmt.Errorf("name internet link: %w", err)
	}
	ip, _ := netlink.ParseAddr(internetHost + "/24")
	if err := h.AddrAdd(p, ip); err != nil {
		return fmt.Errorf("address internet host: %w", err)
	}
	if err := h.LinkSetUp(p); err != nil {
		return fmt.Errorf("bring up internet host: %w", err)
	}
	if err := h.RouteAdd(&netlink.Route{LinkIndex: p.Attrs().Index, Gw: net.ParseIP(internetRouter)}); err != nil {
		return fmt.Errorf("internet default route: %w", err)
	}
	return nil
}

func setAddr(link, cidr string) error {
	l, err := netlink.LinkByName(link)
	if err != nil {
		return fmt.Errorf("%s: %w", link, err)
	}
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		return fmt.Errorf("%s: %w", cidr, err)
	}
	if err := netlink.AddrReplace(l, a); err != nil {
		return fmt.Errorf("address %s: %w", link, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("bring up %s: %w", link, err)
	}
	return nil
}

// nat installs the address translation and the inbound filter.
func (w *World) nat(ctx context.Context) error {
	var b strings.Builder
	fmt.Fprintf(&b, "table ip fakecloud {\n")
	var egress []string
	for _, s := range w.cfg.Slots {
		if s.EgressIP != "" {
			egress = append(egress, s.EgressIP)
		}
	}
	fmt.Fprintf(&b, "  set egress_live { type ipv4_addr; }\n")
	// The addresses of slots with an untracked group, now (MoveAddress).
	fmt.Fprintf(&b, "  set untracked { type ipv4_addr; }\n")
	if len(egress) > 0 {
		fmt.Fprintf(&b, "  set egress_all { type ipv4_addr; elements = { %s }; }\n", strings.Join(egress, ", "))
	} else {
		fmt.Fprintf(&b, "  set egress_all { type ipv4_addr; }\n")
	}
	fmt.Fprintf(&b, "  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n")
	var subnets []string
	for _, sn := range w.cfg.Subnets {
		subnets = append(subnets, sn.CIDR)
	}
	for _, s := range w.cfg.Slots {
		if s.PublicIP != "" {
			fmt.Fprintf(&b, "    oifname %q ip saddr %s snat to %s\n", internetLink, s.PrivateIP, s.PublicIP)
		}
	}
	if w.cfg.NodePublicIP != "" {
		fmt.Fprintf(&b, "    oifname %q ip saddr != { %s } snat to %s\n", internetLink, strings.Join(subnets, ", "), w.cfg.NodePublicIP)
	}
	fmt.Fprintf(&b, "  }\n")
	// An egress address and its Elastic IP, one to one and without state,
	// as an internet gateway translates: in before tracking sees the packet
	// (raw), out after the forward filter.
	fmt.Fprintf(&b, "  chain egress_in {\n    type filter hook prerouting priority raw - 10; policy accept;\n")
	for _, s := range w.cfg.Slots {
		if s.EgressIP != "" {
			fmt.Fprintf(&b, "    iifname %q ip daddr %s ip daddr set %s\n", internetLink, s.EgressEIP, s.EgressIP)
		}
	}
	fmt.Fprintf(&b, "  }\n  chain egress_out {\n    type filter hook postrouting priority srcnat + 10; policy accept;\n")
	for _, s := range w.cfg.Slots {
		if s.EgressIP != "" {
			fmt.Fprintf(&b, "    oifname %q ip saddr %s ip saddr set %s\n", internetLink, s.EgressIP, s.EgressEIP)
		}
	}
	fmt.Fprintf(&b, "  }\n  chain forward {\n    type filter hook forward priority filter; policy accept;\n")
	// Nothing reaches or leaves an egress address whose Elastic IP is not
	// associated where it is, replies to its flows included.
	fmt.Fprintf(&b, "    iifname %q ip daddr @egress_all ip daddr != @egress_live drop\n", internetLink)
	fmt.Fprintf(&b, "    oifname %q ip saddr @egress_all ip saddr != @egress_live drop\n", internetLink)
	// The security groups: an untracked slot's addresses take everything;
	// any other's only replies to what it started.
	fmt.Fprintf(&b, "    iifname %q ip daddr @untracked accept\n", internetLink)
	fmt.Fprintf(&b, "    iifname %q ct state established,related accept\n", internetLink)
	fmt.Fprintf(&b, "    iifname %q drop\n", internetLink)
	// A slot without an Elastic IP has no way out; nor has a subnet
	// whose route table has no internet gateway.
	for _, s := range w.cfg.Slots {
		if s.PublicIP == "" {
			fmt.Fprintf(&b, "    oifname %q ip saddr %s drop\n", internetLink, s.PrivateIP)
		}
	}
	for i, sn := range w.cfg.Subnets {
		// A private subnet reaches the internet only through the slot its
		// route table names (privateSubnets).
		if sn.NoInternet || sn.DefaultRoute != "" {
			fmt.Fprintf(&b, "    iifname %q oifname %q drop\n", bridgeName(i), internetLink)
		}
	}
	fmt.Fprintf(&b, "  }\n}\n")
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s\n%s", err, out, b.String())
	}
	return nil
}

// SetEgress implements Links.
func (w *World) SetEgress(ip string, live bool) error {
	op := "delete"
	if live {
		op = "add"
	}
	out, err := exec.Command("nft", op, "element", "ip", "fakecloud", "egress_live", "{", ip, "}").CombinedOutput() //nolint:gosec,noctx // the fake's own command
	// Deleting an element that is not there is not a failure here.
	if err != nil && (live || !strings.Contains(string(out), "No such file")) {
		return fmt.Errorf("egress %s live=%v: %w: %s", ip, live, err, out)
	}
	return nil
}

// Attach implements Links: it moves the slot's near end into the node.
func (w *World) Attach(s *Slot, in *Instance) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := w.slotIndex(s)
	if err := w.reclaim(i); err != nil {
		return err
	}
	if err := w.plug(i, in.Node); err != nil {
		return err
	}
	w.attached[i] = in.Node
	return nil
}

// plug moves slot i's near end, in the world, into node's namespace.
func (w *World) plug(i int, node string) error {
	s := w.cfg.Slots[i]
	pid, err := nodePID(node)
	if err != nil {
		return err
	}
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return fmt.Errorf("open %s's namespace: %w", node, err)
	}
	defer func() { _ = ns.Close() }()
	l, err := netlink.LinkByName(slotName(i))
	if err != nil {
		return fmt.Errorf("slot %s: %w", s.ID, err)
	}
	if err := netlink.LinkSetDown(l); err != nil {
		return fmt.Errorf("slot %s down: %w", s.ID, err)
	}
	if err := netlink.LinkSetNsFd(l, int(ns)); err != nil {
		return fmt.Errorf("move slot %s into %s: %w", s.ID, node, err)
	}
	return nil
}

// Detach implements Links: it takes the slot's near end back from
// wherever the node put it.
func (w *World) Detach(s *Slot) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := w.slotIndex(s)
	delete(w.attached, i)
	return w.reclaim(i)
}

// replug puts attached slots back into their nodes when they run again.
// A stopped kind node's namespace goes, and the slot's veth with it; EC2
// keeps a stopped instance's network interfaces attached and reattaches
// them when it starts ("How EC2 instance stop and start works").
func (w *World) replug(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		w.mu.Lock()
		for i, node := range w.attached {
			if w.held(i) {
				continue
			}
			if _, err := nodePID(node); err != nil {
				continue // still stopped
			}
			err := w.ensurePair(i)
			if err == nil {
				err = w.plug(i, node)
			}
			if err != nil {
				log.Printf("reattach slot %s to %s: %v", w.cfg.Slots[i].ID, node, err)
				continue
			}
			log.Printf("slot %s reattached to %s, which runs again", w.cfg.Slots[i].ID, node)
		}
		w.mu.Unlock()
	}
}

// held reports whether slot i's near end is in the world or in a node.
func (w *World) held(i int) bool {
	if _, err := netlink.LinkByName(slotName(i)); err == nil {
		return true
	}
	mac := strings.ToLower(w.cfg.Slots[i].MAC)
	found := false
	for _, ns := range w.namespaces() {
		if !found {
			if h, err := netlink.NewHandleAt(ns); err == nil {
				links, _ := h.LinkList()
				for _, l := range links {
					if l.Type() == "veth" && l.Attrs().HardwareAddr.String() == mac {
						found = true
					}
				}
				h.Close()
			}
		}
		_ = ns.Close()
	}
	return found
}

// reclaim brings slot i's near end back into the world, or recreates it
// when the namespace that held it is gone.
func (w *World) reclaim(i int) error {
	s := w.cfg.Slots[i]
	if _, err := netlink.LinkByName(slotName(i)); err == nil {
		return nil
	}
	mac, err := net.ParseMAC(s.MAC)
	if err != nil {
		return fmt.Errorf("slot %s: %w", s.ID, err)
	}
	for _, ns := range w.namespaces() {
		found, err := w.takeBack(ns, mac, i)
		_ = ns.Close()
		if err != nil {
			return fmt.Errorf("slot %s: %w", s.ID, err)
		}
		if found {
			return nil
		}
	}
	return w.ensurePair(i)
}

func (w *World) takeBack(ns netns.NsHandle, mac net.HardwareAddr, i int) (bool, error) {
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return false, nil //nolint:nilerr // a namespace that went away holds nothing
	}
	defer h.Close()
	links, err := h.LinkList()
	if err != nil {
		return false, nil //nolint:nilerr // as above
	}
	for _, l := range links {
		if l.Type() != "veth" || l.Attrs().HardwareAddr.String() != mac.String() {
			continue
		}
		if err := h.LinkSetDown(l); err != nil {
			return false, fmt.Errorf("down: %w", err)
		}
		if err := h.LinkSetNsFd(l, int(w.world)); err != nil {
			return false, fmt.Errorf("move back: %w", err)
		}
		back, err := netlink.LinkByIndex(l.Attrs().Index)
		if err != nil || back.Attrs().HardwareAddr.String() != mac.String() {
			// The index was taken in the world; find it by MAC.
			back = nil
			all, err := netlink.LinkList()
			if err != nil {
				return false, fmt.Errorf("list: %w", err)
			}
			for _, a := range all {
				if a.Attrs().HardwareAddr.String() == mac.String() && a.Type() == "veth" {
					back = a
				}
			}
			if back == nil {
				return false, errors.New("moved back but not found")
			}
		}
		addrs, _ := netlink.AddrList(back, netlink.FAMILY_ALL)
		for i := range addrs {
			_ = netlink.AddrDel(back, &addrs[i])
		}
		if back.Attrs().Name != slotName(i) {
			if err := netlink.LinkSetName(back, slotName(i)); err != nil {
				return false, fmt.Errorf("rename: %w", err)
			}
		}
		return true, nil
	}
	return false, nil
}

// namespaces returns the network namespaces a slot's near end can be in:
// each of this VPC's nodes' own, and those its nodes pin with bind mounts,
// which is how the agent keeps its gateway namespace. Nothing else on the
// host is looked at: another fake on the same host gives its slots the
// same MACs, and taking those would break that test.
func (w *World) namespaces() []netns.NsHandle {
	nodes := map[string]bool{}
	for i := range w.cfg.Instances {
		nodes[w.cfg.Instances[i].Node] = true
	}
	seen := map[string]bool{}
	var out []netns.NsHandle
	add := func(ns netns.NsHandle, err error) {
		if err != nil {
			return
		}
		if id := ns.UniqueId(); seen[id] {
			_ = ns.Close()
			return
		}
		seen[ns.UniqueId()] = true
		out = append(out, ns)
	}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		if comm, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "comm")); strings.TrimSpace(string(comm)) != "systemd" {
			continue
		}
		host, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "root", "etc", "hostname"))
		if !nodes[strings.TrimSpace(string(host))] {
			continue
		}
		pid, _ := strconv.Atoi(p.Name())
		add(netns.GetFromPid(pid))
		for _, m := range nsfsMounts(pid) {
			add(netns.GetFromPath(filepath.Join("/proc", p.Name(), "root", m)))
		}
	}
	return out
}

// nsfsMounts lists the namespace bind mounts in pid's mount namespace.
func nsfsMounts(pid int) []string {
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "mountinfo"))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// id parent major:minor root mountpoint options... - fstype source super
		fields := strings.Fields(sc.Text())
		for j, x := range fields {
			if x == "-" && j+1 < len(fields) && fields[j+1] == "nsfs" && len(fields) > 4 {
				out = append(out, fields[4])
			}
		}
	}
	return out
}

// nodePID finds the init process of the kind node container named node.
func nodePID(node string) (int, error) {
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return 0, fmt.Errorf("read /proc: %w", err)
	}
	best := 0
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "comm"))
		if strings.TrimSpace(string(comm)) != "systemd" {
			continue
		}
		host, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "root", "etc", "hostname"))
		if strings.TrimSpace(string(host)) == node && (best == 0 || pid < best) {
			best = pid
		}
	}
	if best == 0 {
		return 0, fmt.Errorf("no running node %s; is the fake in the host's process namespace?", node)
	}
	return best, nil
}

// vpcDNS is the Amazon DNS server's address every VPC answers on, where a
// standby gateway's agent connects through its slot (its standby test).
const vpcDNS = "169.254.169.253"

// serveVPCDNS answers TCP on vpcDNS:53, in the world's namespace, which a
// slot reaches through its subnet's router: a standby test needs only the
// connection.
func (w *World) serveVPCDNS(ctx context.Context) error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("VPC DNS: %w", err)
	}
	if err := netlink.AddrReplace(lo, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(vpcDNS).To4(), Mask: net.CIDRMask(32, 32)}}); err != nil {
		return fmt.Errorf("VPC DNS address: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", vpcDNS+":53")
	if err != nil {
		return fmt.Errorf("VPC DNS: %w", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					log.Printf("VPC DNS: %v", err)
				}
				return
			}
			_ = c.Close()
		}
	}()
	return nil
}
