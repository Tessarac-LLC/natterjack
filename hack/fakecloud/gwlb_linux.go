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
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The fake Gateway Load Balancer's data plane. A client subnet's route
// table sends the subnet's instance to the load balancer's endpoint: here,
// a TUN device the fake reads. Each new flow goes to a healthy registered
// target of the instance's zone, by 5-tuple, and sticks to it; the fake
// encapsulates it in GENEVE with AWS's option TLVs (endpoint, attachment,
// flow cookie) from its address in the zone's load balancer subnet to the
// target's UDP 6081. A gateway answers by re-encapsulating the reply with
// the same options from the target address to the fake's 6081, keeping the
// source port the fake chose; the fake checks all of that, as the real load
// balancer drops a reply whose flow or cookie it does not know, and hands
// the inner packet back to the instance. It checks each registered target's
// health over HTTP, and the VPC delivers a target address to whichever slot
// holds it, as EC2 does, by the slot's MAC.

const (
	gwlbTun = "njgwlb"
	geneve  = 6081
	// The client instance's address in each client subnet.
	clientHost = 100
)

// gwlbTable is the routing table of client subnet i's route table: its
// instance's traffic to the load balancer endpoint.
func gwlbTable(i int) int { return 400 + i }

type gwlbFlow struct {
	target   netip.Addr
	from     netip.Addr // the load balancer's address the flow leaves from
	sport    uint16
	cookie   uint32
	endpoint uint64
}

func (k flowKey) hash() uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte{k.proto})
	_, _ = h.Write(k.src.AsSlice())
	_, _ = h.Write(k.dst.AsSlice())
	_ = binary.Write(h, binary.BigEndian, k.sport)
	_ = binary.Write(h, binary.BigEndian, k.dport)
	return h.Sum32()
}

// GWLB is the fake load balancer's data plane.
type GWLB struct {
	cfg  *Config
	fake *EC2
	tun  *os.File
	raw  int
	// addrs is its address in each of its subnets, by subnet ID: where it
	// sends GENEVE from and takes replies on, as its network interface in
	// that subnet would.
	addrs map[string]netip.Addr
	stats gwlbStats

	mu sync.Mutex
	// flows by the inner 5-tuple as the client sent it.
	flows map[flowKey]*gwlbFlow
	// healthy counts each target's consecutive good (>0) or bad (<0) checks.
	checks map[string]int
}

// zoneOfAddr is the zone of the subnet an address is in.
func (g *GWLB) zoneOfAddr(a netip.Addr) string {
	for _, sn := range g.cfg.Subnets {
		if p, err := netip.ParsePrefix(sn.CIDR); err == nil && p.Contains(a) {
			return sn.Zone
		}
	}
	return ""
}

// lbAddr is the load balancer's address in zone.
func (g *GWLB) lbAddr(zone string) (netip.Addr, bool) {
	for _, id := range g.cfg.LoadBalancer.Subnets {
		for _, sn := range g.cfg.Subnets {
			if sn.ID == id && sn.Zone == zone {
				return g.addrs[id], true
			}
		}
	}
	return netip.Addr{}, false
}

// gwlbStats count what the fake load balancer did, for a failed test to
// explain itself.
type gwlbStats struct {
	// Sent counts packets encapsulated to a target; NoTarget those of a
	// zone with no registered target, dropped; SendErrors failed sends.
	Sent, NoTarget, SendErrors atomic.Uint64
	// Replies counts replies taken back and handed to the instance.
	Replies atomic.Uint64
	mu      sync.Mutex
	// Dropped counts replies dropped, by why: as the real one drops a
	// reply whose flow, source, port or cookie it does not know.
	Dropped map[string]uint64
}

func (s *gwlbStats) drop(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Dropped == nil {
		s.Dropped = map[string]uint64{}
	}
	s.Dropped[why]++
}

func (s *gwlbStats) json() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(map[string]any{
		"sent": s.Sent.Load(), "noTarget": s.NoTarget.Load(), "sendErrors": s.SendErrors.Load(),
		"replies": s.Replies.Load(), "dropped": s.Dropped,
	})
	return b
}

// serveGWLB builds the load balancer's network and serves it until ctx
// ends, writing its counters to statsPath every second. Without a load
// balancer in the configuration it does nothing. Its address in each of
// its subnets is host 5, the address the test's configuration names as the
// subnet's gwlbAddress and the fake EC2 reports as the load balancer's
// network interface there.
func (w *World) serveGWLB(ctx context.Context, fake *EC2, statsPath string) error {
	lb := w.cfg.LoadBalancer
	if lb == nil {
		return nil
	}
	g := &GWLB{cfg: w.cfg, fake: fake, flows: map[flowKey]*gwlbFlow{}, checks: map[string]int{}, addrs: map[string]netip.Addr{}}
	for _, id := range lb.Subnets {
		i := w.subnetIndex(id)
		if i < 0 {
			return fmt.Errorf("load balancer subnet %s is not in the fake VPC", id)
		}
		// The load balancer sends from its interface in the subnet, the
		// address the fake EC2 reports for it (and the controller then
		// admits as the zone's only GENEVE source).
		a, err := netip.ParseAddr(w.cfg.Subnets[i].GWLBAddress)
		if err != nil {
			return fmt.Errorf("load balancer subnet %s has no gwlbAddress: %w", id, err)
		}
		g.addrs[id] = a
	}
	var cmds [][]string
	ip := func(args ...string) { cmds = append(cmds, append([]string{"ip"}, args...)) }
	tun, err := openTun(gwlbTun)
	if err != nil {
		return err
	}
	g.tun = tun
	ip("link", "set", gwlbTun, "up")
	for _, id := range lb.Subnets {
		ip("addr", "replace", g.addrs[id].String()+"/32", "dev", bridgeName(w.subnetIndex(id)))
	}
	for _, id := range lb.Clients {
		i := w.subnetIndex(id)
		if i < 0 {
			return fmt.Errorf("load balancer client subnet %s is not in the fake VPC", id)
		}
		sn := w.cfg.Subnets[i]
		ns, host := vpcHostNS(sn.ID), fmt.Sprintf("njh%d", i)
		client := subnetHost(sn.CIDR, clientHost)
		if sn.IPv6CIDR == "" {
			// The IPv6 setup made the instance for subnets with IPv6.
			ip("netns", "add", ns)
			ip("link", "add", host, "type", "veth", "peer", "name", "eth0", "netns", ns)
			ip("link", "set", host, "master", bridgeName(i), "up")
			ip("-n", ns, "link", "set", "lo", "up")
			ip("-n", ns, "link", "set", "eth0", "up")
		}
		bits := netip.MustParsePrefix(sn.CIDR).Bits()
		ip("-n", ns, "addr", "replace", fmt.Sprintf("%s/%d", client, bits), "dev", "eth0")
		ip("-n", ns, "route", "replace", "default", "via", subnetHost(sn.CIDR, 1).String(), "dev", "eth0")
		// The subnet's route table: everything off the VPC to the endpoint.
		table := fmt.Sprint(gwlbTable(i))
		ip("route", "replace", "default", "dev", gwlbTun, "table", table)
		ip("rule", "add", "from", client.String(), "lookup", table, "priority", "99")
	}
	// The VPC delivers each target address to the slot holding it.
	for _, s := range w.cfg.Slots {
		if s.TargetIP != "" {
			if err := w.MoveAddress(s.TargetIP, &s); err != nil {
				return err
			}
		}
	}
	for _, c := range cmds {
		if out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput(); err != nil { //nolint:gosec // the fake's own commands
			return fmt.Errorf("load balancer: %s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("raw socket: %w", err)
	}
	g.raw = raw
	for _, id := range lb.Subnets {
		addr := g.addrs[id]
		conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", fmt.Sprintf("%s:%d", addr, geneve))
		if err != nil {
			return fmt.Errorf("listen for replies on %s: %w", addr, err)
		}
		go g.replies(conn)
	}
	go g.outbound()
	go g.healthChecks(ctx)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			_ = os.WriteFile(statsPath, g.stats.json(), 0o644) //nolint:gosec // read by the test as another user
		}
	}()
	log.Printf("fake gateway load balancer ready: clients %v, addresses %v", lb.Clients, g.addrs)
	return nil
}

// MoveAddress makes the VPC deliver ip to slot s, by its MAC: EC2 maps a
// private IP to its interface, with no ARP to wait for.
func (w *World) MoveAddress(ip string, s *Slot) error {
	i := w.subnetIndex(s.Subnet)
	if i < 0 {
		return fmt.Errorf("slot %s: unknown subnet %s", s.ID, s.Subnet)
	}
	if out, err := exec.Command("ip", "neigh", "replace", ip, "lladdr", s.MAC, "dev", bridgeName(i), "nud", "permanent").CombinedOutput(); err != nil { //nolint:gosec,noctx // the fake's own command
		return fmt.Errorf("deliver %s to %s: %w: %s", ip, s.ID, err, out)
	}
	if !w.egressAddress(ip) {
		return nil
	}
	// Its security groups are now those of s; what was tracked for the
	// address on the interface it left is gone (EC2 tracks per interface).
	op := "delete"
	if w.cfg.untracked(s) {
		op = "add"
	}
	if out, err := exec.Command("nft", op, "element", "ip", "fakecloud", "untracked", "{", ip, "}").CombinedOutput(); err != nil && (op == "add" || !strings.Contains(string(out), "No such file")) { //nolint:gosec,noctx // the fake's own command
		return fmt.Errorf("security groups of %s on %s: %w: %s", ip, s.ID, err, out)
	}
	a := net.ParseIP(ip)
	f := &netlink.ConntrackFilter{}
	if err := f.AddIP(netlink.ConntrackOrigSrcIP, a); err != nil {
		return fmt.Errorf("conntrack filter for %s: %w", ip, err)
	}
	if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, f); err != nil {
		return fmt.Errorf("forget the connections tracked for %s: %w", ip, err)
	}
	return nil
}

// SetGroups implements Links: the addresses slot s holds take everything
// while one of its groups is untracked, and only replies to their own
// flows otherwise. Adding the group keeps what was tracked; taking it off
// does too (EC2 keeps tracking connections it tracked).
func (w *World) SetGroups(s *Slot, ips []string) error {
	op := "delete"
	if w.cfg.untracked(s) {
		op = "add"
	}
	for _, ip := range ips {
		if out, err := exec.Command("nft", op, "element", "ip", "fakecloud", "untracked", "{", ip, "}").CombinedOutput(); err != nil && (op == "add" || !strings.Contains(string(out), "No such file")) { //nolint:gosec,noctx // the fake's own command
			return fmt.Errorf("security groups of %s on %s: %w: %s", ip, s.ID, err, out)
		}
	}
	return nil
}

// egressAddress reports whether ip is a slot's egress address.
func (w *World) egressAddress(ip string) bool {
	for _, s := range w.cfg.Slots {
		if s.EgressIP == ip {
			return true
		}
	}
	return false
}

func openTun(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun name: %w", err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// pick chooses a target for a new flow from the instance's zone: a healthy
// registered one, by hash; with none healthy, any registered one, as the
// load balancer fails open.
func (g *GWLB) pick(zone string, k flowKey) (netip.Addr, bool) {
	var healthy, all []netip.Addr
	g.fake.mu.Lock()
	for ip := range g.fake.registered {
		a, err := netip.ParseAddr(ip)
		if err != nil || g.zoneOfAddr(a) != zone {
			continue
		}
		all = append(all, a)
		if g.fake.health[ip] == "healthy" {
			healthy = append(healthy, a)
		}
	}
	g.fake.mu.Unlock()
	from := healthy
	if len(from) == 0 {
		from = all
	}
	if len(from) == 0 {
		return netip.Addr{}, false
	}
	sortAddrs(from)
	return from[int(k.hash()%uint32(len(from)))], true //nolint:gosec // a handful of targets
}

func sortAddrs(a []netip.Addr) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j].Less(a[j-1]); j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// outbound encapsulates the instances' packets to their flows' targets.
func (g *GWLB) outbound() {
	buf := make([]byte, 9001)
	for {
		n, err := g.tun.Read(buf)
		if err != nil {
			log.Printf("load balancer: read %s: %v", gwlbTun, err)
			return
		}
		pkt := buf[:n]
		k, ok := parseInner(pkt)
		if !ok {
			continue
		}
		g.mu.Lock()
		f := g.flows[k]
		g.fake.mu.Lock()
		stale := f != nil && !g.fake.registered[f.target.String()]
		g.fake.mu.Unlock()
		if f == nil || stale {
			// A new flow, or one whose target was deregistered: the load
			// balancer picks again.
			zone := g.zoneOfAddr(k.src)
			target, ok := g.pick(zone, k)
			from, ok2 := g.lbAddr(zone)
			if !ok || !ok2 {
				g.mu.Unlock()
				g.stats.NoTarget.Add(1)
				continue
			}
			var c [12]byte
			_, _ = rand.Read(c[:])
			f = &gwlbFlow{target: target, from: from, sport: 1024 + uint16(k.hash()%60000), cookie: binary.BigEndian.Uint32(c[:4]), endpoint: binary.BigEndian.Uint64(c[4:])} //nolint:gosec // within range
			g.flows[k] = f
		}
		flow := *f
		g.mu.Unlock()
		if err := g.send(flow, pkt); err != nil {
			g.stats.SendErrors.Add(1)
			log.Printf("load balancer: send to %s: %v", flow.target, err)
			continue
		}
		g.stats.Sent.Add(1)
	}
}

// send encapsulates an instance's packet to the flow's target: outer IPv4
// from the load balancer's address, UDP from the flow's port to 6081 with
// no checksum, DF set, as the load balancer sends it.
func (g *GWLB) send(f gwlbFlow, inner []byte) error {
	opts := geneveOptions(f.cookie, f.endpoint)
	proto := uint16(0x0800)
	if inner[0]>>4 == 6 {
		proto = 0x86DD
	}
	gen := make([]byte, 8, 8+len(opts))
	gen[0] = byte(len(opts) / 4) //nolint:gosec // 32 bytes of options
	binary.BigEndian.PutUint16(gen[2:], proto)
	gen = append(gen, opts...)
	udpLen := 8 + len(gen) + len(inner)
	pkt := make([]byte, 20+udpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt))) //nolint:gosec // under 9100
	binary.BigEndian.PutUint16(pkt[6:], 0x4000)           // DF
	pkt[8], pkt[9] = 64, unix.IPPROTO_UDP
	copy(pkt[12:16], f.from.AsSlice())
	copy(pkt[16:20], f.target.AsSlice())
	binary.BigEndian.PutUint16(pkt[20:], f.sport)
	binary.BigEndian.PutUint16(pkt[22:], geneve)
	binary.BigEndian.PutUint16(pkt[24:], uint16(udpLen)) //nolint:gosec // under 9100
	copy(pkt[28:], gen)
	copy(pkt[28+len(gen):], inner)
	sa := &unix.SockaddrInet4{Addr: f.target.As4()}
	if err := unix.Sendto(g.raw, pkt, 0, sa); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}
	return nil
}

// replies takes the gateways' re-encapsulated replies on one load balancer
// address.
func (g *GWLB) replies(conn net.PacketConn) {
	buf := make([]byte, 9200)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			log.Printf("load balancer: read replies: %v", err)
			return
		}
		inner, cookie, err := decap(buf[:n])
		src, _ := netip.AddrFromSlice(from.(*net.UDPAddr).IP)
		src = src.Unmap()
		sport := uint16(from.(*net.UDPAddr).Port) //nolint:gosec // a port
		if err != nil {
			g.bad("malformed", "reply from %s: %v", src, err)
			continue
		}
		k, ok := parseInner(inner)
		if !ok {
			g.bad("malformed", "reply from %s: not an IP packet inside", src)
			continue
		}
		g.mu.Lock()
		f := g.flows[k.reversed()]
		var flow gwlbFlow
		if f != nil {
			flow = *f
		}
		g.mu.Unlock()
		switch {
		case f == nil:
			g.bad("unknownFlow", "reply from %s for a flow it never sent: %+v", src, k)
			continue
		case src != flow.target:
			g.bad("wrongSource", "reply for %+v from %s; its flow went to %s", k, src, flow.target)
			continue
		case sport != flow.sport:
			g.bad("wrongPort", "reply for %+v from port %d; the flow left from %d", k, sport, flow.sport)
			continue
		case cookie != flow.cookie:
			g.bad("wrongCookie", "reply for %+v with cookie %08x; the flow's is %08x", k, cookie, flow.cookie)
			continue
		}
		if _, err := g.tun.Write(inner); err != nil {
			log.Printf("load balancer: hand back a reply: %v", err)
			continue
		}
		g.stats.Replies.Add(1)
	}
}

func (g *GWLB) bad(why, format string, args ...any) {
	g.fake.addDrop()
	g.stats.drop(why)
	log.Printf("load balancer drops: "+format, args...)
}

// healthChecks checks every registered target each second, from the load
// balancer's address in its zone: healthy after two good checks, unhealthy
// after two bad ones.
func (g *GWLB) healthChecks(ctx context.Context) {
	port := g.cfg.LoadBalancer.HealthCheckPort
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, ip := range g.fake.Targets() {
			a, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			from, ok := g.lbAddr(g.zoneOfAddr(a))
			if !ok {
				continue
			}
			ok = check(ctx, from, ip, port)
			g.mu.Lock()
			n := g.checks[ip]
			switch {
			case ok && n < 0, !ok && n > 0:
				n = 0
			}
			if ok {
				n++
			} else {
				n--
			}
			g.checks[ip] = n
			g.mu.Unlock()
			switch {
			case n >= 2:
				g.fake.SetHealth(ip, "healthy")
			case n <= -2:
				g.fake.SetHealth(ip, "unhealthy")
			}
		}
	}
}

func check(ctx context.Context, from netip.Addr, ip string, port int) bool {
	d := &net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}
	c := &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s:%d/healthz", ip, port), nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// addDrop counts a reply the load balancer dropped.
func (f *EC2) addDrop() {
	f.mu.Lock()
	f.lbDrops++
	f.mu.Unlock()
}
