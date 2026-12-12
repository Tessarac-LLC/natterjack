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
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Router6 is the address the VPC router answers on in every subnet, as
// EC2's does.
const Router6 = "fe80:ec2::1"

// The fake VPC's IPv6, when it has an IPv6 block:
//   - each subnet with an IPv6 block holds its router at the block's ::1
//     and at Router6, and an instance at ::100 in a namespace of its own,
//     vpc-<subnet ID>, whose default route is Router6;
//   - the subnet's route table sends NAT64Prefix to the slot its NAT64
//     route names, by the slot's MAC, wherever the slot is attached, as EC2
//     sends a route's traffic to an ENI; replies come back to Router6;
//   - everything else bound for NAT64Prefix, such as the nodes' and pods'
//     traffic from the kind network, goes to the VPC's NAT gateway, which
//     translates it and leaves from the node public address.

func vpcHostNS(subnet string) string { return "vpc-" + subnet }

// nat64Table is the routing table of subnet i's route table.
func nat64Table(i int) int { return 300 + i }

// enableIPv6 turns IPv6 on before any interface is made, so that the
// bridges get it.
func (w *World) enableIPv6() error {
	if w.cfg.IPv6CIDR == "" {
		return nil
	}
	for k, v := range map[string]string{
		"net/ipv6/conf/default/disable_ipv6": "0",
		"net/ipv6/conf/all/disable_ipv6":     "0",
		"net/ipv6/conf/all/forwarding":       "1",
	} {
		if err := os.WriteFile("/proc/sys/"+k, []byte(v), 0o600); err != nil {
			return fmt.Errorf("IPv6: %s: %w", k, err)
		}
	}
	return nil
}

// ipv6 builds the subnets' IPv6, their instances, their NAT64 routes and
// the NAT gateway's route.
func (w *World) ipv6(ctx context.Context) error {
	if w.cfg.IPv6CIDR == "" {
		return nil
	}
	var cmds [][]string
	ip := func(args ...string) { cmds = append(cmds, append([]string{"ip"}, args...)) }
	for i, sn := range w.cfg.Subnets {
		if sn.IPv6CIDR == "" {
			continue
		}
		p := netip.MustParsePrefix(sn.IPv6CIDR)
		br, host, ns := bridgeName(i), fmt.Sprintf("njh%d", i), vpcHostNS(sn.ID)
		ip("-6", "addr", "replace", netip.PrefixFrom(p.Addr().Next(), 64).String(), "dev", br, "nodad")
		ip("-6", "addr", "replace", Router6+"/64", "dev", br, "nodad")
		ip("netns", "add", ns)
		ip("link", "add", host, "type", "veth", "peer", "name", "eth0", "netns", ns)
		ip("link", "set", host, "master", br, "up")
		cmds = append(cmds,
			[]string{
				"ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.all.accept_redirects=0", "net.ipv6.conf.default.accept_redirects=0",
				"net.ipv6.conf.all.accept_ra=0", "net.ipv6.conf.default.accept_ra=0",
			})
		ip("-n", ns, "link", "set", "lo", "up")
		ip("-n", ns, "link", "set", "eth0", "up")
		ip("-n", ns, "-6", "addr", "add", netip.PrefixFrom(hostAddr(p), 64).String(), "dev", "eth0", "nodad")
		ip("-n", ns, "-6", "route", "add", "default", "via", Router6, "dev", "eth0")
	}
	for j, s := range w.cfg.Slots {
		if !s.NAT64Route {
			continue
		}
		i := w.subnetIndex(s.Subnet)
		// The slot is reached by its MAC, as EC2 reaches an ENI; the
		// next hop is a name for that MAC, not an address the slot holds.
		hop := fmt.Sprintf("fe80::4e4a:%x", j+1)
		table := fmt.Sprint(nat64Table(i))
		ip("-6", "neigh", "replace", hop, "lladdr", s.MAC, "dev", bridgeName(i), "nud", "permanent")
		ip("-6", "route", "replace", NAT64Prefix, "via", hop, "dev", bridgeName(i), "table", table)
		ip("-6", "rule", "add", "iif", bridgeName(i), "lookup", table, "priority", "100")
	}
	// The NAT gateway, for the route tables that send NAT64 to it.
	ip("-6", "route", "replace", "local", NAT64Prefix, "dev", "lo", "table", "main")
	for _, c := range cmds {
		if out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput(); err != nil { //nolint:gosec // the fake's own commands
			return fmt.Errorf("IPv6: %s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	return nil
}

// hostAddr is the address of a subnet's instance: ::100 in the subnet.
func hostAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As16()
	b[15] = 0x00
	b[14] = 0x01
	return netip.AddrFrom16(b)
}

// serveNAT64Gateway is the VPC's NAT gateway: it takes every TCP connection
// to an address in NAT64Prefix on port 80 and opens one from here to the
// IPv4 address the destination embeds, which leaves from the node public
// address. Only port 80 is served: the tests speak HTTP.
//
// It is a stand-in for reachability, not for the network: UDP, ICMP and
// translation correctness are proven by the privileged data path tests, and
// security groups and the source/destination check, which this world only
// reports through its API, by the EKS end-to-end run.
func (w *World) serveNAT64Gateway(ctx context.Context) (net.Listener, error) {
	if w.cfg.IPv6CIDR == "" {
		return nil, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp6", "[::]:80")
	if err != nil {
		return nil, fmt.Errorf("NAT gateway: %w", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					log.Printf("NAT gateway: %v", err)
				}
				return
			}
			go translate(ctx, c)
		}
	}()
	return ln, nil
}

var nat64Prefix = netip.MustParsePrefix(NAT64Prefix)

func translate(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort() //nolint:forcetypeassert // a TCP listener's
	if !nat64Prefix.Contains(local.Addr()) {
		return
	}
	b := local.Addr().As16()
	to := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:])), local.Port())
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	up, err := (&net.Dialer{}).DialContext(dctx, "tcp4", to.String())
	if err != nil {
		log.Printf("NAT gateway: %s for %s: %v", to, c.RemoteAddr(), err)
		return
	}
	defer func() { _ = up.Close() }()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		_ = up.(*net.TCPConn).CloseWrite() //nolint:forcetypeassert // a TCP dial's
		close(done)
	}()
	_, _ = io.Copy(c, up)
	_ = c.(*net.TCPConn).CloseWrite() //nolint:forcetypeassert // a TCP listener's
	<-done
}

// RepointNAT64 implements Links: subnet's route table sends NAT64Prefix to
// slot s from now on, by its MAC, as EC2's ReplaceRoute does.
func (w *World) RepointNAT64(subnet string, s *Slot) error {
	i, j := w.subnetIndex(subnet), w.slotIndex(s)
	if i < 0 || j < 0 {
		return fmt.Errorf("repoint NAT64: unknown subnet %s or slot %s", subnet, s.ID)
	}
	hop, br := fmt.Sprintf("fe80::4e4a:%x", j+1), bridgeName(w.subnetIndex(s.Subnet))
	for _, c := range [][]string{
		{"ip", "-6", "neigh", "replace", hop, "lladdr", s.MAC, "dev", br, "nud", "permanent"},
		{"ip", "-6", "route", "replace", NAT64Prefix, "via", hop, "dev", br, "table", fmt.Sprint(nat64Table(i))},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil { //nolint:gosec,noctx // the fake's own commands
			return fmt.Errorf("repoint NAT64: %s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	return nil
}
