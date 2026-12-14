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
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// A private subnet (Subnet.DefaultRoute): its instance, in namespace
// vpc-<subnet ID> at host 100, sends everything to its subnet router, and
// the subnet's route table sends it on to the slot the route names, by the
// slot's MAC, wherever the slot is attached: EC2's 0.0.0.0/0 route to an
// ENI. Replies come back from the slot to the slot's subnet router, and
// from there to the instance.

// defaultTable is the routing table of private subnet i's route table.
func defaultTable(i int) int { return 500 + i }

// defaultHop names slot j's MAC as an IPv4 next hop the world can route
// to: not an address the slot holds.
func defaultHop(j int) string { return fmt.Sprintf("169.254.250.%d", j+1) }

func (w *World) privateSubnets(ctx context.Context) error {
	var cmds [][]string
	ip := func(args ...string) { cmds = append(cmds, append([]string{"ip"}, args...)) }
	for i, sn := range w.cfg.Subnets {
		if sn.DefaultRoute == "" {
			continue
		}
		ns, host := vpcHostNS(sn.ID), fmt.Sprintf("njh%d", i)
		client := subnetHost(sn.CIDR, clientHost)
		bits := netip.MustParsePrefix(sn.CIDR).Bits()
		ip("netns", "add", ns)
		ip("link", "add", host, "type", "veth", "peer", "name", "eth0", "netns", ns)
		ip("link", "set", host, "master", bridgeName(i), "up")
		ip("-n", ns, "link", "set", "lo", "up")
		ip("-n", ns, "link", "set", "eth0", "up")
		ip("-n", ns, "addr", "replace", fmt.Sprintf("%s/%d", client, bits), "dev", "eth0")
		ip("-n", ns, "route", "replace", "default", "via", subnetHost(sn.CIDR, 1).String(), "dev", "eth0")
		ip("rule", "add", "from", client.String(), "lookup", fmt.Sprint(defaultTable(i)), "priority", "98")
	}
	for _, c := range cmds {
		if out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput(); err != nil { //nolint:gosec // the fake's own commands
			return fmt.Errorf("private subnets: %s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	for _, sn := range w.cfg.Subnets {
		if sn.DefaultRoute == "" {
			continue
		}
		for j := range w.cfg.Slots {
			if w.cfg.Slots[j].ID == sn.DefaultRoute {
				if err := w.RepointDefault(sn.ID, &w.cfg.Slots[j]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// RepointDefault implements Links: the private subnet's 0.0.0.0/0 route
// sends to slot s from now on, by its MAC, as EC2's ReplaceRoute does.
func (w *World) RepointDefault(subnet string, s *Slot) error {
	i, j := w.subnetIndex(subnet), w.slotIndex(s)
	if i < 0 || j < 0 {
		return fmt.Errorf("repoint the default route: unknown subnet %s or slot %s", subnet, s.ID)
	}
	hop, br := defaultHop(j), bridgeName(w.subnetIndex(s.Subnet))
	for _, c := range [][]string{
		{"ip", "neigh", "replace", hop, "lladdr", s.MAC, "dev", br, "nud", "permanent"},
		{"ip", "route", "replace", "default", "via", hop, "dev", br, "onlink", "table", fmt.Sprint(defaultTable(i))},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil { //nolint:gosec,noctx // the fake's own commands
			return fmt.Errorf("repoint the default route: %s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	return nil
}
