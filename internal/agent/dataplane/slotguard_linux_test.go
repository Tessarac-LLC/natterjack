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
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// A slot attached to the node sits in the host namespace until its gateway
// moves it into the gateway namespace, possibly up and with addresses: the
// host takes nothing that arrives for its MAC, over IPv4 or IPv6, UDP or
// TCP, while every other interface works as before. The guard covers
// every slot of every pool and the slot the gateway was given.
func TestSlotGuardDropsTrafficForSlots(t *testing.T) {
	privileged(t)
	const hostIP, outsideIP, host6, outside6 = "192.0.2.1", "192.0.2.2", "2001:db8:9::1", "2001:db8:9::2"
	slot, _ := net.ParseMAC("02:00:00:00:09:aa")
	other, _ := net.ParseMAC("02:00:00:00:09:bb")
	outside := newNS(t)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "njguard0", HardwareAddr: slot}, PeerName: "njguard1"}
	must(t, netlink.LinkAdd(veth))
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	must(t, writeSysctl("net/ipv6/conf/njguard0/disable_ipv6", "0"))
	host, err := netlink.LinkByName("njguard0")
	must(t, err)
	must(t, netlink.AddrAdd(host, ipnet(hostIP+"/24")))
	h6 := ipnet(host6 + "/64")
	h6.Flags = unix.IFA_F_NODAD
	must(t, netlink.AddrAdd(host, h6))
	must(t, netlink.LinkSetUp(host))
	peer, err := netlink.LinkByName("njguard1")
	must(t, err)
	must(t, netlink.LinkSetNsFd(peer, int(outside)))
	inNS(t, outside, func() error {
		l, err := netlink.LinkByName("njguard1")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(l, ipnet(outsideIP+"/24")); err != nil {
			return err
		}
		o6 := ipnet(outside6 + "/64")
		o6.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(l, o6); err != nil {
			return err
		}
		return netlink.LinkSetUp(l)
	})
	type target struct{ network, addr string }
	targets := []target{{"udp4", hostIP}, {"udp6", host6}, {"tcp4", hostIP}, {"tcp6", host6}}
	for _, tg := range targets {
		switch tg.network {
		case "udp4", "udp6":
			ln, err := (&net.ListenConfig{}).ListenPacket(t.Context(), tg.network, net.JoinHostPort(tg.addr, "9911"))
			must(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				buf := make([]byte, 64)
				for {
					n, from, err := ln.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = ln.WriteTo(buf[:n], from)
				}
			}()
		default:
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), tg.network, net.JoinHostPort(tg.addr, "9911"))
			must(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte("hi"))
					_ = c.Close()
				}
			}()
		}
	}
	// reached reports whether the host answered on tg from outside.
	reached := func(tg target) bool {
		t.Helper()
		ok := false
		inNS(t, outside, func() error {
			d := net.Dialer{Timeout: time.Second}
			c, err := d.DialContext(t.Context(), tg.network, net.JoinHostPort(tg.addr, "9911"))
			if err != nil {
				return nil //nolint:nilerr // not reached
			}
			defer func() { _ = c.Close() }()
			if _, err := c.Write([]byte("hi")); err != nil {
				return nil //nolint:nilerr // not reached
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				return err
			}
			buf := make([]byte, 8)
			n, err := c.Read(buf)
			ok = err == nil && string(buf[:n]) == "hi"
			return nil
		})
		return ok
	}
	apply := func(want *agent.Desired) {
		t.Helper()
		must(t, applySlotGuard(testr.New(t), want))
	}
	t.Cleanup(func() {
		if c, err := nftables.New(); err == nil {
			deleteSlotGuard(c)
			_ = c.Flush()
		}
	})
	all := func(want bool, when string) {
		t.Helper()
		for _, tg := range targets {
			if got := reached(tg); got != want {
				t.Errorf("%s: %s to the host reached %v, want %v", when, tg.network, got, want)
			}
		}
	}
	all(true, "without the guard")
	apply(&agent.Desired{SlotMACs: []net.HardwareAddr{other}})
	all(true, "guarding another slot")
	apply(&agent.Desired{SlotMACs: []net.HardwareAddr{other, slot}})
	all(false, "guarding this slot")
	out, err := exec.CommandContext(t.Context(), "nft", "list", "table", "inet", SlotGuardTable).CombinedOutput()
	must(t, err)
	if strings.Contains(string(out), "packets 0 ") {
		t.Fatalf("the guard counted no drop:\n%s", out)
	}
	// The slot this gateway was given is guarded before any pool's status
	// names it.
	apply(&agent.Desired{SlotMACs: []net.HardwareAddr{other}, Gateway: &agent.GatewayRole{MAC: slot.String()}})
	all(false, "guarding the slot this gateway was given")
	apply(&agent.Desired{})
	all(true, "guarding no slot")
}
