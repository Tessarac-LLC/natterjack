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

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
)

// A slot attached to the node sits in the host namespace until its gateway
// moves it into the gateway namespace, possibly up and with addresses: the
// host takes nothing that arrives for its MAC, while every other interface
// works as before.
func TestSlotGuardDropsTrafficForSlots(t *testing.T) {
	privileged(t)
	const hostIP, outsideIP, port = "192.0.2.1", "192.0.2.2", 9911
	slot, _ := net.ParseMAC("02:00:00:00:09:aa")
	other, _ := net.ParseMAC("02:00:00:00:09:bb")
	outside := newNS(t)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "njguard0", HardwareAddr: slot}, PeerName: "njguard1"}
	must(t, netlink.LinkAdd(veth))
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	host, err := netlink.LinkByName("njguard0")
	must(t, err)
	must(t, netlink.AddrAdd(host, ipnet(hostIP+"/24")))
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
		return netlink.LinkSetUp(l)
	})
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(hostIP), Port: port})
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	// reached sends a datagram from outside and reports whether the host
	// got it.
	reached := func(msg string) bool {
		t.Helper()
		inNS(t, outside, func() error {
			c, err := (&net.Dialer{}).DialContext(t.Context(), "udp4", net.JoinHostPort(hostIP, "9911"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_, err = c.Write([]byte(msg))
			return err
		})
		buf := make([]byte, 64)
		must(t, ln.SetReadDeadline(time.Now().Add(time.Second)))
		n, _, err := ln.ReadFromUDP(buf)
		return err == nil && string(buf[:n]) == msg
	}
	apply := func(macs ...net.HardwareAddr) {
		t.Helper()
		c, err := nftables.New()
		must(t, err)
		must(t, slotGuard(c, macs))
		must(t, c.Flush())
	}
	t.Cleanup(func() {
		if c, err := nftables.New(); err == nil {
			deleteSlotGuard(c)
			_ = c.Flush()
		}
	})
	if !reached("before") {
		t.Fatal("the host gets nothing even without the guard")
	}
	apply(other)
	if !reached("another slot's") {
		t.Fatal("the guard drops traffic for an interface that is no slot")
	}
	apply(other, slot)
	if reached("guarded") {
		t.Fatal("the host took a datagram addressed to a slot's MAC")
	}
	out, err := exec.CommandContext(t.Context(), "nft", "list", "table", "inet", SlotGuardTable).CombinedOutput()
	must(t, err)
	if !strings.Contains(string(out), "packets 1 ") && !strings.Contains(string(out), "packets 2 ") {
		t.Fatalf("the guard counted no drop:\n%s", out)
	}
	apply()
	if !reached("after") {
		t.Fatal("the guard of no slot still drops")
	}
}
