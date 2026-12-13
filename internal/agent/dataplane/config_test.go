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
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestConfigValidateNetworkSettings(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	for _, c := range []struct {
		name   string
		mutate func(*Config)
		want   string // substring of the error; empty means valid
	}{
		{"next tunnel port off", func(c *Config) { c.NextTunnelPort = 0 }, ""},
		{"next tunnel port is the tunnel port", func(c *Config) { c.NextTunnelPort = c.TunnelPort }, "next tunnel port"},
		{"next tunnel port is the WireGuard port", func(c *Config) { c.NextTunnelPort = c.WireGuardPort }, "next tunnel port"},
		{"next tunnel port is the probe port", func(c *Config) { c.NextTunnelPort = c.ProbePort }, "next tunnel port"},
		{"next WireGuard port off", func(c *Config) { c.NextWireGuardPort = 0 }, ""},
		{"next WireGuard port is the WireGuard port", func(c *Config) { c.NextWireGuardPort = c.WireGuardPort }, "next WireGuard port"},
		{"next WireGuard port is the tunnel port", func(c *Config) { c.NextWireGuardPort = c.TunnelPort }, "next WireGuard port"},
		{"next WireGuard port is the next tunnel port", func(c *Config) { c.NextWireGuardPort = c.NextTunnelPort }, "next WireGuard port"},
		{"next WireGuard port is the probe port", func(c *Config) { c.NextWireGuardPort = c.ProbePort }, "next WireGuard port"},
		{"tunnel MTU derived", func(c *Config) { c.TunnelMTU = 0 }, ""},
		{"tunnel MTU jumbo", func(c *Config) { c.TunnelMTU = 8965 }, ""},
		{"tunnel MTU below IPv6 minimum", func(c *Config) { c.TunnelMTU = 1279 }, "tunnel MTU"},
		{"tunnel MTU over GENEVE's limit", func(c *Config) { c.TunnelMTU = 65466 }, "tunnel MTU"},
		{"translator addresses moved", func(c *Config) {
			c.Xlat6, c.Xlat4 = netip.MustParseAddr("fd12:3456::64"), netip.MustParseAddr("192.0.0.6")
		}, ""},
		{"translator IPv6 link-local", func(c *Config) { c.Xlat6 = netip.MustParseAddr("fe80::64") }, "translator IPv6"},
		{"translator IPv6 in the NAT64 prefix", func(c *Config) { c.Xlat6 = netip.MustParseAddr("64:ff9b::1") }, "translator IPv6"},
		{"translator IPv6 global", func(c *Config) { c.Xlat6 = netip.MustParseAddr("2001:db8::64") }, "translator IPv6"},
		{"translator IPv4 public", func(c *Config) { c.Xlat4 = netip.MustParseAddr("8.8.8.8") }, "translator IPv4"},
		{"translator IPv4 broadcast", func(c *Config) { c.Xlat4 = netip.MustParseAddr("255.255.255.255") }, "translator IPv4"},
		{"translator IPv4 private", func(c *Config) { c.Xlat4 = netip.MustParseAddr("10.255.0.2") }, ""},
		{"node prefix is the NAT64 prefix", func(c *Config) { c.NodePrefix6 = netip.MustParsePrefix("64:ff9b::/96") }, "node prefix"},
		{"node prefix global", func(c *Config) { c.NodePrefix6 = netip.MustParsePrefix("2001:db8::/96") }, "node prefix"},
		{"translator IPv6 is IPv4", func(c *Config) { c.Xlat6 = netip.MustParseAddr("192.0.0.2") }, "translator IPv6"},
		{"translator IPv6 mapped", func(c *Config) { c.Xlat6 = netip.MustParseAddr("::ffff:192.0.0.2") }, "translator IPv6"},
		{"translator IPv4 loopback", func(c *Config) { c.Xlat4 = netip.MustParseAddr("127.0.0.2") }, "translator IPv4"},
		{"translator IPv4 on the gateway link", func(c *Config) { c.Xlat4 = netip.MustParseAddr("169.254.73.2") }, "translator IPv4"},
		{"translator IPv4 is the tunnel address", func(c *Config) {
			c.Link = netip.MustParsePrefix("169.254.80.0/30")
			c.Xlat4 = c.TunnelAddr()
		}, "translator IPv4"},
		{"node prefix /64", func(c *Config) { c.NodePrefix6 = netip.MustParsePrefix("fd6e:6a36:3400:1::/64") }, "node prefix"},
		{"node prefix with host bits", func(c *Config) { c.NodePrefix6 = netip.MustParsePrefix("fd6e:6a36:3400:1::1/96") }, "node prefix"},
		{"node prefix holds the translator", func(c *Config) { c.Xlat6 = netip.MustParseAddr("fd6e:6a36:3400:1::5") }, "inside the node prefix"},
		{"conntrack timeouts", func(c *Config) {
			c.Conntrack = ConntrackTimeouts{TCPEstablished: 24 * time.Hour, UDP: 30 * time.Second, UDPStream: 3 * time.Minute, ICMP: 30 * time.Second}
		}, ""},
		{"conntrack fraction of a second", func(c *Config) { c.Conntrack.UDP = 1500 * time.Millisecond }, "conntrack UDP"},
		{"conntrack negative", func(c *Config) { c.Conntrack.ICMP = -time.Second }, "conntrack ICMP"},
		{"conntrack too long", func(c *Config) { c.Conntrack.TCPEstablished = 31 * 24 * time.Hour }, "conntrack TCP established"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := DefaultConfig()
			c.mutate(&cfg)
			err := cfg.Validate()
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("want valid, got %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("want an error about %q, got %v", c.want, err)
			}
		})
	}
}

func TestTunnelMTU(t *testing.T) {
	cfg := DefaultConfig()
	for _, c := range []struct {
		override, underlay, want int
		ok                       bool
	}{
		{0, 9001, 8965, true},
		{0, 1500, 1464, true},
		{1400, 1500, 1400, true},
		{1464, 1500, 1464, true},
		{1465, 1500, 0, false},
		{65000, 9001, 0, false},
	} {
		cfg.TunnelMTU = c.override
		got, err := cfg.tunnelMTU(c.underlay)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("override %d over %d: %d, %v; want %d, ok=%v", c.override, c.underlay, got, err, c.want, c.ok)
		}
	}
}

func TestWireGuardMTU(t *testing.T) {
	cfg := DefaultConfig()
	for _, c := range []struct {
		override, underlay, want int
		ok                       bool
	}{
		{0, 9001, 8941, true},
		{0, 1500, 1440, true},
		{1440, 1500, 1440, true},
		{1464, 1500, 0, false}, // fits GENEVE, not WireGuard
	} {
		cfg.TunnelMTU = c.override
		got, err := cfg.wireGuardMTU(c.underlay)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("override %d over %d: %d, %v; want %d, ok=%v", c.override, c.underlay, got, err, c.want, c.ok)
		}
	}
}

func TestNAT64Conflict(t *testing.T) {
	cfg := DefaultConfig()
	for p, ok := range map[string]bool{
		"64:ff9b::/96":          true,
		"64:ff9b:1:aa::/96":     true,
		"fd6e:6a36:3400:1::/96": false, // the node prefix
		"fd6e:6a36:3400::/96":   false, // holds the translator address
		"64:ff9b::/64":          false,
		"::/96":                 false, // holds :: and ::1
		"fe80::/96":             false,
		"ff0e::/96":             false,
	} {
		if err := cfg.NAT64Conflict(netip.MustParsePrefix(p)); (err == nil) != ok {
			t.Errorf("NAT64Conflict(%s) = %v, want ok=%v", p, err, ok)
		}
	}
	if got := cfg.NodeAddr6(netip.MustParseAddr("10.99.0.195")); got != netip.MustParseAddr("fd6e:6a36:3400:1::a63:c3") {
		t.Errorf("NodeAddr6 = %s", got)
	}
	if got := Embedded(netip.MustParseAddr("64:ff9b::8c52:7021")); got != netip.MustParseAddr("140.82.112.33") {
		t.Errorf("Embedded = %s", got)
	}
}

func TestValidNAT64Prefix(t *testing.T) {
	for p, ok := range map[string]bool{
		"64:ff9b::/96":            true,
		"64:ff9b:1:2:3:4::/96":    true,
		"64:ff9b::/64":            false,
		"64:ff9b::1/96":           false,
		"10.0.0.0/8":              false,
		"::ffff:0:0/96":           false,
		"2001:db8:aaaa:bbbb::/96": true,
	} {
		if err := ValidNAT64Prefix(netip.MustParsePrefix(p)); (err == nil) != ok {
			t.Errorf("ValidNAT64Prefix(%s) = %v, want ok=%v", p, err, ok)
		}
	}
}

func TestListenPortsAndLinks(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.ListenPorts(); !slices.Equal(got, []uint16{6081, 6181}) {
		t.Fatalf("default listen ports %v; want 6081 then 6181", got)
	}
	if got := cfg.GeneveLinks(); !slices.Equal(got, []string{TunnelLink, NextTunnelLink}) {
		t.Fatalf("default GENEVE links %v", got)
	}
	cfg.NextTunnelPort = 0
	if got := cfg.ListenPorts(); !slices.Equal(got, []uint16{6081}) {
		t.Fatalf("listen ports without a next port %v", got)
	}
	if got := cfg.GeneveLinks(); !slices.Equal(got, []string{TunnelLink}) {
		t.Fatalf("GENEVE links without a next port %v", got)
	}
}

// A node sends to a peer's next tunnel port only when sending there is on,
// it has one configured, and the peer published that it receives there.
func TestSendsNext(t *testing.T) {
	c := DefaultConfig()
	for _, tc := range []struct {
		name string
		send bool
		next uint16
		peer []uint16
		want bool
	}{
		{"peer receives on both", true, 6181, []uint16{6081, 6181}, true},
		{"sending there is off, as by default", false, 6181, []uint16{6081, 6181}, false},
		{"peer published nothing: an older release", true, 6181, nil, false},
		{"peer receives on the tunnel port only", true, 6181, []uint16{6081}, false},
		{"peer's next port is another one", true, 6181, []uint16{6081, 7000}, false},
		{"no next port here", true, 0, []uint16{6081, 6181}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.SendNextTunnelPort, c.NextTunnelPort = tc.send, tc.next
			if got := c.sendsNext(tc.peer); got != tc.want {
				t.Fatalf("sendsNext(%v) with next port %d = %v, want %v", tc.peer, tc.next, got, tc.want)
			}
		})
	}
}

// A node sends WireGuard to a gateway's next port only with sending to next
// ports on and the gateway publishing that port; otherwise to WireGuardPort,
// which every release takes WireGuard on.
func TestWireGuardPortFor(t *testing.T) {
	c := DefaultConfig()
	for _, tc := range []struct {
		name string
		send bool
		next uint16
		peer []uint16
		want uint16
	}{
		{"gateway takes WireGuard on both", true, 51881, []uint16{6081, 6181, 51871, 51881}, 51881},
		{"sending there is off, as by default", false, 51881, []uint16{6081, 6181, 51871, 51881}, 51871},
		{"gateway published nothing: an older release", true, 51881, nil, 51871},
		{"gateway publishes only GENEVE ports", true, 51881, []uint16{6081, 6181}, 51871},
		{"gateway's next port is another one", true, 51881, []uint16{51871, 51999}, 51871},
		{"no next WireGuard port here", true, 0, []uint16{51871, 51881}, 51871},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.SendNextTunnelPort, c.NextWireGuardPort = tc.send, tc.next
			if got := c.wireGuardPortFor(tc.peer); got != tc.want {
				t.Fatalf("wireGuardPortFor(%v) with next port %d = %d, want %d", tc.peer, tc.next, got, tc.want)
			}
		})
	}
}

// Sending to the next tunnel port is off unless asked for: this release's
// upgrades must never send to a port node firewalls may still block.
func TestSendNextTunnelPortIsOffByDefault(t *testing.T) {
	if DefaultConfig().SendNextTunnelPort {
		t.Fatal("DefaultConfig sends to the next tunnel port; want it off")
	}
}
