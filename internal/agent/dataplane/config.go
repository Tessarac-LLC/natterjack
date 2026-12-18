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

// Package dataplane programs a node's kernel from an agent.Desired: the
// tunnel device, nftables, policy routing and, on a gateway, the isolated
// gateway network namespace. No packet passes through Go.
package dataplane

import (
	"fmt"
	"math/bits"
	"net/netip"
	"path/filepath"
	"slices"
	"time"
)

// Names of the kernel objects the agent owns. Everything else on the node is
// left alone.
const (
	// TableName is the nftables table, in the host and gateway namespaces.
	TableName = "natterjack"
	// TunnelLink is the GENEVE device in the host namespace. It sends, and
	// receives on TunnelPort.
	TunnelLink = "nj0"
	// NextTunnelLink is the GENEVE device on NextTunnelPort, for the staged
	// move of the tunnel off UDP 6081. It receives, and sends to peers that
	// publish they receive there.
	NextTunnelLink = "nj1"
	// VethHost is the host end of the link into the gateway namespace.
	VethHost = "njgw-h"
	// VethGateway is the gateway namespace end of that link.
	VethGateway = "njgw"
	// EgressLink is the slot interface once inside the gateway namespace.
	EgressLink = "egress0"
	// DivertLink is the device the eBPF fast path sends steered packets
	// back into the host's network stack through.
	DivertLink = "njd0"
	// VNI is the GENEVE virtual network identifier on every tunnel packet.
	VNI = 0x4e4a
	// XlatLink is the NAT64 translator device in the gateway namespace.
	XlatLink = "nj64"
	// WireGuardLink is the WireGuard device of a gateway whose pool
	// encrypts its tunnel; its peers are the cluster's nodes.
	WireGuardLink = "njwg"
	// WireGuardPrefix starts the name of each WireGuard device a source node
	// has, one per encrypted gateway, followed by the gateway's mark index.
	WireGuardPrefix = "njw-"
)

// RoutedMark marks, in the gateway namespace only, the connections of flows
// a VPC route table sent to the slot: their replies leave by the slot. A
// flow synced to another gateway must keep it (state sync's MarkMask).
const RoutedMark = 0x1

// GatewayNSPath is where the gateway network namespace is pinned under the
// state directory.
func GatewayNSPath(stateDir string) string { return filepath.Join(stateDir, "netns", "gateway") }

// geneveMaxMTU is the kernel's limit for a GENEVE device.
const geneveMaxMTU = 65465

// Mode selects how pod traffic is steered.
type Mode string

const (
	// ModeAuto uses eBPF when the node's CNI moves pod traffic past
	// netfilter (Cilium, Calico in eBPF mode), and nftables otherwise.
	ModeAuto Mode = "auto"
	// ModeNFTables steers in the host's netfilter hooks only.
	ModeNFTables Mode = "nftables"
	// ModeEBPF also steers on the node's uplinks with tcx programs, ahead of
	// the CNI's (Linux 6.6 or later).
	ModeEBPF Mode = "ebpf"
)

// Config sets what the agent may use on the node.
type Config struct {
	// MarkMask is the packet mark bits the agent owns.
	MarkMask uint32
	// TableBase is the first routing table ID the agent owns; it uses
	// TableBase .. TableBase+2+(MarkMask>>shift).
	TableBase int
	// RulePriority is the priority of the agent's policy routing rules,
	// which use RulePriority .. RulePriority+2. They must sort after the
	// local table (0) and ahead of any rule that routes pod traffic by its
	// mark or source, such as the AWS VPC CNI's (1024 and 1536).
	RulePriority int
	// TunnelPort is the GENEVE UDP port every node receives on, and sends to
	// unless sendsNext says otherwise.
	TunnelPort uint16
	// NextTunnelPort, when not zero, is a second GENEVE port every node
	// receives on, published to the other agents. The tunnel is moving off
	// 6081, which the Gateway Load Balancer and Cilium's GENEVE also use,
	// in releases that keep a cluster of mixed versions working: nodes
	// listen on both ports; then they send to a peer's next port once that
	// peer publishes it (SendNextTunnelPort, off until node firewalls are
	// known to allow the port); last, they stop listening on the old.
	NextTunnelPort uint16
	// SendNextTunnelPort sends to a peer's NextTunnelPort, and to a
	// gateway's NextWireGuardPort, once the peer publishes it. Off by default
	// in this release: a network that allows only TunnelPort and
	// WireGuardPort between nodes would otherwise lose the tunnel.
	SendNextTunnelPort bool
	// WireGuardPort is the UDP port a gateway's WireGuard device listens on.
	WireGuardPort uint16
	// NextWireGuardPort, when not zero, is a second port a gateway of an
	// encrypted pool takes WireGuard on, redirected to WireGuardPort, and
	// publishes. WireGuard is moving off 51871, which Cilium's WireGuard
	// also uses, in the stages the GENEVE port takes (see NextTunnelPort).
	NextWireGuardPort uint16
	// StateSyncPort is the TCP port gateways of pools with stateSync take
	// their peers' connection state on, at their node address; 0 when state
	// sync is off.
	StateSyncPort uint16
	// Link is the /30 between the host and gateway namespaces.
	Link netip.Prefix
	// ProbePort is where the gateway answers liveness probes.
	ProbePort uint16
	// StateDir holds the gateway namespace mount and the mark table. It must
	// survive agent restarts and be emptied by a node reboot (a tmpfs under
	// /run), like conntrack.
	StateDir string
	// MSS is the TCP MSS ceiling for flows leaving the slot. Internet paths
	// carry 1500 byte packets even when the VPC carries jumbo frames.
	MSS uint16
	// Mode selects how pod traffic is steered.
	Mode Mode
	// BPFDir is where the eBPF fast path pins its programs' links and maps
	// so they outlive agent restarts: a directory on the host's BPF
	// filesystem.
	BPFDir string
	// TunnelMTU overrides the MTU of the tunnel devices; 0 derives it from
	// the node interface's MTU minus the tunnel's overhead.
	TunnelMTU int
	// Xlat6 is the address NAT66 gives every flow bound for a NAT64 prefix in
	// the gateway namespace, and Xlat4 its IPv4 form. Neither is ever seen
	// outside the namespace; they must not be destinations anyone uses.
	Xlat6, Xlat4 netip.Addr
	// NodePrefix6 is the /96 a source node's NAT64 flows are translated
	// into before the tunnel: the node's IPv4 address in its last 32 bits.
	NodePrefix6 netip.Prefix
	// Conntrack sets the gateway namespace's connection tracking timeouts;
	// zero uses the kernel's default (not the host's, which kube-proxy
	// changes).
	Conntrack ConntrackTimeouts
	// SysctlDir is where the kernel's network settings are read and
	// written: /proc/sys, or, for an agent in an unprivileged container,
	// whose own /proc/sys is read-only, a directory holding the host's
	// /proc/sys/net at net. Writing them takes NET_ADMIN either way.
	SysctlDir string
	// HostMounts lets the agent mount on the host itself: pin and unpin the
	// gateway namespace, and mount the BPF filesystem. It needs a privileged
	// container whose state and BPF directories propagate to the host.
	// Without it, the pod's init container does both with Prepare, and the
	// agent empties the gateway namespace instead of unpinning it.
	HostMounts bool
}

// ConntrackTimeouts are how long the gateway keeps a flow's translation
// without traffic. Zero keeps the kernel's default.
type ConntrackTimeouts struct {
	TCPEstablished, UDP, UDPStream, ICMP time.Duration
}

// DefaultConfig works with the AWS VPC CNI, kube-proxy, Calico and Cilium
// defaults.
func DefaultConfig() Config {
	return Config{
		MarkMask: 0x00ff0000, TableBase: 7700, RulePriority: 1000, TunnelPort: 6081, NextTunnelPort: 6181, WireGuardPort: 51871, NextWireGuardPort: 51881,
		Link: netip.MustParsePrefix("169.254.73.0/30"), ProbePort: 6086, StateSyncPort: 6087,
		StateDir: "/run/natterjack", MSS: 1460, Mode: ModeAuto, BPFDir: "/sys/fs/bpf/natterjack",
		Xlat6: netip.MustParseAddr("fd6e:6a36:3400::2"), Xlat4: netip.MustParseAddr("192.0.0.2"),
		NodePrefix6: netip.MustParsePrefix("fd6e:6a36:3400:1::/96"),
		SysctlDir:   "/proc/sys", HostMounts: true,
	}
}

// Validate reports a configuration the data path cannot use.
func (c Config) Validate() error {
	if c.RulePriority <= 0 || c.RulePriority+2 >= 32766 {
		return fmt.Errorf("rule priority %d must be between 1 and 32763", c.RulePriority)
	}
	if c.MarkMask == 0 {
		return fmt.Errorf("mark mask must not be empty")
	}
	if last := c.TableBase + 16 + int(c.MarkMask>>bits.TrailingZeros32(c.MarkMask)); c.TableBase < 256 || last > 1<<30 {
		return fmt.Errorf("routing tables %d-%d must not overlap the kernel's (0-255)", c.TableBase, last)
	}
	if !c.Link.Addr().Is4() || c.Link.Bits() != 30 || !c.Link.Addr().IsLinkLocalUnicast() {
		return fmt.Errorf("gateway link %s must be an IPv4 link-local /30", c.Link)
	}
	if c.Link.Masked() != c.Link {
		return fmt.Errorf("gateway link %s must be the network address of its /30", c.Link)
	}
	if !c.TunnelAddr().IsLinkLocalUnicast() {
		return fmt.Errorf("gateway link %s leaves no link-local address after it for the tunnel device", c.Link)
	}
	if c.TunnelPort == 0 || c.WireGuardPort == 0 || c.ProbePort == 0 || c.StateDir == "" || c.SysctlDir == "" || c.MSS < 536 {
		return fmt.Errorf("tunnel port, WireGuard port, probe port, state directory and an MSS of at least 536 are required")
	}
	if c.TunnelPort == c.WireGuardPort {
		return fmt.Errorf("the GENEVE and WireGuard ports must differ")
	}
	if p := c.NextTunnelPort; p != 0 && (p == c.TunnelPort || p == c.WireGuardPort || p == c.ProbePort) {
		return fmt.Errorf("the next tunnel port %d must differ from the tunnel, WireGuard and probe ports", p)
	}
	if p := c.NextWireGuardPort; p != 0 && (p == c.TunnelPort || p == c.NextTunnelPort || p == c.WireGuardPort || p == c.ProbePort) {
		return fmt.Errorf("the next WireGuard port %d must differ from the tunnel, next tunnel, WireGuard and probe ports", p)
	}
	switch c.Mode {
	case ModeAuto, ModeNFTables, ModeEBPF:
	default:
		return fmt.Errorf("mode %q must be auto, nftables or ebpf", c.Mode)
	}
	if c.Mode != ModeNFTables && c.BPFDir == "" {
		return fmt.Errorf("a BPF directory is required unless the mode is nftables")
	}
	if c.TunnelMTU != 0 && (c.TunnelMTU < 1280 || c.TunnelMTU > geneveMaxMTU) {
		return fmt.Errorf("tunnel MTU %d must be 0 (derived) or between 1280, the IPv6 minimum, and %d", c.TunnelMTU, geneveMaxMTU)
	}
	return c.validateNAT64()
}

// uniqueLocal is fc00::/7 (RFC 4193): addresses no internet destination
// has, so a translator or tunnel address there can never shadow one.
var uniqueLocal = netip.MustParsePrefix("fc00::/7")

// translatorIPv4Ranges are where the translator's IPv4 address may be:
// ranges no internet destination uses and which Natterjack never steers
// or translates to, so the address can never shadow a destination.
var translatorIPv4Ranges = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"), // IETF protocol assignments; 192.0.0.0/29 is for translators (RFC 7335)
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
}

func (c Config) validateNAT64() error {
	if !c.Xlat6.Is6() || c.Xlat6.Is4In6() || c.Xlat6.Zone() != "" || !uniqueLocal.Contains(c.Xlat6) {
		return fmt.Errorf("NAT64 translator IPv6 address %s must be a unique local address (fc00::/7)", c.Xlat6)
	}
	inRange := func(a netip.Addr) bool {
		for _, p := range translatorIPv4Ranges {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !c.Xlat4.Is4() || !inRange(c.Xlat4) {
		return fmt.Errorf("NAT64 translator IPv4 address %s must be a host address in 192.0.0.0/24 or a private range, which no internet destination uses", c.Xlat4)
	}
	if c.Link.Contains(c.Xlat4) || c.Xlat4 == c.TunnelAddr() {
		return fmt.Errorf("NAT64 translator IPv4 address %s is on the gateway link %s", c.Xlat4, c.Link)
	}
	p := c.NodePrefix6
	if !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p.Masked() != p || !uniqueLocal.Contains(p.Addr()) {
		return fmt.Errorf("NAT64 node prefix %s must be a /96 network of unique local addresses (fc00::/7)", p)
	}
	if p.Contains(c.Xlat6) {
		return fmt.Errorf("NAT64 translator IPv6 address %s is inside the node prefix %s", c.Xlat6, p)
	}
	for name, d := range map[string]time.Duration{
		"TCP established": c.Conntrack.TCPEstablished, "UDP": c.Conntrack.UDP, "UDP stream": c.Conntrack.UDPStream, "ICMP": c.Conntrack.ICMP,
	} {
		if d < 0 || d%time.Second != 0 || d > 30*24*time.Hour {
			return fmt.Errorf("conntrack %s timeout %s must be whole seconds between 0 (the kernel's) and 720h", name, d)
		}
	}
	return nil
}

// genevePerPacket is the GENEVE over IPv4 overhead: outer IPv4, UDP and
// GENEVE. The tunnel carries IP packets, not Ethernet frames.
const genevePerPacket = 20 + 8 + 8

// tunnelMTU is the MTU of the GENEVE device over an interface with MTU
// underlay: the override, which must fit, or what fits.
func (c Config) tunnelMTU(underlay int) (int, error) {
	fits := underlay - genevePerPacket
	if c.TunnelMTU == 0 {
		return fits, nil
	}
	if c.TunnelMTU > fits {
		return 0, fmt.Errorf("tunnel MTU %d does not fit the node interface's MTU %d less the tunnel's %d bytes: at most %d", c.TunnelMTU, underlay, genevePerPacket, fits)
	}
	return c.TunnelMTU, nil
}

// wireGuardPerPacket is the WireGuard over IPv4 overhead: outer IPv4, UDP,
// and WireGuard's header and authentication tag.
const wireGuardPerPacket = 20 + 8 + 32

// wireGuardMTU is the MTU of the WireGuard devices over an interface with
// MTU underlay: the override, which must fit, or what fits.
func (c Config) wireGuardMTU(underlay int) (int, error) {
	fits := min(underlay-wireGuardPerPacket, geneveMaxMTU)
	if c.TunnelMTU == 0 {
		return fits, nil
	}
	if c.TunnelMTU > fits {
		return 0, fmt.Errorf("tunnel MTU %d does not fit the node interface's MTU %d less WireGuard's %d bytes: at most %d for an encrypted pool", c.TunnelMTU, underlay, wireGuardPerPacket, fits)
	}
	return c.TunnelMTU, nil
}

// NodeAddr6 is the address a node with IPv4 address n gives its NAT64 flows
// before they enter the tunnel.
func (c Config) NodeAddr6(n netip.Addr) netip.Addr { return embed(c.NodePrefix6, n) }

// NAT64Conflict reports why prefix cannot be a NAT64 prefix with this
// configuration.
func (c Config) NAT64Conflict(prefix netip.Prefix) error {
	if err := ValidNAT64Prefix(prefix); err != nil {
		return err
	}
	if prefix.Overlaps(c.NodePrefix6) || prefix.Contains(c.Xlat6) {
		return fmt.Errorf("NAT64 prefix %s overlaps the agent's own NAT64 addresses (node prefix %s, translator %s)", prefix, c.NodePrefix6, c.Xlat6)
	}
	return nil
}

// TunnelAddr is the address of the tunnel device, the one after the gateway
// link. Nothing sends from it; reverse path filtering drops packets arriving
// on an interface without an IPv4 address.
func (c Config) TunnelAddr() netip.Addr {
	a := c.Link.Addr()
	for range 4 {
		a = a.Next()
	}
	return a
}

// HostAddr is the host end of the gateway link.
func (c Config) HostAddr() netip.Addr { return c.Link.Addr().Next() }

// GatewayAddr is the gateway namespace end, where probes are answered.
func (c Config) GatewayAddr() netip.Addr { return c.Link.Addr().Next().Next() }

// Status is what Apply found: the node's steering and, on a gateway node,
// whether its gateway serves.
type Status struct {
	// Serving is true once the slot is in the gateway namespace with its
	// address, routes and rules.
	Serving bool
	// Reason says why the gateway is not serving.
	Reason string
	// Mode is how this node's pod traffic is steered: nftables or ebpf.
	Mode Mode
	// Diverted counts packets the eBPF fast path sent to be steered since
	// its maps were created.
	Diverted uint64
	// NAT64 counts what a serving gateway's translator did.
	NAT64 XlatStats
	// GWLB counts what a serving gateway's load balancer programs did.
	GWLB GWLBStats
	// NAT64Error says why NAT64 is off on this node although a pool asks
	// for it; the rest of the data path is applied.
	NAT64Error string
}

// GWLBDropReasons name the load balancer programs' drop counters, in the
// order the programs number them after the decapsulated, encapsulated and
// stale counters.
var GWLBDropReasons = []string{"source", "malformed", "options", "failed"}

// GWLBStats are the load balancer programs' counters, summed over CPUs,
// since the programs' maps were created.
type GWLBStats struct {
	// Decapsulated and Encapsulated count packets taken from and returned
	// to the load balancer.
	Decapsulated, Encapsulated uint64
	// Stale counts replies to flows whose target moved to another gateway,
	// sent as they were.
	Stale uint64
	// Dropped counts packets refused, by reason.
	Dropped map[string]uint64
}

// XlatStats are the NAT64 translator's packet counters, summed over CPUs,
// since the translator was loaded.
type XlatStats struct {
	SixToFour, FourToSix uint64
	// Dropped counts packets the translator refused, by reason.
	Dropped map[string]uint64
}

// DropReasons name the translator's drop counters, in the order the
// program numbers them after the two translation counters.
var DropReasons = []string{"not_translated", "unsupported", "malformed", "failed"}

// DroppedTotal is every packet the translator refused.
func (x XlatStats) DroppedTotal() uint64 {
	var n uint64
	for _, v := range x.Dropped {
		n += v
	}
	return n
}

// GeneveLinks are the node's GENEVE devices: every one receives tunnel
// packets, and NextTunnelLink also sends them to peers that receive on its
// port (see sendsNext).
func (c Config) GeneveLinks() []string {
	if c.NextTunnelPort == 0 {
		return []string{TunnelLink}
	}
	return []string{TunnelLink, NextTunnelLink}
}

// sendsNext reports whether this node sends to a peer on NextTunnelPort:
// SendNextTunnelPort is on and the peer published that it receives there.
// Otherwise it sends to TunnelPort,
// which every release receives on, so a peer on an older release, or one
// whose agent has not published yet, is always reached.
func (c Config) sendsNext(peer []uint16) bool {
	return c.SendNextTunnelPort && c.NextTunnelPort != 0 && slices.Contains(peer, c.NextTunnelPort)
}

// sendsNextWireGuard reports whether this node sends WireGuard to a gateway
// on NextWireGuardPort: SendNextTunnelPort is on and the gateway published
// that it takes WireGuard there. Otherwise it sends to WireGuardPort.
func (c Config) sendsNextWireGuard(peer []uint16) bool {
	return c.SendNextTunnelPort && c.NextWireGuardPort != 0 && slices.Contains(peer, c.NextWireGuardPort)
}

// wireGuardPortFor is the port this node sends WireGuard to a gateway on.
func (c Config) wireGuardPortFor(peer []uint16) uint16 {
	if c.sendsNextWireGuard(peer) {
		return c.NextWireGuardPort
	}
	return c.WireGuardPort
}

// ListenPorts are the GENEVE ports the node receives on, in the order the
// agent publishes them.
func (c Config) ListenPorts() []uint16 {
	if c.NextTunnelPort == 0 {
		return []uint16{c.TunnelPort}
	}
	return []uint16{c.TunnelPort, c.NextTunnelPort}
}
