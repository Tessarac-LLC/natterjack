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

package statesync

import (
	"errors"
	"net/netip"
	"time"
)

// Timeouts bound the timeout a synced flow gets, in the cache and in
// conntrack, so a peer cannot pin a flow for longer than the gateway itself
// would keep it. Pass the gateway namespace's conntrack timeouts (the
// dataplane's ConntrackTimeouts). A zero field means the kernel's default:
// nf_conntrack_tcp_timeout_established 432000 s (5 days),
// nf_conntrack_udp_timeout_stream 120 s, nf_conntrack_icmp_timeout and
// nf_conntrack_icmpv6_timeout 30 s (read from Linux 7.0, 2026-12-12).
type Timeouts struct {
	TCPEstablished, UDPStream, ICMP time.Duration
}

// The kernel's defaults for TCP states the gateway does not configure
// (tcp_timeouts in nf_conntrack_proto_tcp.c, read back from Linux 7.0).
var tcpStateTimeouts = [tcpStateMax + 1]uint32{
	tcpStateSynSent:   120,
	tcpStateSynRecv:   60,
	tcpStateFinWait:   120,
	tcpStateCloseWait: 60,
	tcpStateLastAck:   30,
	tcpStateTimeWait:  120,
	tcpStateClose:     10,
	tcpStateSynSent2:  120,
}

func seconds(d, def time.Duration) uint32 {
	if d <= 0 {
		d = def
	}
	return uint32(min(d/time.Second, 1<<31)) //nolint:gosec // clamped
}

// limit returns the most seconds a record of r's protocol and state may
// have left.
func (t Timeouts) limit(r *Record) uint32 {
	switch r.Key.Proto {
	case ProtoTCP:
		if r.TCP.State == tcpStateEstablished {
			return seconds(t.TCPEstablished, 5*24*time.Hour)
		}
		if int(r.TCP.State) < len(tcpStateTimeouts) {
			return tcpStateTimeouts[r.TCP.State]
		}
		return 0
	case ProtoUDP:
		return seconds(t.UDPStream, 2*time.Minute)
	default:
		return seconds(t.ICMP, 30*time.Second)
	}
}

// Policy is what a gateway may hold in its cache and write to its
// conntrack for a peer: the flows its own forward chain would have let out
// (gatewayRuleset in the dataplane), translated to the egress address being
// taken over. A peer is trusted to say which of those flows exist, not to
// open any other path through the gateway: an entry created in conntrack is
// an established flow, which the forward chain accepts both ways.
type Policy struct {
	// Sources are the addresses a flow may come from: the cluster nodes'
	// addresses (tunneled IPv4 flows), the VPC blocks a route table may send
	// through a slot (routed flows), and for NAT64 the nodes' NodeAddr6 and
	// the VPC's IPv6 blocks.
	Sources []netip.Prefix
	// Private are the destinations no flow may have: the excluded ranges of
	// the gateway (cluster, VPC, RFC 1918 and the other special-purpose
	// ranges, which hold the gateway's own addresses), and for NAT64 the
	// same ranges embedded in the NAT64 prefix.
	Private []netip.Prefix
	// NAT64 is the pool's NAT64 prefix, a /96; Xlat4 and Xlat6 are the
	// translator's addresses (the dataplane's Config.Xlat4 and Xlat6). All
	// three are zero for a pool without NAT64: then no NAT64 flow is held.
	NAT64        netip.Prefix
	Xlat4, Xlat6 netip.Addr
	// MarkMask keeps the conntrack mark bits a synced flow may carry. It
	// must hold the agent's own mark bits and routedMark (0x1): a routed
	// flow's replies leave by the slot only while its entry carries 0x1,
	// so without it a taken-over routed flow's replies are lost.
	MarkMask uint32
	// Timeouts bound a flow's timeout.
	Timeouts Timeouts
	// MaxFlows bounds the flows one takeover commits. Default 65536.
	MaxFlows int
}

var (
	errNotEgress   = errors.New("not translated to the egress address being taken over")
	errSource      = errors.New("source is not a cluster node or a routed source")
	errDestination = errors.New("destination is private, the gateway's own, or not unicast")
	errNATPort     = errors.New("translated port 0")
	errNoNAT64     = errors.New("NAT64 flow for a pool without NAT64")
	errNAT64Proto  = errors.New("NAT64 flow of a protocol the translator does not carry")
	errDestroyOnly = errors.New("not an update")
)

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// unicast reports whether a may be a flow's remote end: not unspecified,
// loopback, multicast, link-local or broadcast. Private ranges are the
// caller's, in Private.
func unicast(a netip.Addr) bool {
	return a.IsGlobalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// isLeg reports whether r is a NAT64 flow's IPv6 leg: translated to Xlat6.
func (p *Policy) isLeg(r *Record) bool {
	return p.Xlat6.IsValid() && r.NAT.Addr() == p.Xlat6
}

// admit checks r, an update, against the policy for a takeover of egress
// (the NAT64 leg of one of egress's flows when r is translated to Xlat6),
// and masks its mark and bounds its timeout.
func (p *Policy) admit(r *Record, egress netip.Addr) error {
	if r.Op != OpUpdate {
		return errDestroyOnly
	}
	if err := r.Valid(); err != nil {
		return err
	}
	k := &r.Key
	if (k.Proto == ProtoTCP || k.Proto == ProtoUDP) && r.NAT.Port() == 0 {
		return errNATPort
	}
	if p.isLeg(r) {
		if !p.NAT64.IsValid() || !p.Xlat4.IsValid() {
			return errNoNAT64
		}
		// The translator carries TCP, UDP and ICMP echo only.
		if k.Proto == ProtoICMPv6 && k.DstPort>>8 != 128 {
			return errNAT64Proto
		}
		if !inAny(k.Src, p.Sources) {
			return errSource
		}
		embedded, ok := embeddedAddr(p.NAT64, k.Dst)
		if !ok || !unicast(embedded) || inAny(k.Dst, p.Private) || inAny(embedded, p.Private) {
			return errDestination
		}
	} else {
		if r.NAT.Addr() != egress || !egress.Is4() {
			return errNotEgress
		}
		if !inAny(k.Src, p.Sources) && (!p.Xlat4.IsValid() || k.Src != p.Xlat4) {
			return errSource
		}
		if !unicast(k.Dst) || inAny(k.Dst, p.Private) || k.Dst == egress || k.Dst == p.Xlat4 {
			return errDestination
		}
	}
	r.Mark &= p.MarkMask
	r.Timeout = min(r.Timeout, p.Timeouts.limit(r))
	return nil
}

// embeddedAddr returns the IPv4 address a /96 NAT64 prefix embeds in a.
func embeddedAddr(prefix netip.Prefix, a netip.Addr) (netip.Addr, bool) {
	if prefix.Bits() != 96 || !a.Is6() || a.Is4In6() || !prefix.Contains(a) {
		return netip.Addr{}, false
	}
	b := a.As16()
	return netip.AddrFrom4([4]byte(b[12:])), true
}
