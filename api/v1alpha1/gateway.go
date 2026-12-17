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

package v1alpha1

import (
	"encoding/base64"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The controller tells an agent it is a gateway through its own pod: the
// LabelGateway and LabelPool labels let every agent find it by watching
// pods, and these annotations carry the assignment. The agent holds no cloud
// credentials and acts only on what the controller writes here.
const (
	// AnnotationGateway holds the JSON-encoded Gateway assignment.
	AnnotationGateway = Group + "/gateway"
	// AnnotationDrainStarted is set, as an RFC 3339 time, when the gateway
	// must stop taking new flows because its slot is about to move.
	AnnotationDrainStarted = Group + "/drain-started"
	// AnnotationStateSyncCert holds the certificate the controller signed
	// for a gateway of a pool with stateSync, base64 DER: for the key the
	// agent published in ConditionStateSyncCSR, naming the pod's node and
	// nothing else.
	AnnotationStateSyncCert = Group + "/statesync-cert"
	// AnnotationStateSyncCA holds the CA certificates, PEM, that peers'
	// certificates must chain to: the current CA and, while a rotation
	// settles, the one before it.
	AnnotationStateSyncCA = Group + "/statesync-ca"
	// ConditionEgressHeld is the pod condition in which a gateway publishes
	// the egress addresses its data path holds, comma-separated, in its
	// message, and in its reason the assignment it applied
	// (EgressHeldReason). An address taken over from a dead gateway is held
	// only after the agent tried to commit that gateway's flows of it: when
	// state sync runs, they are in its conntrack first. The controller
	// moves routes and target addresses to it only then, so their flows'
	// first packets find their state.
	ConditionEgressHeld corev1.PodConditionType = Group + "/egress-held"
	// ConditionSlotHeld is True, with the slot's ID as its message, while
	// the agent's gateway holds the slot interface in its gateway
	// namespace with its data path applied; False otherwise. Only then may
	// a state sync slot carry its untracked security group (TagUntracked),
	// which admits all traffic: the gateway namespace's default-drop
	// chains are what keep that traffic out.
	ConditionSlotHeld corev1.PodConditionType = Group + "/slot-held"
	// ConditionStateSyncCSR is the pod condition in which a gateway of a
	// pool with stateSync publishes a certificate request for its key,
	// base64 DER, in its message. Only the agent on a node can write it,
	// and the controller signs it for that node alone.
	ConditionStateSyncCSR corev1.PodConditionType = Group + "/statesync-csr"
)

// Gateway is the slot an agent serves as a gateway.
type Gateway struct {
	// Pool the slot belongs to.
	Pool string `json:"pool"`
	// SlotID is the cloud identifier of the slot.
	SlotID string `json:"slotID"`
	// MAC address of the slot interface, used to find it on the node.
	MAC string `json:"mac"`
	// PrivateIP of the slot inside the VPC.
	PrivateIP string `json:"privateIP"`
	// SubnetCIDR of the slot's subnet. The agent addresses the slot with its
	// prefix length and routes through the subnet's router.
	SubnetCIDR string `json:"subnetCIDR"`
	// PublicIP traffic leaves from.
	PublicIP string `json:"publicIP"`
	// Tunnel between source nodes and this gateway.
	Tunnel TunnelType `json:"tunnel"`
	// RoutedSources are the only IPv4 sources a route table may send through
	// the slot (on AWS, the VPC's IPv4 blocks). The gateway forwards nothing
	// else that arrives on the slot. Only IPv4 belongs here: agents before
	// NAT64 refuse an assignment with any other entry.
	RoutedSources []string `json:"routedSources,omitempty"`
	// RoutedSources6 are the IPv6 sources a route table may send through the
	// slot for NAT64 (on AWS, the VPC's IPv6 blocks). A field of its own, so
	// that agents that predate NAT64 ignore it during an upgrade.
	RoutedSources6 []string `json:"routedSources6,omitempty"`
	// Router6 is the subnet router's IPv6 address, the next hop of replies
	// to IPv6 sources a route table sent through the slot (NAT64). On AWS it
	// is the link-local fe80:ec2::1 every VPC router answers on.
	Router6 string `json:"router6,omitempty"`
	// LoadBalancer is set when the pool's route mode is GatewayLoadBalancer:
	// the gateway also takes routed flows the load balancer encapsulates. A
	// field of its own, ignored by agents that predate the mode.
	LoadBalancer *GatewayLoadBalancer `json:"loadBalancer,omitempty"`
	// EgressIP is the slot's own egress address, which carries its Elastic
	// IP (natterjack.io/egress-ip): the gateway translates new flows to it
	// rather than to PrivateIP. Empty for a slot without one.
	EgressIP string `json:"egressIP,omitempty"`
	// EgressIPs are the egress addresses on the slot interface now: the
	// slot's own unless a gateway of the pool took it over when this slot's
	// gateway died, and any the controller moved here from a slot of the
	// pool whose gateway died, whose flows this gateway carries on. With
	// state sync a taken-over address stays where it went: a gateway whose
	// own EgressIP is elsewhere and that holds none stands by (ReasonStandby);
	// one that holds others translates new flows to the first of them
	// (SNATAddress).
	EgressIPs []string `json:"egressIPs,omitempty"`
	// StateSync is set when the pool syncs connection state (spec.stateSync
	// Enabled): the gateways this one exchanges flows with.
	StateSync *GatewayStateSync `json:"stateSync,omitempty"`
}

// GatewayStateSync is who a gateway syncs connection state with.
type GatewayStateSync struct {
	// Peers are the other gateways of the pool in the slot's zone: each
	// sends its flows to every other, and takes over their egress
	// addresses when they die.
	Peers []StateSyncPeer `json:"peers"`
}

// StateSyncPeer is one gateway a gateway syncs with.
type StateSyncPeer struct {
	// Node is the peer's node: the only name its certificate may carry.
	Node string `json:"node"`
	// Address is the IPv4 address the peer's agent listens on for sync.
	Address string `json:"address"`
	// EgressIPs are the egress addresses the peer holds now: the only ones
	// whose flows it may send.
	EgressIPs []string `json:"egressIPs"`
}

// AgentContainer is the agent pod's container that runs the agent.
const AgentContainer = "agent"

// SlotHeld is the slot the pod's agent says its gateway namespace holds
// (ConditionSlotHeld), or "". A claim made before the agent's container
// last started is not believed: the node may have rebooted since, and its
// host namespace, not the gateway's, may hold the interface. The agent
// says False before anything else when it starts, so its claim is fresh
// once it is True again; one it could not withdraw (the API server out of
// reach at boot) is older than the container, and ignored. Both times are
// the node's own clock.
func SlotHeld(p *corev1.Pod) string {
	var started *metav1.Time
	for i := range p.Status.ContainerStatuses {
		cs := &p.Status.ContainerStatuses[i]
		if cs.Name == AgentContainer && cs.State.Running != nil {
			started = &cs.State.Running.StartedAt
		}
	}
	if started == nil {
		return ""
	}
	for _, c := range p.Status.Conditions {
		if c.Type == ConditionSlotHeld && c.Status == corev1.ConditionTrue && !c.LastTransitionTime.Before(started) {
			return c.Message
		}
	}
	return ""
}

// EgressHeld are the egress addresses the pod's agent publishes its data
// path holds, and the AssignmentHash of the assignment it applied; nil and
// "" when it has published none.
func EgressHeld(p *corev1.Pod) ([]string, string) {
	for _, c := range p.Status.Conditions {
		if c.Type != ConditionEgressHeld || c.Status != corev1.ConditionTrue {
			continue
		}
		out := []string{}
		for _, f := range strings.Split(c.Message, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out, strings.TrimPrefix(c.Reason, egressHeldReason)
	}
	return nil, ""
}

// egressHeldReason starts the reason of ConditionEgressHeld; the
// AssignmentHash of the assignment applied follows it.
const egressHeldReason = "Applied"

// EgressHeldReason is the reason an agent publishes with the egress
// addresses it holds under the assignment raw (AnnotationGateway).
func EgressHeldReason(raw string) string { return egressHeldReason + AssignmentHash(raw) }

// AssignmentHash names an assignment (AnnotationGateway's value), so that
// what an agent says of one is never taken for another.
func AssignmentHash(raw string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(raw))
	return strconv.FormatUint(h.Sum64(), 16)
}

// StateSyncCSR is the certificate request the pod's agent publishes, or
// nil when it has published none.
func StateSyncCSR(p *corev1.Pod) []byte {
	for _, c := range p.Status.Conditions {
		if c.Type == ConditionStateSyncCSR && c.Status == corev1.ConditionTrue {
			b, err := base64.StdEncoding.DecodeString(c.Message)
			if err != nil {
				return nil
			}
			return b
		}
	}
	return nil
}

// GatewayLoadBalancer is what a gateway needs to serve a Gateway Load
// Balancer.
type GatewayLoadBalancer struct {
	// TargetIPs are the private IPs on the slot interface the load balancer
	// sends GENEVE to: the slot's own target address, and any the controller
	// moved here from a gateway of the zone that died. It may be empty: the
	// gateway still serves, with nothing to answer, until one is moved here.
	TargetIPs []string `json:"targetIPs"`
	// Sources are the addresses of the load balancer's own network
	// interfaces in the slot's zone, IPv4 prefixes (a bare address is one
	// host; the controller writes /32s): the only outer sources GENEVE is
	// taken from. Empty when none is known: the gateway then takes GENEVE
	// from nobody.
	Sources []string `json:"sources"`
	// HealthCheckPort is the TCP port the gateway answers the load
	// balancer's health check on, at each target address.
	HealthCheckPort int32 `json:"healthCheckPort"`
}

// ReasonStandby is the gateway-ready reason of a gateway whose slot holds
// no egress address, its own being on the slot that took it over when this
// slot's gateway died: its data path is applied, it has the flows of its
// peers, and it reaches the VPC through the slot. It carries no traffic,
// and takes over the addresses of the next gateway of its subnet that dies.
const ReasonStandby = "Standby"

// ReasonStateSyncPending is the gateway-ready reason of a gateway whose
// slot holds no egress address while it waits for the flows of its own
// address from the gateway holding it; it stands by once it has them.
const ReasonStateSyncPending = "StateSyncPending"

// StandbyMessage is the message of a ReasonStandby condition; it names the
// slot, as GatewayReadyMessage does.
func StandbyMessage(slotID string) string { return "standing by on slot " + slotID }

// SNATAddress is the address a gateway translates new flows to, from its
// assignment: its own egress address while its slot holds it, else the
// first egress address its slot holds, else "" (its private address).
func SNATAddress(g Gateway) string {
	if g.EgressIP != "" && slices.Contains(g.EgressIPs, g.EgressIP) {
		return g.EgressIP
	}
	var first netip.Addr
	for _, raw := range g.EgressIPs {
		if a, err := netip.ParseAddr(raw); err == nil && (!first.IsValid() || a.Less(first)) {
			first = a
		}
	}
	if !first.IsValid() {
		return ""
	}
	return first.String()
}

// GatewayReadyMessage is the message of a true ConditionGatewayReady. It
// names the slot, so a condition left over from an earlier assignment never
// vouches for a new one.
func GatewayReadyMessage(slotID string) string { return "serving slot " + slotID }

// GatewayReady reports whether the pod's agent says it serves slotID.
func GatewayReady(p *corev1.Pod, slotID string) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == ConditionGatewayReady {
			return c.Status == corev1.ConditionTrue && c.Message == GatewayReadyMessage(slotID)
		}
	}
	return false
}

// NodeIPv4 is the node IPv4 address the pod's agent publishes, or "" when it
// has published none.
func NodeIPv4(p *corev1.Pod) string {
	for _, c := range p.Status.Conditions {
		if c.Type == ConditionNodeIPv4 && c.Status == corev1.ConditionTrue {
			return c.Message
		}
	}
	return ""
}

// WireGuardKey is the WireGuard public key the pod's agent publishes, or ""
// when it has published none.
func WireGuardKey(p *corev1.Pod) string {
	for _, c := range p.Status.Conditions {
		if c.Type == ConditionWireGuardKey && c.Status == corev1.ConditionTrue {
			return c.Message
		}
	}
	return ""
}

// TunnelPorts are the tunnel ports the pod's agent publishes that its node
// receives on: GENEVE ports, and on a gateway of an encrypted pool its
// WireGuard ports. nil when it has published none (agents before the staged
// tunnel port moves, which receive on 6081 and 51871 only). Entries that are
// not ports are skipped.
func TunnelPorts(p *corev1.Pod) []uint16 {
	for _, c := range p.Status.Conditions {
		if c.Type != ConditionTunnelPorts || c.Status != corev1.ConditionTrue {
			continue
		}
		var ports []uint16
		for _, f := range strings.Split(c.Message, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(f), 10, 16)
			if err == nil && n != 0 {
				ports = append(ports, uint16(n))
			}
		}
		return ports
	}
	return nil
}

// FormatTunnelPorts is the message an agent publishes for its ports.
func FormatTunnelPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ",")
}

// GatewaysDown is what the pod's agent publishes about the gateways it
// probes: those it sees as down, and how many it probes. ok is false when
// the agent has published nothing.
func GatewaysDown(p *corev1.Pod) (down []netip.Addr, probed int, ok bool) {
	for _, c := range p.Status.Conditions {
		if c.Type != ConditionGatewaysDown || c.Status != corev1.ConditionTrue {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(c.Reason, "Probing"))
		if err != nil || n < 0 {
			return nil, 0, false
		}
		for _, f := range strings.Split(c.Message, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
				down = append(down, a)
			}
		}
		return down, n, true
	}
	return nil, 0, false
}

// FormatGatewaysDown is the reason and message an agent publishes.
func FormatGatewaysDown(down []netip.Addr, probed int) (reason, message string) {
	s := make([]string, len(down))
	for i, a := range down {
		s[i] = a.String()
	}
	return "Probing" + strconv.Itoa(probed), strings.Join(s, ",")
}
