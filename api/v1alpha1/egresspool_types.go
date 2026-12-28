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
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Labels and tags read by Natterjack. The controller never writes cloud tags.
const (
	// TagEgress marks a cloud resource as an egress slot. Its value must be "true".
	TagEgress = Group + "/egress"
	// TagCluster names the cluster a slot belongs to.
	TagCluster = Group + "/cluster"
	// TagPool optionally names the EgressPool a slot belongs to. Slots without
	// it belong to the pool whose discovery has no pool tag requirement.
	TagPool = Group + "/pool"
	// LabelGateway is set by the controller on the agent pod of a gateway node.
	LabelGateway = Group + "/gateway"
	// LabelPool is set by the controller on the agent pod of a gateway node.
	LabelPool = Group + "/pool"
	// ConditionGatewayReady is the pod condition a gateway agent sets once its
	// slot carries traffic and its self-test passes. GatewayReady reads it.
	ConditionGatewayReady corev1.PodConditionType = Group + "/gateway-ready"
	// ReasonSelfTestPending is the gateway-ready reason while a gateway that
	// carries its slot waits for three self-tests in a row through it.
	ReasonSelfTestPending = "SelfTestPending"
	// ConditionDataplaneReady is the pod condition every agent sets: true once
	// its node's data path is applied, false with the error while it is not.
	ConditionDataplaneReady corev1.PodConditionType = Group + "/dataplane-ready"
	// ConditionWireGuardKey is the pod condition in which every agent
	// publishes its node's WireGuard public key, in its message. Only the
	// agent on a node can write it: an agent may change only its own pod's
	// status.
	ConditionWireGuardKey corev1.PodConditionType = Group + "/wireguard-key"
	// ConditionNodeIPv4 is the pod condition in which every agent publishes
	// its node's IPv4 address, in its message. Nodes whose InternalIP is
	// IPv6 (IPv6 clusters) are known to other agents by it. Only the agent
	// on a node can write it, as only the kubelet on a node can write the
	// node's InternalIP.
	ConditionNodeIPv4 corev1.PodConditionType = Group + "/node-ipv4"
	// ConditionTunnelPorts is the pod condition in which every agent
	// publishes the tunnel ports its node receives on, comma-separated, in
	// its message: its GENEVE ports and, on a gateway of an encrypted pool,
	// its WireGuard ports. During the staged moves off UDP 6081 and 51871, a
	// node sends to a peer's next port only once the peer publishes it.
	ConditionTunnelPorts corev1.PodConditionType = Group + "/tunnel-ports"
	// ConditionGatewaysDown is the pod condition in which every agent
	// publishes the gateways its probes see as down, by node address,
	// comma-separated, in its message ("" when it sees none down), and how
	// many it probes in its reason ("Probing<N>"). The controller moves
	// route-table traffic off a gateway once agents on more than one node
	// agree it is down, sooner than Kubernetes declares its node gone.
	ConditionGatewaysDown corev1.PodConditionType = Group + "/gateways-down"
	// TagRoutes on a route table, with the cluster's name as its value,
	// lets that cluster's controller repoint the table's routes that
	// target its slots.
	TagRoutes = Group + "/routes"
	// TagRoutesNAT64 does the same for a table's NAT64 route; a table that
	// holds both routes carries both tags, so removing one keeps the other.
	TagRoutesNAT64 = Group + "/routes-nat64"
	// TagTargetIP names, on a slot of a GatewayLoadBalancer pool, the
	// secondary private IP created with it as its load balancer target
	// address. The controller registers it and moves it between the pool's
	// slots; it never creates or deletes one.
	TagTargetIP = Group + "/target-ip"
	// TagEgressIP names, on a slot, the secondary private IP created with
	// it as its egress address: the address its gateway translates flows
	// to, which carries the slot's Elastic IP. With it, the address and its
	// Elastic IP can float to another slot of the subnet without the slot
	// itself moving (spec.stateSync). The controller moves it and
	// associates the Elastic IP to it; it never creates or deletes one.
	TagEgressIP = Group + "/egress-ip"
	// TagEgressEIP names, on a slot with TagEgressIP, the allocation ID of
	// the slot's Elastic IP, which the controller associates with the
	// egress address wherever that address is.
	TagEgressEIP = Group + "/egress-eip"
	// TagUntracked marks, with TagCluster, the security group a state sync
	// slot carries while its gateway holds it: all traffic in and out, so
	// that EC2 tracks none of its connections. The deployment creates it
	// and attaches it nowhere; the controller adds it to a slot only while
	// the slot's gateway holds the interface in its gateway namespace, and
	// takes it off otherwise.
	TagUntracked = Group + "/untracked"
	// TagSubnet, on an untracked group, names the subnet whose slots it is
	// for (CloudFormation makes one per slots stack): the controller adds
	// it, of the cluster's untracked groups in the VPC, to that subnet's
	// slots, so deleting one zone's stack never finds its group on another
	// zone's slot. Without it the lowest ID is used.
	TagSubnet = Group + "/subnet"
)

// TunnelType selects the encapsulation between source nodes and gateways.
// +kubebuilder:validation:Enum=Geneve;WireGuard
type TunnelType string

const (
	// TunnelGeneve is unencrypted GENEVE inside the VPC (default).
	TunnelGeneve TunnelType = "Geneve"
	// TunnelWireGuard encrypts traffic between nodes and gateways.
	TunnelWireGuard TunnelType = "WireGuard"
)

// SafetyChecks selects what happens to a slot that fails a safety check.
// +kubebuilder:validation:Enum=Enforce;Warn
type SafetyChecks string

const (
	// SafetyChecksEnforce quarantines a failing slot and detaches it if in
	// use (default).
	SafetyChecksEnforce SafetyChecks = "Enforce"
	// SafetyChecksWarn uses a failing slot and reports the failure. It is for
	// break-glass use only. A slot attached outside the cluster is never used.
	SafetyChecksWarn SafetyChecks = "Warn"
)

// RouteMode is how VPC route tables reach a pool's gateways.
// +kubebuilder:validation:Enum=Direct;GatewayLoadBalancer
type RouteMode string

const (
	// RouteModeDirect points each route table at one gateway's slot
	// interface. When the gateway dies, the controller repoints the route at
	// another serving slot. It costs nothing beyond the gateways.
	RouteModeDirect RouteMode = "Direct"
	// RouteModeGatewayLoadBalancer points route tables at an AWS Gateway Load
	// Balancer endpoint, which spreads routed flows over every serving
	// gateway of the zone. The controller registers the gateways as targets.
	RouteModeGatewayLoadBalancer RouteMode = "GatewayLoadBalancer"
)

// StateSync selects whether a pool's gateways replicate their connection
// state to each other.
// +kubebuilder:validation:Enum=Enabled;Disabled
type StateSync string

const (
	// StateSyncEnabled replicates each gateway's flows to the other
	// gateways of its pool in its zone, and moves a dead gateway's egress
	// address and Elastic IP to one of them, which carries its established
	// flows on with the same public address and port.
	StateSyncEnabled StateSync = "Enabled"
	// StateSyncDisabled replicates nothing: a dead gateway's established
	// flows end, and new flows take another gateway (default).
	StateSyncDisabled StateSync = "Disabled"
)

// GatewayLoadBalancerSpec configures RouteModeGatewayLoadBalancer.
type GatewayLoadBalancerSpec struct {
	// TargetGroupARN is the Gateway Load Balancer's GENEVE target group,
	// with IP targets, that the controller registers the pool's gateways in.
	// +kubebuilder:validation:Pattern=`^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup/[A-Za-z0-9-]{1,32}/[0-9a-f]+$`
	TargetGroupARN string `json:"targetGroupARN"`
	// HealthCheckPort is the TCP port each gateway answers the target
	// group's HTTP health check on, at its target address: 200 while its
	// datapath self-test passes. It must match the target group's.
	// +optional
	// +kubebuilder:default=6088
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	HealthCheckPort int32 `json:"healthCheckPort,omitempty"`
}

// EgressPoolSpec defines a set of egress slots and how gateways are run for them.
// +kubebuilder:validation:XValidation:rule="!has(self.maxGatewaysPerZone) || self.maxGatewaysPerZone >= 1",message="maxGatewaysPerZone must be at least 1"
// +kubebuilder:validation:XValidation:rule="(has(self.routeMode) && self.routeMode == 'GatewayLoadBalancer') == has(self.gatewayLoadBalancer)",message="gatewayLoadBalancer is required with routeMode GatewayLoadBalancer, and allowed only with it"
type EgressPoolSpec struct {
	// Discovery selects the cloud slots that belong to this pool.
	// +optional
	Discovery Discovery `json:"discovery,omitempty"`

	// GatewayNodeSelector restricts which nodes may run a gateway. Empty means
	// any Linux node that tolerates nothing extra.
	// +optional
	GatewayNodeSelector map[string]string `json:"gatewayNodeSelector,omitempty"`

	// GatewayTolerations lets gateways run on tainted nodes. The agent
	// DaemonSet needs the same tolerations, set in the Helm values.
	// +optional
	// +listType=atomic
	GatewayTolerations []corev1.Toleration `json:"gatewayTolerations,omitempty"`

	// MaxGatewaysPerZone caps the gateways per zone. Healthy slots beyond the
	// cap stay unattached as spares. Unset means one gateway per healthy slot.
	// +optional
	MaxGatewaysPerZone *int32 `json:"maxGatewaysPerZone,omitempty"`

	// Tunnel selects the encapsulation from source nodes to gateways.
	// +optional
	// +kubebuilder:default=Geneve
	Tunnel TunnelType `json:"tunnel,omitempty"`

	// Probe sets how fast source nodes detect a failed gateway.
	// +optional
	Probe Probe `json:"probe,omitempty"`

	// DrainSeconds is how long established flows keep using a gateway that is
	// being removed in a planned disruption before its slot moves.
	// +optional
	// +kubebuilder:default=60
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=3600
	DrainSeconds int32 `json:"drainSeconds,omitempty"`

	// SafetyChecks selects whether a slot that fails a safety check is
	// quarantined (Enforce) or used with a warning (Warn).
	// +optional
	// +kubebuilder:default=Enforce
	SafetyChecks SafetyChecks `json:"safetyChecks,omitempty"`
	// NAT64 lets IPv6 pods and nodes reach IPv4-only destinations through
	// this pool's gateways: stateful NAT64 (RFC 6146) for destinations in
	// the NAT64 prefix that DNS64 synthesizes addresses in.
	// +optional
	NAT64 NAT64 `json:"nat64,omitempty"`

	// RouteMode is how VPC route tables reach the pool's gateways: Direct,
	// to one gateway's slot interface per route table, or
	// GatewayLoadBalancer, through a Gateway Load Balancer that spreads
	// routed flows over every gateway of the zone. Steered traffic, from
	// nodes running the agent, never takes the load balancer.
	// +optional
	// +kubebuilder:default=Direct
	RouteMode RouteMode `json:"routeMode,omitempty"`

	// GatewayLoadBalancer configures routeMode GatewayLoadBalancer.
	// +optional
	GatewayLoadBalancer *GatewayLoadBalancerSpec `json:"gatewayLoadBalancer,omitempty"`

	// StateSync replicates each gateway's established flows to the other
	// gateways of the pool in its zone, so that when a gateway dies without
	// warning its flows continue through another with the same public
	// address and port, after a pause of seconds. It needs every slot of
	// the pool to have an egress address (the natterjack.io/egress-ip and
	// natterjack.io/egress-eip tags, which the Terraform module and the
	// CloudFormation template create with state_sync / StateSync), and TCP
	// on the agents' state sync port between the gateway nodes.
	// +optional
	// +kubebuilder:default=Disabled
	StateSync StateSync `json:"stateSync,omitempty"`

	// AllowedNamespaces selects the namespaces whose EgressPolicies may send
	// through this pool, and so leave from its public addresses. Unset, every
	// namespace's may; an empty selector selects every namespace too. An
	// EgressPolicy from a namespace it does not select is not Accepted
	// (reason NamespaceNotAllowed), and its pods leave by the cluster's
	// default route. ClusterEgressPolicies, which only cluster
	// administrators create, are not limited by it.
	// +optional
	AllowedNamespaces *metav1.LabelSelector `json:"allowedNamespaces,omitempty"`
}

// AllowsNamespace reports whether an EgressPolicy in a namespace with
// these labels may send through the pool. A selector that does not parse
// allows none.
func (s *EgressPoolSpec) AllowsNamespace(nsLabels map[string]string) (bool, error) {
	if s.AllowedNamespaces == nil {
		return true, nil
	}
	sel, err := metav1.LabelSelectorAsSelector(s.AllowedNamespaces)
	if err != nil {
		return false, fmt.Errorf("allowedNamespaces: %w", err)
	}
	return sel.Matches(labels.Set(nsLabels)), nil
}

// StateSyncEnabled reports whether the pool's gateways sync their flows.
func (s *EgressPoolSpec) StateSyncEnabled() bool { return s.StateSync == StateSyncEnabled }

// NAT64 configures a pool's IPv6 to IPv4 translation.
type NAT64 struct {
	// Enabled turns NAT64 on for the pool. Off, the pool's gateways have no
	// IPv6 at all.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// Prefix holds the IPv4 addresses DNS64 embeds in its last 32 bits: the
	// well-known prefix of RFC 6052 unless the resolver uses another /96.
	// +optional
	// +kubebuilder:default="64:ff9b::/96"
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self).prefixLength() == 96 && cidr(self).masked() == cidr(self) && cidr(self).ip().isGlobalUnicast()",message="prefix must be a global unicast IPv6 /96 network, such as 64:ff9b::/96"
	Prefix string `json:"prefix,omitempty"`
}

// WellKnownPrefix is the NAT64 prefix of RFC 6052, the default.
const WellKnownPrefix = "64:ff9b::/96"

// NAT64Prefix is the pool's NAT64 prefix, or "" when NAT64 is off.
func (s *EgressPoolSpec) NAT64Prefix() string {
	if !s.NAT64.Enabled {
		return ""
	}
	if s.NAT64.Prefix == "" {
		return WellKnownPrefix
	}
	return s.NAT64.Prefix
}

// Discovery selects slots by tag. The cluster tag is always required and its
// value is the cluster name configured on the controller.
type Discovery struct {
	// ExtraTags must all be present, with these values, on a slot.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	ExtraTags map[string]string `json:"extraTags,omitempty"`
}

// Probe sets gateway liveness probing from every source node.
type Probe struct {
	// IntervalMilliseconds between probes to each gateway in the node's own
	// zone. A gateway in another zone is probed at most once a second while
	// the node's flows stay in its zone, since probes between zones are
	// charged.
	// +optional
	// +kubebuilder:default=100
	// +kubebuilder:validation:Minimum=20
	// +kubebuilder:validation:Maximum=10000
	IntervalMilliseconds int32 `json:"intervalMilliseconds,omitempty"`

	// FailureThreshold is the number of consecutive missed probes after which
	// a gateway is treated as down.
	// +optional
	// +kubebuilder:default=3
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	FailureThreshold int32 `json:"failureThreshold,omitempty"`

	// FlushAfterMilliseconds is how long a gateway stays down, after
	// failureThreshold missed probes, before each node flushes the open
	// flows it steered there. New flows leave the gateway at the threshold
	// whatever this is; open ones keep their route to it meanwhile, so a
	// pause shorter than this (a stalled instance, a lost burst of probes)
	// ends none of them. 0 flushes them at the threshold. A gateway whose
	// pod is gone or replaced has its flows flushed at once, and the flows
	// of a state sync gateway that a peer can take over wait for its egress
	// address instead.
	// +optional
	// +kubebuilder:default=5000
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=60000
	FlushAfterMilliseconds *int32 `json:"flushAfterMilliseconds,omitempty"`
}

// DefaultFlushAfter is Probe.FlushAfterMilliseconds when unset.
const DefaultFlushAfter = 5 * time.Second

// FlushAfter is how long a gateway stays down before nodes flush its flows.
func (p Probe) FlushAfter() time.Duration {
	if p.FlushAfterMilliseconds == nil {
		return DefaultFlushAfter
	}
	return time.Duration(max(*p.FlushAfterMilliseconds, 0)) * time.Millisecond
}

// SlotState is the controller's view of one slot.
// +kubebuilder:validation:Enum=Pending;Attaching;Active;Standby;Draining;Spare;Quarantined;Unschedulable;Foreign
type SlotState string

const (
	// SlotPending is discovered and valid, not yet assigned.
	SlotPending SlotState = "Pending"
	// SlotAttaching is being attached to its node.
	SlotAttaching SlotState = "Attaching"
	// SlotActive is attached and its gateway is ready.
	SlotActive SlotState = "Active"
	// SlotStandby is attached with its gateway's data path up, in a pool
	// with state sync, while its own egress address stays on the slot that
	// took it over when its gateway died: it carries no traffic and takes
	// over the addresses of the next gateway of its subnet that dies.
	SlotStandby SlotState = "Standby"
	// SlotDraining is being moved off a node in a planned disruption.
	SlotDraining SlotState = "Draining"
	// SlotSpare is healthy and held back by maxGatewaysPerZone.
	SlotSpare SlotState = "Spare"
	// SlotQuarantined failed a safety check and is never used until fixed.
	SlotQuarantined SlotState = "Quarantined"
	// SlotUnschedulable has no eligible node in its zone.
	SlotUnschedulable SlotState = "Unschedulable"
	// SlotForeign is attached to an instance outside this cluster.
	SlotForeign SlotState = "Foreign"
)

// SlotStatus reports one slot.
type SlotStatus struct {
	// ID is the cloud identifier of the slot (on AWS, the ENI ID).
	ID string `json:"id"`
	// Zone is the availability zone of the slot.
	Zone string `json:"zone"`
	// PublicIP is the public IPv4 address traffic leaves from.
	// +optional
	PublicIP string `json:"publicIP,omitempty"`
	// MAC is the slot interface's hardware address. Every agent drops what
	// arrives in its node's own network namespace addressed to a slot's
	// MAC: a slot attached to the node sits there until its gateway moves
	// it into the gateway namespace, and must take nothing meanwhile.
	// +optional
	MAC string `json:"mac,omitempty"`
	// State of the slot.
	State SlotState `json:"state"`
	// Node the slot is attached or assigned to.
	// +optional
	Node string `json:"node,omitempty"`
	// Reason explains the state when it is not Active, in plain language.
	// +optional
	Reason string `json:"reason,omitempty"`
}

// ZoneStatus summarizes one zone.
type ZoneStatus struct {
	// Zone name.
	Zone string `json:"zone"`
	// Slots discovered in the zone.
	Slots int32 `json:"slots"`
	// ReadyGateways serving traffic in the zone.
	ReadyGateways int32 `json:"readyGateways"`
	// StandbyGateways standing by in the zone (slot state Standby): they
	// carry no traffic and take over a gateway that dies, so they count
	// towards the zone's redundancy.
	StandbyGateways int32 `json:"standbyGateways,omitempty"`
}

// Condition types on EgressPool.
const (
	ConditionReady              = "Ready"
	ConditionDegraded           = "Degraded"
	ConditionCrossZoneEgress    = "CrossZoneEgress"
	ConditionSlotsQuarantined   = "SlotsQuarantined"
	ConditionSlotsUnschedulable = "SlotsUnschedulable"
	ConditionForeignSlots       = "ForeignSlots"
	// ConditionCloudAccess is false, with the failing call and the identity in
	// use, while the controller cannot read the cloud.
	ConditionCloudAccess = "CloudAccess"
	// ConditionUntargetedSlots is true, naming them, while slots of a
	// GatewayLoadBalancer pool cannot take the load balancer's traffic: no
	// natterjack.io/target-ip tag, or a target address on no slot of the
	// pool. Set on GatewayLoadBalancer pools only.
	ConditionUntargetedSlots = "UntargetedSlots"
	// ConditionTargetGroupShared is true while an older pool names the same
	// target group: this pool is then refused, nothing of it is registered,
	// and its gateways take no load balancer traffic. Set on
	// GatewayLoadBalancer pools only.
	ConditionTargetGroupShared = "TargetGroupShared"
	// ConditionRouteTablesUntagged is true, naming them, while route tables
	// send traffic to the pool's slots without TagRoutes or TagRoutesNAT64
	// for this cluster: their routes never move off a gateway that stops,
	// and wait for its slot to move instead.
	ConditionRouteTablesUntagged = "RouteTablesUntagged"
	// ConditionTargetGroupMissing is true while the pool's target group
	// does not exist or cannot carry it (not IP targets over GENEVE): its
	// gateways then take no load balancer traffic. Set on
	// GatewayLoadBalancer pools only.
	ConditionTargetGroupMissing = "TargetGroupMissing"
	// ConditionEgressAddressMissing is true, naming them, while slots of a
	// pool with stateSync Enabled have no egress address the controller can
	// use: no natterjack.io/egress-ip or natterjack.io/egress-eip tag, an
	// Elastic IP that is not found, or an egress address on no slot of the
	// pool. Such a slot's gateway translates to its primary address, and its
	// flows do not survive its death. Set on such pools only.
	ConditionEgressAddressMissing = "EgressAddressMissing"
)

// EgressPoolStatus is the observed state of an EgressPool.
type EgressPoolStatus struct {
	// ObservedGeneration is the generation the status reflects.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// PublicIPs are the addresses traffic from this pool can leave from, for
	// partner allowlists. It includes spares and quarantined slots that have
	// an address, because they can become active.
	// +optional
	// +listType=set
	PublicIPs []string `json:"publicIPs,omitempty"`
	// Zones summarizes each zone.
	// +optional
	// +listType=map
	// +listMapKey=zone
	Zones []ZoneStatus `json:"zones,omitempty"`
	// Slots lists every discovered slot.
	// +optional
	// +listType=map
	// +listMapKey=id
	Slots []SlotStatus `json:"slots,omitempty"`
	// Conditions: Ready, Degraded, CrossZoneEgress, SlotsQuarantined,
	// SlotsUnschedulable, ForeignSlots, CloudAccess, RouteTablesUntagged,
	// for a GatewayLoadBalancer pool UntargetedSlots, TargetGroupShared and
	// TargetGroupMissing, and for a pool with stateSync Enabled
	// EgressAddressMissing.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EgressPool is a set of egress slots and the gateways that use them.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=ep,categories=natterjack
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Public IPs",type=string,JSONPath=`.status.publicIPs`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type EgressPool struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Spec EgressPoolSpec `json:"spec,omitempty"`
	// +optional
	Status EgressPoolStatus `json:"status,omitempty"`
}

// EgressPoolList is a list of EgressPool.
//
// +kubebuilder:object:root=true
type EgressPoolList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EgressPool `json:"items"`
}
