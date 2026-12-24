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

// Package cloud is the boundary between the controller and a cloud API. The
// controller discovers slots and moves what already exists: their
// attachment, the routes that target them and, behind a Gateway Load
// Balancer, their target addresses and target registration. It never
// creates or deletes cloud resources, or edits tags.
package cloud

import (
	"context"
	"errors"
	"time"
)

// Slot is one egress slot as the cloud reports it.
type Slot struct {
	// ID is the cloud identifier (on AWS, the ENI ID).
	ID string
	// Zone is the availability zone.
	Zone string
	// PublicIP traffic leaves from. Empty if none is associated.
	PublicIP string
	// PrivateIP of the slot inside the VPC.
	PrivateIP string
	// MAC address, used by the agent to find the interface once attached.
	MAC string
	// SubnetID the slot lives in.
	SubnetID string
	// SubnetCIDR of that subnet. The agent addresses the slot with it and
	// routes through the subnet's router.
	SubnetCIDR string
	// Instance the slot is attached to; empty when unattached.
	Instance string
	// InstanceInCluster reports whether Instance belongs to this cluster.
	InstanceInCluster bool
	// Detaching reports that a detach from Instance is under way: the
	// cloud has not let the slot go yet. Its gateway is already told to
	// stop, so it serves nothing.
	Detaching bool
	// RoutedSources are the only IPv4 sources a route table may send through
	// the slot: on AWS, its VPC's IPv4 blocks, sorted.
	RoutedSources []string
	// RoutedSources6 are the IPv6 ones (NAT64): on AWS, its VPC's IPv6
	// blocks, sorted.
	RoutedSources6 []string
	// Router6 is the subnet router's IPv6 address, where replies to routed
	// IPv6 sources go (NAT64). Empty where the cloud has none.
	Router6 string
	// RouteTarget is true when a route table sends traffic to this slot, so
	// node traffic depends on it before agents steer anything.
	RouteTarget bool
	// Routes are the routes that target this slot, in route tables this
	// cluster may repoint (tagged natterjack.io/routes=<cluster>). The
	// controller moves them to another slot when this one's gateway is
	// down.
	Routes []Route
	// TargetIP is the slot's own Gateway Load Balancer target address: a
	// secondary private IP created with the slot and named in its
	// natterjack.io/target-ip tag. Empty when the slot has none.
	TargetIP string
	// SecondaryIPs are the secondary private IPv4 addresses on the slot
	// interface now: its own target and egress addresses, and any moved here
	// from a slot whose gateway died.
	SecondaryIPs []string
	// EgressIP is the slot's egress address: a secondary private IP created
	// with it and named in its natterjack.io/egress-ip tag, which carries
	// its Elastic IP and may float to another slot of the subnet. Empty for
	// a slot without one, whose Elastic IP is on its primary address.
	EgressIP string
	// EgressAllocationID is the allocation ID of the slot's Elastic IP,
	// named in its natterjack.io/egress-eip tag. The controller associates
	// it with EgressIP wherever that address is.
	EgressAllocationID string
	// EgressAssociation is where that Elastic IP is associated now; zero
	// when it is not associated, or the slot has no egress address.
	EgressAssociation Association
	// EgressUnknown, when set, says why the slot's Elastic IP could not be
	// read this pass (DescribeAddresses failed): EgressAssociation and
	// PublicIP are not known, and the controller leaves the association
	// as it is unless the address itself moves.
	EgressUnknown string
	// EgressDenied is set with EgressUnknown when the read was refused for
	// lack of permission: the controller's role is missing its state sync
	// policy, a configuration fault reported on its readiness, not a
	// transient one.
	EgressDenied bool
	// UntaggedRoutes are the routes that target this slot in route tables
	// not tagged for this cluster. They never move: their traffic waits for
	// the slot itself to move. Zone is not set.
	UntaggedRoutes []Route
	// Tags on the slot, used to match it to a pool.
	Tags map[string]string
	// UntrackedGroup is the untracked security group the controller adds
	// to this slot: of this cluster's untracked groups in the slot's VPC
	// (tagged natterjack.io/cluster and natterjack.io/untracked=true, of
	// exactly the untracked shape: all traffic in from everywhere, and
	// out; see the EC2 user guide, "Untracked connections"), the one
	// tagged natterjack.io/subnet with the slot's subnet, or else the
	// lowest ID; "" when there is none. EC2 then does not track the
	// connections of an interface it is on, which a state sync takeover
	// needs: a tracked interface drops the replies of a TCP connection it
	// did not see start. The controller adds it to a state sync slot only
	// while the slot's gateway holds the interface, and takes every one of
	// the cluster's untracked groups off otherwise (cloud.Untracker).
	UntrackedGroup string
	// UntrackedOn are the cluster's untracked groups on the slot now (any
	// of them, not only UntrackedGroup), Untracked whether there is one,
	// and Groups all of the slot's security groups.
	UntrackedOn []string
	Untracked   bool
	Groups      []string
	// FixedPublic reports whether the slot has a public address that no
	// egress move takes off it: a public IPv4 address on its primary
	// private address, or any IPv6 address or prefix. A slot without one,
	// once its secondary addresses have moved away, has no address the
	// internet can reach.
	FixedPublic bool
	// ForeignGroups are the slot's security groups not tagged
	// natterjack.io/cluster with this cluster's name. The controller may
	// write a slot's groups only when every one is tagged (its IAM policy),
	// so with one of them it cannot add or remove the untracked group.
	ForeignGroups []string
	// Problems are failed safety checks, in plain language. A slot with any
	// problem is quarantined and never attached.
	Problems []string
}

// Association is an Elastic IP's association: the interface and private IP
// it is associated with.
type Association struct {
	Slot      string
	PrivateIP string
}

// Route is one route-table entry whose target is a slot.
type Route struct {
	// Table is the route table's ID.
	Table string
	// Destination is the route's IPv4 or IPv6 CIDR.
	Destination string
	// Zone is the zone of every subnet the table serves, its home: the
	// controller keeps the route on a slot there whenever one serves.
	// Empty when the table serves subnets in several zones, or none
	// explicitly.
	Zone string
}

// Usable reports whether the slot passed every safety check.
func (s Slot) Usable() bool { return len(s.Problems) == 0 }

// Instance is a node's machine as the cloud reports it.
type Instance struct {
	ID   string
	Zone string
}

// Stray is a slot tagged for egress whose cluster tag names another cluster
// or is missing. It is never touched; it is reported so a typo is visible.
type Stray struct {
	ID      string
	Zone    string
	Cluster string
}

// Discovery selects slots.
type Discovery struct {
	// ClusterName must match the slot's cluster tag.
	ClusterName string
	// ExtraTags must all match.
	ExtraTags map[string]string
}

// Provider is implemented once per cloud.
type Provider interface {
	// Slots returns every slot matching d, with safety checks evaluated.
	Slots(ctx context.Context, d Discovery) ([]Slot, error)
	// InstanceForProviderID maps a Kubernetes node's spec.providerID to its instance.
	InstanceForProviderID(providerID string) (Instance, error)
	// Attach attaches the slot to the instance. Attaching a slot to the
	// instance it is already attached to succeeds without change.
	Attach(ctx context.Context, slotID, instanceID string) error
	// Detach detaches the slot from whatever it is attached to and waits,
	// briefly, until it is free: ErrDetaching when it is not free yet, the
	// detach going on (a later Detach waits for it again without detaching
	// twice). Detaching an unattached slot succeeds without change. Force
	// is for an instance that no longer responds.
	Detach(ctx context.Context, slotID string, force bool) error
	// Strays lists slots tagged for egress that belong to no cluster or to a
	// cluster other than clusterName.
	Strays(ctx context.Context, clusterName string) ([]Stray, error)
	// ReplaceRoute points the route to destination in table at slotID.
	ReplaceRoute(ctx context.Context, table, destination, slotID string) error
}

// LoadBalancer is implemented by providers that support the
// GatewayLoadBalancer route mode.
type LoadBalancer interface {
	// LoadBalancerState reads a target group: its registered targets and
	// the load balancer's private addresses per zone.
	LoadBalancerState(ctx context.Context, targetGroupARN string) (LoadBalancerState, error)
	// RegisterTargets and DeregisterTargets change the target group's IP
	// targets.
	RegisterTargets(ctx context.Context, targetGroupARN string, ips []string) error
	DeregisterTargets(ctx context.Context, targetGroupARN string, ips []string) error
	// MoveTargetIP moves a secondary private IP to slotID's interface,
	// from whichever interface of the subnet holds it.
	MoveTargetIP(ctx context.Context, ip, slotID string) error
}

// Untracker is implemented by providers whose slots can carry an
// untracked security group (Slot.UntrackedGroup).
type Untracker interface {
	// SetUntracked adds add to slotID's security groups and takes remove
	// off, in one change, leaving the others as they are.
	SetUntracked(ctx context.Context, slotID string, add, remove []string) error
}

// EgressMover is implemented by providers whose slots can have egress
// addresses (spec.stateSync).
type EgressMover interface {
	// MoveEgressIP moves a secondary private IP to slotID's interface, from
	// whichever interface of the subnet holds it. The Elastic IP
	// associated with it does not follow: AssociateEgressIP moves it.
	MoveEgressIP(ctx context.Context, ip, slotID string) error
	// AssignEgressIP assigns a secondary private IP that no slot holds to
	// slotID's interface. Unlike MoveEgressIP it never takes the address
	// from another interface: it fails when anything in the subnet uses it.
	AssignEgressIP(ctx context.Context, ip, slotID string) error
	// AssociateEgressIP associates the Elastic IP allocationID with ip on
	// slotID's interface, taking it from wherever it is associated.
	AssociateEgressIP(ctx context.Context, allocationID, ip, slotID string) error
}

// LoadBalancerState is a target group as the cloud reports it.
type LoadBalancerState struct {
	// Registered are the IP targets registered in the group now, with their
	// health state (initial, healthy, unhealthy, unhealthy.draining, unused,
	// draining, unavailable). A target ELBv2 reports as not registered
	// (unused, reason Target.NotRegistered) is left out. A draining one is
	// listed but on its way out: see TargetInService.
	Registered map[string]string
	// Sources are the private IPv4 addresses of the load balancer's own
	// network interfaces, by zone, each as a /32: the only outer sources of
	// its encapsulated traffic. A zone whose interface is not found has
	// none, and its gateways then take GENEVE from nobody.
	Sources map[string][]string
	// DeregistrationDelay is how long the load balancer keeps sending a
	// deregistered target the flows it already had.
	DeregistrationDelay time.Duration
}

// TargetInService reports whether a registered target in health state is
// not on its way out. ELBv2 lists a deregistered target as draining
// (unhealthy.draining for one that also failed its checks) until the
// deregistration delay ends; such a target needs RegisterTargets again
// before the load balancer gives it new flows. Every other state is a
// registered target, unused included: ELBv2 reports unused, with reason
// Target.NotInUse, for a registered target of a group no load balancer
// uses or in a zone it has not enabled, and such a target must still be
// deregistered when it goes.
func TargetInService(state string) bool {
	switch state {
	case "draining", "unhealthy.draining":
		return false
	}
	return true
}

var (
	// ErrAttachedElsewhere is returned by Attach when the slot is attached to
	// another instance. The caller must detach it first.
	ErrAttachedElsewhere = errors.New("slot is attached to another instance")
	// ErrDetaching is returned by Detach when the cloud has not let the
	// interface go within the provider's short wait: the detach goes on,
	// and a later Detach of the same slot waits for it again.
	ErrDetaching = errors.New("slot is still detaching")
	// ErrNotFound is returned when a slot or instance does not exist.
	ErrNotFound = errors.New("not found")
	// ErrNoFreeDeviceIndex is returned when the instance has no room for
	// another network interface.
	ErrNoFreeDeviceIndex = errors.New("instance has no free network interface slot")
	// ErrUnusableTargetGroup is returned by LoadBalancerState for a target
	// group that cannot carry a gateway pool (not IP targets over GENEVE).
	ErrUnusableTargetGroup = errors.New("target group cannot carry a gateway pool")
)
