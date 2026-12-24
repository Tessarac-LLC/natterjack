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

// Package aws implements cloud.Provider with Elastic Network Interfaces: a
// slot is a secondary ENI with an Elastic IP, moved between instances with
// AttachNetworkInterface and DetachNetworkInterface.
package aws

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// TagNoManage tells the VPC CNI to leave an ENI alone. Without it the CNI may
// assign pod IPs to the slot ENI.
const TagNoManage = "node.k8s.amazonaws.com/no_manage"

// EC2 is the subset of the EC2 API the provider uses. Every call is either a
// read or an attachment change, matching the shipped IAM policy.
type EC2 interface {
	DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error)
	DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error)
	ReplaceRoute(context.Context, *ec2.ReplaceRouteInput, ...func(*ec2.Options)) (*ec2.ReplaceRouteOutput, error)
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	AttachNetworkInterface(context.Context, *ec2.AttachNetworkInterfaceInput, ...func(*ec2.Options)) (*ec2.AttachNetworkInterfaceOutput, error)
	DetachNetworkInterface(context.Context, *ec2.DetachNetworkInterfaceInput, ...func(*ec2.Options)) (*ec2.DetachNetworkInterfaceOutput, error)
	// AssignPrivateIpAddresses moves a Gateway Load Balancer target address,
	// or an egress address, between slots (LoadBalancerPolicy and
	// StateSyncPolicy grant it).
	AssignPrivateIpAddresses(context.Context, *ec2.AssignPrivateIpAddressesInput, ...func(*ec2.Options)) (*ec2.AssignPrivateIpAddressesOutput, error)
	// DescribeAddresses and AssociateAddress read and move the Elastic IPs
	// of slots with an egress address (StateSyncPolicy grants them).
	DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
	AssociateAddress(context.Context, *ec2.AssociateAddressInput, ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error)
	// ModifyNetworkInterfaceAttribute adds a state sync slot's untracked
	// security group while its gateway holds it, and takes it off
	// otherwise (StateSyncPolicy grants it, on this cluster's egress ENIs
	// and security groups only).
	ModifyNetworkInterfaceAttribute(context.Context, *ec2.ModifyNetworkInterfaceAttributeInput, ...func(*ec2.Options)) (*ec2.ModifyNetworkInterfaceAttributeOutput, error)
}

// Provider is the AWS cloud.Provider.
type Provider struct {
	ec2 EC2
	// clusterName identifies this cluster's instances by their EKS or
	// Kubernetes cluster tag.
	clusterName string
	// pollInterval is how often a detach is read back, and detachWait how
	// long one Detach waits for it to finish: a pass of the controller
	// must not stall on one (a terminating instance's slot can take 20 s).
	pollInterval time.Duration
	detachWait   time.Duration
	// elb serves GatewayLoadBalancer pools; nil without one.
	elb ELBv2
}

// New returns a provider for the cluster.
func New(client EC2, clusterName string) *Provider {
	return &Provider{ec2: client, clusterName: clusterName, pollInterval: 500 * time.Millisecond, detachWait: time.Second}
}

var _ cloud.Provider = (*Provider)(nil)

// Slots implements cloud.Provider.
func (p *Provider) Slots(ctx context.Context, d cloud.Discovery) ([]cloud.Slot, error) {
	if d.ClusterName == "" {
		return nil, errors.New("discovery needs a cluster name")
	}
	filters := []types.Filter{
		{Name: aws.String("tag:" + v1.TagEgress), Values: []string{"true"}},
		{Name: aws.String("tag:" + v1.TagCluster), Values: []string{d.ClusterName}},
	}
	keys := make([]string, 0, len(d.ExtraTags))
	for k := range d.ExtraTags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		filters = append(filters, types.Filter{Name: aws.String("tag:" + k), Values: []string{d.ExtraTags[k]}})
	}

	var enis []types.NetworkInterface
	pager := ec2.NewDescribeNetworkInterfacesPaginator(p.ec2, &ec2.DescribeNetworkInterfacesInput{Filters: filters})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("describe network interfaces: %w", err)
		}
		enis = append(enis, page.NetworkInterfaces...)
	}
	if len(enis) == 0 {
		return nil, nil
	}

	ins, err := p.inboundRules(ctx, enis)
	if err != nil {
		return nil, err
	}
	untracked, err := p.untrackedGroups(ctx, d.ClusterName)
	if err != nil {
		return nil, err
	}
	ins.untracked = map[string]bool{}
	for _, g := range untracked {
		ins.untracked[g.id] = true
	}
	igw, routeTargets, managed, untagged, err := p.routes(ctx, enis, d.ClusterName)
	if err != nil {
		return nil, err
	}
	inCluster, err := p.clusterInstances(ctx, enis)
	if err != nil {
		return nil, err
	}
	cidrs, err := p.subnetCIDRs(ctx, enis)
	if err != nil {
		return nil, err
	}
	// The Elastic IPs matter only to slots with egress tags: failing to
	// read them must not stop discovery of every slot, nor quarantine the
	// slots that have them. Those are marked unknown instead (egressUnknown).
	eips, eipErr := p.egressEIPs(ctx, enis)

	slots := make([]cloud.Slot, 0, len(enis))
	for i := range enis {
		e := &enis[i]
		s := cloud.Slot{
			ID:             aws.ToString(e.NetworkInterfaceId),
			Zone:           aws.ToString(e.AvailabilityZone),
			PrivateIP:      aws.ToString(e.PrivateIpAddress),
			MAC:            aws.ToString(e.MacAddress),
			SubnetID:       aws.ToString(e.SubnetId),
			SubnetCIDR:     cidrs[aws.ToString(e.SubnetId)],
			RouteTarget:    routeTargets[aws.ToString(e.NetworkInterfaceId)],
			Routes:         managed[aws.ToString(e.NetworkInterfaceId)],
			UntaggedRoutes: untagged[aws.ToString(e.NetworkInterfaceId)],
			RoutedSources:  ins.routedSources(e, false),
			RoutedSources6: ins.routedSources(e, true),
			Router6:        Router6,
			Tags:           make(map[string]string, len(e.TagSet)),
		}
		for _, t := range e.TagSet {
			s.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
		}
		if e.Association != nil {
			s.PublicIP = aws.ToString(e.Association.PublicIp)
		}
		s.FixedPublic = s.PublicIP != "" || len(e.Ipv6Addresses) > 0 || len(e.Ipv6Prefixes) > 0
		s.TargetIP = s.Tags[v1.TagTargetIP]
		for _, a := range e.PrivateIpAddresses {
			if !aws.ToBool(a.Primary) && aws.ToString(a.PrivateIpAddress) != "" {
				s.SecondaryIPs = append(s.SecondaryIPs, aws.ToString(a.PrivateIpAddress))
			}
		}
		if e.Attachment != nil && e.Attachment.Status != types.AttachmentStatusDetached {
			s.Instance = aws.ToString(e.Attachment.InstanceId)
			s.InstanceInCluster = inCluster[s.Instance]
			s.Detaching = e.Attachment.Status == types.AttachmentStatusDetaching
		}
		egress := egressProblems(&s, eips, eipErr)
		s.Problems = append(problems(e, ins, igw, cidrs, s.EgressIP != ""), egress...)
		s.UntrackedGroup = pickUntracked(untracked, aws.ToString(e.VpcId), aws.ToString(e.SubnetId))
		for _, g := range e.Groups {
			id := aws.ToString(g.GroupId)
			s.Groups = append(s.Groups, id)
			if ins.untracked[id] {
				s.UntrackedOn = append(s.UntrackedOn, id)
			}
			if ins.cluster[id] != d.ClusterName {
				s.ForeignGroups = append(s.ForeignGroups, id)
			}
		}
		s.Untracked = len(s.UntrackedOn) > 0
		slots = append(slots, s)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i].ID < slots[j].ID })
	return slots, nil
}

// Router6 is the IPv6 address every VPC router answers on in every subnet:
// a static link-local address (the VPC user guide's subnet sizing page
// lists it with the subnet's ::1 and an EUI-64 link-local address).
const Router6 = "fe80:ec2::1"

// problems returns every failed safety check for an ENI (design section 7.4).
func problems(e *types.NetworkInterface, ins groupRules, igw map[string]bool, cidrs map[string]string, egress bool) []string {
	var out []string
	if e.InterfaceType != "" && e.InterfaceType != types.NetworkInterfaceTypeInterface {
		out = append(out, fmt.Sprintf("interface type is %q; only a plain ENI can be a slot", e.InterfaceType))
	}
	if aws.ToBool(e.RequesterManaged) {
		out = append(out, "the ENI is managed by an AWS service")
	}
	// A slot with an egress address has its Elastic IP there, wherever the
	// address is: egressProblems checks it.
	if !egress && (e.Association == nil || aws.ToString(e.Association.PublicIp) == "") {
		out = append(out, "no Elastic IP is associated with the ENI")
	}
	if e.SourceDestCheck == nil || *e.SourceDestCheck {
		out = append(out, "source/destination check is enabled; it must be disabled for a gateway")
	}
	if !hasTag(e.TagSet, TagNoManage, "true") {
		out = append(out, fmt.Sprintf("tag %s=true is missing, so the VPC CNI could use the ENI for pods", TagNoManage))
	}
	if len(e.Groups) == 0 {
		out = append(out, "the ENI has no security group")
	}
	for _, g := range e.Groups {
		id := aws.ToString(g.GroupId)
		// A group of exactly the untracked shape is the one exception: a
		// state sync slot needs it (cloud.Slot.Untracked), and the
		// controller refuses it on any other slot.
		if ins.wide[id] && !ins.untracked[id] {
			out = append(out, fmt.Sprintf("security group %s allows inbound traffic from outside the VPC; a slot's security groups may admit only the VPC's own IPv4 and IPv6 blocks, or, for a state sync slot, all traffic from everywhere and nothing else (untracked)", id))
		}
	}
	if cidrs[aws.ToString(e.SubnetId)] == "" {
		out = append(out, fmt.Sprintf("subnet %s has no IPv4 CIDR block", aws.ToString(e.SubnetId)))
	}
	if !igw[aws.ToString(e.SubnetId)] {
		out = append(out, fmt.Sprintf("subnet %s has no 0.0.0.0/0 route to an internet gateway", aws.ToString(e.SubnetId)))
	}
	return out
}

// egressEIP is a slot's Elastic IP as DescribeAddresses reports it.
type egressEIP struct {
	publicIP string
	assoc    cloud.Association
}

// egressEIPs reads the Elastic IPs the slots' natterjack.io/egress-eip tags
// name, by allocation ID. One that does not exist is missing from the map.
func (p *Provider) egressEIPs(ctx context.Context, enis []types.NetworkInterface) (map[string]egressEIP, error) {
	var ids []string
	for i := range enis {
		for _, t := range enis[i].TagSet {
			if aws.ToString(t.Key) == v1.TagEgressEIP && aws.ToString(t.Value) != "" {
				ids = append(ids, aws.ToString(t.Value))
			}
		}
	}
	out := map[string]egressEIP{}
	if ids = unique(ids); len(ids) == 0 {
		return out, nil
	}
	// By filter, not AllocationIds: an ID that does not exist is then left
	// out rather than failing the read of every slot.
	res, err := p.ec2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{
		Filters: []types.Filter{{Name: aws.String("allocation-id"), Values: ids}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe addresses (slots with natterjack.io/egress-eip need the controller's state sync policy: Terraform state_sync, CloudFormation StateSync): %w", err)
	}
	for _, a := range res.Addresses {
		out[aws.ToString(a.AllocationId)] = egressEIP{
			publicIP: aws.ToString(a.PublicIp),
			assoc:    cloud.Association{Slot: aws.ToString(a.NetworkInterfaceId), PrivateIP: aws.ToString(a.PrivateIpAddress)},
		}
	}
	return out, nil
}

// egressProblems fills in s's egress address and Elastic IP from its tags
// and returns what keeps them from being used. A slot whose egress tags
// are wrong is quarantined: its gateway could translate to no public
// address of its own. When the Elastic IPs could not be read (eipErr), a
// slot with good tags is not quarantined: its Elastic IP is unknown this
// pass (cloud.Slot.EgressUnknown).
func egressProblems(s *cloud.Slot, eips map[string]egressEIP, eipErr error) []string {
	ip, hasIP := s.Tags[v1.TagEgressIP]
	alloc, hasAlloc := s.Tags[v1.TagEgressEIP]
	if !hasIP && !hasAlloc {
		return nil
	}
	if !hasIP || !hasAlloc {
		return []string{fmt.Sprintf("a slot with an egress address needs both the %s and %s tags", v1.TagEgressIP, v1.TagEgressEIP)}
	}
	a, err := netip.ParseAddr(ip)
	subnet, serr := netip.ParsePrefix(s.SubnetCIDR)
	if err != nil || serr != nil || !a.Is4() || !subnet.Contains(a) || a.String() == s.PrivateIP || a == subnet.Masked().Addr() {
		return []string{fmt.Sprintf("tag %s=%q is not a secondary IPv4 address in the slot's subnet %s", v1.TagEgressIP, ip, s.SubnetCIDR)}
	}
	s.EgressIP = a.String()
	s.EgressAllocationID = alloc
	if eipErr != nil {
		s.EgressUnknown = eipErr.Error()
		s.EgressDenied = denied(eipErr)
		return nil
	}
	eip, ok := eips[alloc]
	if !ok || eip.publicIP == "" {
		return []string{fmt.Sprintf("Elastic IP %s, named in tag %s, does not exist", alloc, v1.TagEgressEIP)}
	}
	s.PublicIP = eip.publicIP
	s.EgressAssociation = eip.assoc
	return nil
}

// denied reports whether err is EC2 refusing a call for lack of permission.
func denied(err error) bool {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return false
	}
	switch api.ErrorCode() {
	case "UnauthorizedOperation", "AccessDenied", "AccessDeniedException":
		return true
	}
	return false
}

func hasTag(tags []types.Tag, key, value string) bool {
	return slices.ContainsFunc(tags, func(t types.Tag) bool {
		return aws.ToString(t.Key) == key && aws.ToString(t.Value) == value
	})
}

// groupRules describes the slots' security groups' inbound rules.
type groupRules struct {
	// wide reports, per group, whether it admits anything but its VPC's
	// own IPv4 blocks (a group that cannot be read counts as wide).
	wide map[string]bool
	// ruled holds the groups with any inbound rule.
	ruled map[string]bool
	// untracked holds this cluster's untracked groups (untrackedGroups),
	// the only groups admitting traffic from outside the VPC that a slot
	// may carry.
	untracked map[string]bool
	// blocks are the IPv4 blocks of the ruled groups' VPCs.
	blocks map[string][]netip.Prefix
	// cluster is each group's natterjack.io/cluster tag.
	cluster map[string]string
}

// routedSources are the sources of one family a route table may send
// through e: its VPC's blocks when one of its groups admits them, and none
// otherwise, since nothing routed can then reach it.
func (in groupRules) routedSources(e *types.NetworkInterface, v6 bool) []string {
	for _, g := range e.Groups {
		if in.ruled[aws.ToString(g.GroupId)] {
			var family []netip.Prefix
			for _, b := range in.blocks[aws.ToString(e.VpcId)] {
				if b.Addr().Is6() == v6 {
					family = append(family, b)
				}
			}
			return prefixStrings(family)
		}
	}
	return nil
}

// inboundRules reads the slots' security groups. A bootstrap route sends the
// VPC's traffic through a slot, and the VPC applies the slot's groups to it,
// so a rule admitting the VPC is needed; anything wider would expose the
// gateway.
func (p *Provider) inboundRules(ctx context.Context, enis []types.NetworkInterface) (groupRules, error) {
	var ids []string
	for i := range enis {
		for _, g := range enis[i].Groups {
			ids = append(ids, aws.ToString(g.GroupId))
		}
	}
	ids = unique(ids)
	out := map[string]bool{}
	in := groupRules{wide: out, ruled: map[string]bool{}, cluster: map[string]string{}}
	if len(ids) == 0 {
		return in, nil
	}
	var withRules []types.SecurityGroup
	pager := ec2.NewDescribeSecurityGroupsPaginator(p.ec2, &ec2.DescribeSecurityGroupsInput{GroupIds: ids})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return in, fmt.Errorf("describe security groups: %w", err)
		}
		for _, g := range page.SecurityGroups {
			out[aws.ToString(g.GroupId)] = false
			for _, t := range g.Tags {
				if aws.ToString(t.Key) == v1.TagCluster {
					in.cluster[aws.ToString(g.GroupId)] = aws.ToString(t.Value)
				}
			}
			if len(g.IpPermissions) > 0 {
				withRules = append(withRules, g)
				in.ruled[aws.ToString(g.GroupId)] = true
			}
		}
	}
	for _, id := range ids {
		if _, ok := out[id]; !ok {
			// A group we cannot see is treated as unsafe.
			out[id] = true
		}
	}
	if len(withRules) == 0 {
		return in, nil
	}
	var vpcIDs []string
	for _, g := range withRules {
		vpcIDs = append(vpcIDs, aws.ToString(g.VpcId))
	}
	blocks, err := p.vpcBlocks(ctx, vpcIDs)
	if err != nil {
		return in, err
	}
	in.blocks = blocks
	for _, g := range withRules {
		out[aws.ToString(g.GroupId)] = !withinVPC(g.IpPermissions, blocks[aws.ToString(g.VpcId)])
	}
	return in, nil
}

// vpcBlocks returns each VPC's associated IPv4 and IPv6 blocks.
func (p *Provider) vpcBlocks(ctx context.Context, ids []string) (map[string][]netip.Prefix, error) {
	vpcs := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == "" })
	out := map[string][]netip.Prefix{}
	if vpcs = unique(vpcs); len(vpcs) == 0 {
		return out, nil
	}
	pager := ec2.NewDescribeVpcsPaginator(p.ec2, &ec2.DescribeVpcsInput{VpcIds: vpcs})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("describe vpcs: %w", err)
		}
		for _, v := range page.Vpcs {
			for _, a := range v.CidrBlockAssociationSet {
				if a.CidrBlockState == nil || a.CidrBlockState.State != types.VpcCidrBlockStateCodeAssociated {
					continue
				}
				if b, err := netip.ParsePrefix(aws.ToString(a.CidrBlock)); err == nil {
					out[aws.ToString(v.VpcId)] = append(out[aws.ToString(v.VpcId)], b.Masked())
				}
			}
			// NAT64 flows a route table sends through a slot come from the
			// VPC's IPv6 blocks.
			for _, a := range v.Ipv6CidrBlockAssociationSet {
				if a.Ipv6CidrBlockState == nil || a.Ipv6CidrBlockState.State != types.VpcCidrBlockStateCodeAssociated {
					continue
				}
				if b, err := netip.ParsePrefix(aws.ToString(a.Ipv6CidrBlock)); err == nil && b.Addr().Is6() {
					out[aws.ToString(v.VpcId)] = append(out[aws.ToString(v.VpcId)], b.Masked())
				}
			}
		}
	}
	return out, nil
}

// prefixStrings formats prefixes, sorted by address then length.
func prefixStrings(ps []netip.Prefix) []string {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return slices.Compact(out)
}

// untrackedGroup is one of the cluster's untracked groups: its ID, VPC and
// natterjack.io/subnet tag.
type untrackedGroup struct{ id, vpc, subnet string }

// untrackedGroups finds this cluster's untracked security groups: tagged
// natterjack.io/cluster and natterjack.io/untracked=true, and of exactly
// the untracked shape, sorted by ID. Every one is the cluster's, however
// many a VPC has (one per CloudFormation slots stack). A tagged group of
// another shape is not one.
func (p *Provider) untrackedGroups(ctx context.Context, cluster string) ([]untrackedGroup, error) {
	var out []untrackedGroup
	pager := ec2.NewDescribeSecurityGroupsPaginator(p.ec2, &ec2.DescribeSecurityGroupsInput{Filters: []types.Filter{
		{Name: aws.String("tag:" + v1.TagCluster), Values: []string{cluster}},
		{Name: aws.String("tag:" + v1.TagUntracked), Values: []string{"true"}},
	}})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("describe the untracked security groups: %w", err)
		}
		for _, g := range page.SecurityGroups {
			if !untrackedShape(g) {
				continue
			}
			u := untrackedGroup{id: aws.ToString(g.GroupId), vpc: aws.ToString(g.VpcId)}
			for _, t := range g.Tags {
				if aws.ToString(t.Key) == v1.TagSubnet {
					u.subnet = aws.ToString(t.Value)
				}
			}
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b untrackedGroup) int { return strings.Compare(a.id, b.id) })
	return out, nil
}

// pickUntracked is the untracked group a slot of subnet in vpc gets: the
// one tagged for its subnet, or else the lowest ID in its VPC.
func pickUntracked(gs []untrackedGroup, vpc, subnet string) string {
	pick := ""
	for _, g := range gs {
		if g.vpc != vpc {
			continue
		}
		if g.subnet != "" && g.subnet == subnet {
			return g.id
		}
		if pick == "" {
			pick = g.id
		}
	}
	return pick
}

// SetUntracked implements cloud.Untracker: it adds groups to the slot's
// security groups, or takes every one of them off, leaving the others as
// they are. It reads the groups and writes them whole (EC2 has no call
// that adds or removes one), so a change another writer makes in between
// is undone; only the controller's leader writes a slot's groups.
func (p *Provider) SetUntracked(ctx context.Context, slotID string, add, remove []string) error {
	res, err := p.ec2.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{NetworkInterfaceIds: []string{slotID}})
	if err != nil {
		return fmt.Errorf("describe %s: %w", slotID, err)
	}
	if len(res.NetworkInterfaces) != 1 {
		return fmt.Errorf("describe %s: %d interfaces", slotID, len(res.NetworkInterfaces))
	}
	var groups []string
	changed := false
	for _, g := range res.NetworkInterfaces[0].Groups {
		id := aws.ToString(g.GroupId)
		if slices.Contains(remove, id) {
			changed = true
			continue
		}
		groups = append(groups, id)
	}
	for _, g := range add {
		if !slices.Contains(groups, g) {
			groups, changed = append(groups, g), true
		}
	}
	if !changed {
		return nil
	}
	if len(groups) == 0 {
		return fmt.Errorf("taking %s off %s would leave it no security group", strings.Join(remove, ", "), slotID)
	}
	if _, err := p.ec2.ModifyNetworkInterfaceAttribute(ctx, &ec2.ModifyNetworkInterfaceAttributeInput{NetworkInterfaceId: aws.String(slotID), Groups: groups}); err != nil {
		return fmt.Errorf("set the security groups of %s: %w", slotID, err)
	}
	return nil
}

// untrackedShape reports whether a security group admits all traffic, of
// every protocol, from everywhere, and nothing narrower or else, and lets
// all traffic out everywhere: the shape that makes EC2 not track the
// connections of the interfaces it is on ("Untracked connections" in the
// EC2 user guide's security group connection tracking page). A state sync
// slot needs its flows untracked: a stand-in's interface never saw a
// taken-over TCP connection start, and a tracked one drops its replies.
// Its ingress is all protocols from 0.0.0.0/0, and from ::/0 or not; its
// egress includes all protocols to 0.0.0.0/0.
func untrackedShape(g types.SecurityGroup) bool {
	all := func(p types.IpPermission) bool {
		return aws.ToString(p.IpProtocol) == "-1" && len(p.PrefixListIds) == 0 && len(p.UserIdGroupPairs) == 0
	}
	v4 := false
	for _, p := range g.IpPermissions {
		if !all(p) {
			return false
		}
		for _, r := range p.IpRanges {
			if aws.ToString(r.CidrIp) != "0.0.0.0/0" {
				return false
			}
			v4 = true
		}
		for _, r := range p.Ipv6Ranges {
			if aws.ToString(r.CidrIpv6) != "::/0" {
				return false
			}
		}
	}
	out := false
	for _, p := range g.IpPermissionsEgress {
		if all(p) && slices.ContainsFunc(p.IpRanges, func(r types.IpRange) bool { return aws.ToString(r.CidrIp) == "0.0.0.0/0" }) {
			out = true
		}
	}
	return v4 && out
}

// withinVPC reports whether every inbound source is an IPv4 or IPv6 CIDR
// inside one of the VPC's blocks of its family. Prefix lists and group
// references never are.
func withinVPC(perms []types.IpPermission, blocks []netip.Prefix) bool {
	inside := func(cidr string) bool {
		src, err := netip.ParsePrefix(cidr)
		return err == nil && slices.ContainsFunc(blocks, func(b netip.Prefix) bool {
			return b.Addr().Is4() == src.Addr().Is4() && b.Bits() <= src.Bits() && b.Contains(src.Addr())
		})
	}
	for _, perm := range perms {
		if len(perm.IpRanges)+len(perm.Ipv6Ranges) == 0 || len(perm.PrefixListIds) > 0 || len(perm.UserIdGroupPairs) > 0 {
			return false
		}
		for _, r := range perm.IpRanges {
			if !inside(aws.ToString(r.CidrIp)) {
				return false
			}
		}
		for _, r := range perm.Ipv6Ranges {
			if !inside(aws.ToString(r.CidrIpv6)) {
				return false
			}
		}
	}
	return true
}

// routes reports which subnets route 0.0.0.0/0 to an internet gateway,
// which ENIs are the target of any route, the routes to each ENI in the
// tables cluster may repoint, and those in the tables it may not.
func (p *Provider) routes(ctx context.Context, enis []types.NetworkInterface, cluster string) (igw, targets map[string]bool, managed, untagged map[string][]cloud.Route, err error) {
	var vpcs []string
	for i := range enis {
		vpcs = append(vpcs, aws.ToString(enis[i].VpcId))
	}
	vpcs = unique(vpcs)
	var tables []types.RouteTable
	pager := ec2.NewDescribeRouteTablesPaginator(p.ec2, &ec2.DescribeRouteTablesInput{
		Filters: []types.Filter{{Name: aws.String("vpc-id"), Values: vpcs}},
	})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("describe route tables: %w", err)
		}
		tables = append(tables, page.RouteTables...)
	}

	explicit := map[string]*types.RouteTable{}  // subnet -> table
	mainTable := map[string]*types.RouteTable{} // vpc -> main table
	targets = map[string]bool{}
	managed = map[string][]cloud.Route{}
	untagged = map[string][]cloud.Route{}
	served := map[string][]string{} // managed table -> subnets it serves
	for i := range tables {
		t := &tables[i]
		ours := slices.ContainsFunc(t.Tags, func(tag types.Tag) bool {
			k := aws.ToString(tag.Key)
			return (k == v1.TagRoutes || k == v1.TagRoutesNAT64) && aws.ToString(tag.Value) == cluster
		})
		for _, a := range t.Associations {
			if aws.ToBool(a.Main) {
				mainTable[aws.ToString(t.VpcId)] = t
			} else if a.SubnetId != nil {
				explicit[aws.ToString(a.SubnetId)] = t
			}
		}
		// A route to a detached slot is a blackhole, and counts all the
		// same: the nodes behind it are waiting for that slot.
		for _, r := range t.Routes {
			if r.NetworkInterfaceId == nil {
				continue
			}
			eni := aws.ToString(r.NetworkInterfaceId)
			targets[eni] = true
			dest := aws.ToString(r.DestinationCidrBlock)
			if dest == "" {
				dest = aws.ToString(r.DestinationIpv6CidrBlock)
			}
			if !ours && dest != "" {
				untagged[eni] = append(untagged[eni], cloud.Route{Table: aws.ToString(t.RouteTableId), Destination: dest})
			}
			if ours && dest != "" {
				managed[eni] = append(managed[eni], cloud.Route{Table: aws.ToString(t.RouteTableId), Destination: dest})
				for _, a := range t.Associations {
					if a.SubnetId != nil {
						served[aws.ToString(t.RouteTableId)] = append(served[aws.ToString(t.RouteTableId)], aws.ToString(a.SubnetId))
					}
				}
			}
		}
	}

	igw = map[string]bool{}
	for i := range enis {
		subnet := aws.ToString(enis[i].SubnetId)
		t := explicit[subnet]
		if t == nil {
			t = mainTable[aws.ToString(enis[i].VpcId)]
		}
		igw[subnet] = t != nil && defaultRouteToIGW(t)
	}
	if err := p.homeZones(ctx, managed, served); err != nil {
		return nil, nil, nil, nil, err
	}
	return igw, targets, managed, untagged, nil
}

// homeZones sets each managed route's zone: the one zone of every subnet its
// table serves.
func (p *Provider) homeZones(ctx context.Context, managed map[string][]cloud.Route, served map[string][]string) error {
	var ids []string
	for _, subnets := range served {
		ids = append(ids, subnets...)
	}
	if len(ids) == 0 {
		return nil
	}
	zoneOf := map[string]string{}
	pager := ec2.NewDescribeSubnetsPaginator(p.ec2, &ec2.DescribeSubnetsInput{SubnetIds: unique(ids)})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe subnets of route tables: %w", err)
		}
		for _, sn := range page.Subnets {
			zoneOf[aws.ToString(sn.SubnetId)] = aws.ToString(sn.AvailabilityZone)
		}
	}
	tableZone := map[string]string{}
	for table, subnets := range served {
		zones := map[string]bool{}
		for _, sn := range subnets {
			zones[zoneOf[sn]] = true
		}
		if len(zones) == 1 && !zones[""] {
			for z := range zones {
				tableZone[table] = z
			}
		}
	}
	for eni, routes := range managed {
		for i := range routes {
			routes[i].Zone = tableZone[routes[i].Table]
		}
		managed[eni] = routes
	}
	return nil
}

// ReplaceRoute implements cloud.Provider.
func (p *Provider) ReplaceRoute(ctx context.Context, table, destination, slotID string) error {
	in := &ec2.ReplaceRouteInput{RouteTableId: aws.String(table), NetworkInterfaceId: aws.String(slotID)}
	if strings.Contains(destination, ":") {
		in.DestinationIpv6CidrBlock = aws.String(destination)
	} else {
		in.DestinationCidrBlock = aws.String(destination)
	}
	if _, err := p.ec2.ReplaceRoute(ctx, in); err != nil {
		return fmt.Errorf("replace route %s in %s: %w", destination, table, err)
	}
	return nil
}

func defaultRouteToIGW(t *types.RouteTable) bool {
	return slices.ContainsFunc(t.Routes, func(r types.Route) bool {
		return aws.ToString(r.DestinationCidrBlock) == "0.0.0.0/0" &&
			strings.HasPrefix(aws.ToString(r.GatewayId), "igw-") &&
			r.State != types.RouteStateBlackhole
	})
}

// clusterInstances reports, per attached instance, whether it belongs to this cluster.
func (p *Provider) clusterInstances(ctx context.Context, enis []types.NetworkInterface) (map[string]bool, error) {
	var ids []string
	for i := range enis {
		if a := enis[i].Attachment; a != nil && a.InstanceId != nil {
			ids = append(ids, aws.ToString(a.InstanceId))
		}
	}
	ids = unique(ids)
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	pager := ec2.NewDescribeInstancesPaginator(p.ec2, &ec2.DescribeInstancesInput{InstanceIds: ids})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isNotFound(err) {
				// Terminated instances drop out of DescribeInstances; their
				// ENIs are reported as attached elsewhere until AWS detaches them.
				return out, nil
			}
			return nil, fmt.Errorf("describe instances: %w", err)
		}
		for _, r := range page.Reservations {
			for _, in := range r.Instances {
				out[aws.ToString(in.InstanceId)] = p.inCluster(in.Tags)
			}
		}
	}
	return out, nil
}

// inCluster recognizes EKS nodes by the tag EKS adds to every node instance,
// and other Kubernetes nodes by the cloud-provider cluster tag.
func (p *Provider) inCluster(tags []types.Tag) bool {
	for _, t := range tags {
		k, v := aws.ToString(t.Key), aws.ToString(t.Value)
		if k == "aws:eks:cluster-name" && v == p.clusterName {
			return true
		}
		if k == "kubernetes.io/cluster/"+p.clusterName && (v == "owned" || v == "shared") {
			return true
		}
	}
	return false
}

// providerID is aws:///<zone>/<instance-id>.
var providerID = regexp.MustCompile(`^aws:///([a-z0-9-]+)/(i-[0-9a-f]+)$`)

// Strays implements cloud.Provider.
func (p *Provider) Strays(ctx context.Context, clusterName string) ([]cloud.Stray, error) {
	var out []cloud.Stray
	pager := ec2.NewDescribeNetworkInterfacesPaginator(p.ec2, &ec2.DescribeNetworkInterfacesInput{
		Filters: []types.Filter{{Name: aws.String("tag:" + v1.TagEgress), Values: []string{"true"}}},
	})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("describe network interfaces: %w", err)
		}
		for i := range page.NetworkInterfaces {
			e := &page.NetworkInterfaces[i]
			cluster := ""
			for _, t := range e.TagSet {
				if aws.ToString(t.Key) == v1.TagCluster {
					cluster = aws.ToString(t.Value)
				}
			}
			if cluster != clusterName {
				out = append(out, cloud.Stray{ID: aws.ToString(e.NetworkInterfaceId), Zone: aws.ToString(e.AvailabilityZone), Cluster: cluster})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// InstanceForProviderID implements cloud.Provider.
func (p *Provider) InstanceForProviderID(id string) (cloud.Instance, error) {
	m := providerID.FindStringSubmatch(id)
	if m == nil {
		return cloud.Instance{}, fmt.Errorf("provider ID %q is not an AWS instance", id)
	}
	return cloud.Instance{Zone: m[1], ID: m[2]}, nil
}

// Attach implements cloud.Provider.
func (p *Provider) Attach(ctx context.Context, slotID, instanceID string) error {
	eni, err := p.eni(ctx, slotID)
	if err != nil {
		return err
	}
	if a := eni.Attachment; a != nil && a.Status != types.AttachmentStatusDetached {
		if aws.ToString(a.InstanceId) == instanceID {
			return nil
		}
		return fmt.Errorf("%s is on %s: %w", slotID, aws.ToString(a.InstanceId), cloud.ErrAttachedElsewhere)
	}
	inst, err := p.instance(ctx, instanceID)
	if err != nil {
		return err
	}
	if zone := aws.ToString(inst.Placement.AvailabilityZone); zone != aws.ToString(eni.AvailabilityZone) {
		return fmt.Errorf("%s is in %s and %s is in %s", slotID, aws.ToString(eni.AvailabilityZone), instanceID, zone)
	}
	idx, err := freeDeviceIndex(inst)
	if err != nil {
		return err
	}
	_, err = p.ec2.AttachNetworkInterface(ctx, &ec2.AttachNetworkInterfaceInput{
		NetworkInterfaceId: aws.String(slotID),
		InstanceId:         aws.String(instanceID),
		DeviceIndex:        aws.Int32(idx),
	})
	if isAttachmentLimit(err) {
		return fmt.Errorf("attach %s to %s: %w: %w", slotID, instanceID, cloud.ErrNoFreeDeviceIndex, err)
	}
	if err != nil {
		return fmt.Errorf("attach %s to %s: %w", slotID, instanceID, err)
	}
	return nil
}

// isAttachmentLimit reports whether EC2 refused an attach because the
// instance already holds as many interfaces as its type allows.
func isAttachmentLimit(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && api.ErrorCode() == "AttachmentLimitExceeded"
}

// freeDeviceIndex returns the lowest unused device index above 0 on network card 0.
func freeDeviceIndex(inst *types.Instance) (int32, error) {
	used := map[int32]bool{}
	for _, n := range inst.NetworkInterfaces {
		if a := n.Attachment; a != nil && aws.ToInt32(a.NetworkCardIndex) == 0 {
			used[aws.ToInt32(a.DeviceIndex)] = true
		}
	}
	// EC2 enforces the per-type interface limit (see isAttachmentLimit);
	// 64 is above every instance type.
	for i := int32(1); i < 64; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, fmt.Errorf("%s: %w", aws.ToString(inst.InstanceId), cloud.ErrNoFreeDeviceIndex)
}

// Detach implements cloud.Provider.
func (p *Provider) Detach(ctx context.Context, slotID string, force bool) error {
	eni, err := p.eni(ctx, slotID)
	if err != nil {
		return err
	}
	a := eni.Attachment
	if a == nil || a.Status == types.AttachmentStatusDetached {
		return nil
	}
	// A detach under way is issued again only to force it: a plain one
	// can hang on an instance that stopped answering.
	if a.Status != types.AttachmentStatusDetaching || force {
		_, err = p.ec2.DetachNetworkInterface(ctx, &ec2.DetachNetworkInterfaceInput{AttachmentId: a.AttachmentId, Force: aws.Bool(force)})
		if err != nil && !isNotFound(err) {
			return fmt.Errorf("detach %s: %w", slotID, err)
		}
	}
	deadline := time.Now().Add(p.detachWait)
	for {
		eni, err = p.eni(ctx, slotID)
		if err != nil {
			return err
		}
		if eni.Status == types.NetworkInterfaceStatusAvailable {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("detach %s: still %s after %s: %w", slotID, eni.Status, p.detachWait, cloud.ErrDetaching)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("detach %s: %w", slotID, ctx.Err())
		case <-time.After(p.pollInterval):
		}
	}
}

func (p *Provider) eni(ctx context.Context, id string) (*types.NetworkInterface, error) {
	out, err := p.ec2.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{NetworkInterfaceIds: []string{id}})
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%s: %w", id, cloud.ErrNotFound)
		}
		return nil, fmt.Errorf("describe %s: %w", id, err)
	}
	if len(out.NetworkInterfaces) != 1 {
		return nil, fmt.Errorf("%s: %w", id, cloud.ErrNotFound)
	}
	return &out.NetworkInterfaces[0], nil
}

func (p *Provider) instance(ctx context.Context, id string) (*types.Instance, error) {
	out, err := p.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{id}})
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%s: %w", id, cloud.ErrNotFound)
		}
		return nil, fmt.Errorf("describe %s: %w", id, err)
	}
	for _, r := range out.Reservations {
		for i := range r.Instances {
			return &r.Instances[i], nil
		}
	}
	return nil, fmt.Errorf("%s: %w", id, cloud.ErrNotFound)
}

func isNotFound(err error) bool {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return false
	}
	return strings.HasSuffix(api.ErrorCode(), ".NotFound") || api.ErrorCode() == "InvalidAttachmentID.NotFound"
}

// subnetCIDRs maps each slot's subnet to its IPv4 CIDR block.
func (p *Provider) subnetCIDRs(ctx context.Context, enis []types.NetworkInterface) (map[string]string, error) {
	var ids []string
	for i := range enis {
		ids = append(ids, aws.ToString(enis[i].SubnetId))
	}
	out := map[string]string{}
	pager := ec2.NewDescribeSubnetsPaginator(p.ec2, &ec2.DescribeSubnetsInput{SubnetIds: unique(ids)})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("describe subnets: %w", err)
		}
		for _, sn := range page.Subnets {
			out[aws.ToString(sn.SubnetId)] = aws.ToString(sn.CidrBlock)
		}
	}
	return out, nil
}

func unique(in []string) []string {
	slices.Sort(in)
	return slices.Compact(in)
}
