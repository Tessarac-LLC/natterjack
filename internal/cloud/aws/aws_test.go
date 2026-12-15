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

package aws

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// fakeEC2 is an in-memory EC2 with just enough behavior for the provider.
type fakeEC2 struct {
	enis      map[string]*types.NetworkInterface
	sgs       map[string]types.SecurityGroup
	tables    []types.RouteTable
	instances map[string]types.Instance

	lastFilters []types.Filter
	// lastManaged is the last list's IncludeManagedResources.
	lastManaged *bool
	// describeENIErr, when set, is what a filtered DescribeNetworkInterfaces
	// returns.
	describeENIErr error
	attaches       []ec2.AttachNetworkInterfaceInput
	detaches       []string
	forced         []bool
	// detachPolls is how many describes a detaching ENI stays "detaching".
	detachPolls int
	polls       int
	vpcCalls    int
	// attachErr, when set, is what AttachNetworkInterface returns.
	attachErr error
	replaced  []ec2.ReplaceRouteInput
	assigned  []ec2.AssignPrivateIpAddressesInput
	// addresses are the Elastic IPs, by allocation ID; associated records
	// the AssociateAddress calls.
	addresses    map[string]*types.Address
	associated   []ec2.AssociateAddressInput
	addressCalls int
	// addressErr, when set, is what DescribeAddresses returns.
	addressErr error
	// modified records the ModifyNetworkInterfaceAttribute calls.
	modified []ec2.ModifyNetworkInterfaceAttributeInput
	// failModify fails every ModifyNetworkInterfaceAttribute.
	failModify error
}

func (f *fakeEC2) DescribeAddresses(_ context.Context, in *ec2.DescribeAddressesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	f.addressCalls++
	if f.addressErr != nil {
		return nil, f.addressErr
	}
	out := &ec2.DescribeAddressesOutput{}
	for _, flt := range in.Filters {
		if aws.ToString(flt.Name) != "allocation-id" {
			return nil, &smithy.GenericAPIError{Code: "InvalidParameterValue", Message: "unknown filter " + aws.ToString(flt.Name)}
		}
		for _, id := range flt.Values {
			if a, ok := f.addresses[id]; ok {
				out.Addresses = append(out.Addresses, *a)
			}
		}
	}
	return out, nil
}

func (f *fakeEC2) AssociateAddress(_ context.Context, in *ec2.AssociateAddressInput, _ ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error) {
	a, ok := f.addresses[aws.ToString(in.AllocationId)]
	if !ok {
		return nil, notFound("InvalidAllocationID.NotFound")
	}
	if a.NetworkInterfaceId != nil && !aws.ToBool(in.AllowReassociation) {
		return nil, &smithy.GenericAPIError{Code: "Resource.AlreadyAssociated", Message: "already associated"}
	}
	a.NetworkInterfaceId, a.PrivateIpAddress = in.NetworkInterfaceId, in.PrivateIpAddress
	f.associated = append(f.associated, *in)
	return &ec2.AssociateAddressOutput{}, nil
}

func (f *fakeEC2) AssignPrivateIpAddresses(_ context.Context, in *ec2.AssignPrivateIpAddressesInput, _ ...func(*ec2.Options)) (*ec2.AssignPrivateIpAddressesOutput, error) { //nolint:revive // the EC2 SDK names it
	to, ok := f.enis[aws.ToString(in.NetworkInterfaceId)]
	if !ok {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound")
	}
	for _, ip := range in.PrivateIpAddresses {
		for _, e := range f.enis {
			if e == to {
				continue
			}
			held := slices.ContainsFunc(e.PrivateIpAddresses, func(a types.NetworkInterfacePrivateIpAddress) bool { return aws.ToString(a.PrivateIpAddress) == ip })
			if held && !aws.ToBool(in.AllowReassignment) {
				return nil, &smithy.GenericAPIError{Code: "InvalidParameterValue", Message: "[" + ip + "] assigned, but move is not allowed."}
			}
			e.PrivateIpAddresses = slices.DeleteFunc(e.PrivateIpAddresses, func(a types.NetworkInterfacePrivateIpAddress) bool { return aws.ToString(a.PrivateIpAddress) == ip })
		}
		to.PrivateIpAddresses = append(to.PrivateIpAddresses, types.NetworkInterfacePrivateIpAddress{PrivateIpAddress: aws.String(ip), Primary: aws.Bool(false)})
	}
	f.assigned = append(f.assigned, *in)
	return &ec2.AssignPrivateIpAddressesOutput{}, nil
}

func (f *fakeEC2) ReplaceRoute(_ context.Context, in *ec2.ReplaceRouteInput, _ ...func(*ec2.Options)) (*ec2.ReplaceRouteOutput, error) {
	f.replaced = append(f.replaced, *in)
	return &ec2.ReplaceRouteOutput{}, nil
}

func notFound(code string) error { return &smithy.GenericAPIError{Code: code, Message: "not found"} }

func (f *fakeEC2) DescribeNetworkInterfaces(_ context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	out := &ec2.DescribeNetworkInterfacesOutput{}
	if len(in.NetworkInterfaceIds) > 0 {
		for _, id := range in.NetworkInterfaceIds {
			e, ok := f.enis[id]
			if !ok {
				return nil, notFound("InvalidNetworkInterfaceID.NotFound")
			}
			if e.Status == types.NetworkInterfaceStatusDetaching {
				f.polls++
				if f.polls > f.detachPolls {
					e.Status = types.NetworkInterfaceStatusAvailable
					e.Attachment = nil
				}
			}
			out.NetworkInterfaces = append(out.NetworkInterfaces, *e)
		}
		return out, nil
	}
	if f.describeENIErr != nil {
		return nil, f.describeENIErr
	}
	f.lastFilters = in.Filters
	f.lastManaged = in.IncludeManagedResources
	ids := make([]string, 0, len(f.enis))
	for id := range f.enis {
		ids = append(ids, id)
	}
	slices.Sort(ids)
next:
	for _, id := range ids {
		e := f.enis[id]
		for _, flt := range in.Filters {
			name := aws.ToString(flt.Name)
			switch key, ok := strings.CutPrefix(name, "tag:"); {
			case ok:
				if !hasTag(e.TagSet, key, flt.Values[0]) {
					continue next
				}
			case name == "interface-type":
				if !slices.Contains(flt.Values, string(e.InterfaceType)) {
					continue next
				}
			case name == "subnet-id":
				if !slices.Contains(flt.Values, aws.ToString(e.SubnetId)) {
					continue next
				}
			default:
				return nil, &smithy.GenericAPIError{Code: "InvalidParameterValue", Message: "unknown filter " + name}
			}
		}
		out.NetworkInterfaces = append(out.NetworkInterfaces, *e)
	}
	return out, nil
}

func (f *fakeEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	out := &ec2.DescribeSecurityGroupsOutput{}
	for _, id := range in.GroupIds {
		if g, ok := f.sgs[id]; ok {
			out.SecurityGroups = append(out.SecurityGroups, g)
		}
	}
	// With neither IDs nor filters EC2 returns every group.
	if len(in.Filters) > 0 || len(in.GroupIds) == 0 {
		for _, id := range slices.Sorted(maps.Keys(f.sgs)) {
			g := f.sgs[id]
			ok := true
			for _, flt := range in.Filters {
				k, isTag := strings.CutPrefix(aws.ToString(flt.Name), "tag:")
				if !isTag || !slices.ContainsFunc(g.Tags, func(t types.Tag) bool {
					return aws.ToString(t.Key) == k && slices.Contains(flt.Values, aws.ToString(t.Value))
				}) {
					ok = false
				}
			}
			if ok {
				out.SecurityGroups = append(out.SecurityGroups, g)
			}
		}
	}
	return out, nil
}

// ModifyNetworkInterfaceAttribute sets an ENI's security groups.
func (f *fakeEC2) ModifyNetworkInterfaceAttribute(_ context.Context, in *ec2.ModifyNetworkInterfaceAttributeInput, _ ...func(*ec2.Options)) (*ec2.ModifyNetworkInterfaceAttributeOutput, error) {
	e, ok := f.enis[aws.ToString(in.NetworkInterfaceId)]
	if !ok {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound")
	}
	if f.failModify != nil {
		return nil, f.failModify
	}
	f.modified = append(f.modified, *in)
	e.Groups = nil
	for _, g := range in.Groups {
		e.Groups = append(e.Groups, types.GroupIdentifier{GroupId: aws.String(g)})
	}
	return &ec2.ModifyNetworkInterfaceAttributeOutput{}, nil
}

func (f *fakeEC2) DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return &ec2.DescribeRouteTablesOutput{RouteTables: f.tables}, nil
}

// DescribeSubnets gives every subnet a /24, except IPv6-only ones.
func (f *fakeEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	out := &ec2.DescribeSubnetsOutput{}
	for _, id := range in.SubnetIds {
		sn := types.Subnet{SubnetId: aws.String(id)}
		// Fixture subnets end in their zone: subnet-private-us-east-2a.
		if parts := strings.Split(id, "-"); len(parts) >= 3 {
			sn.AvailabilityZone = aws.String(strings.Join(parts[len(parts)-3:], "-"))
		}
		if !strings.Contains(id, "ipv6only") {
			sn.CidrBlock = aws.String("10.0.1.0/24")
		}
		out.Subnets = append(out.Subnets, sn)
	}
	return out, nil
}

// vpc-1 holds 10.0.0.0/16, 100.64.0.0/16 and 2600:1f18:29d5:1300::/56;
// 172.20.0.0/16 and 2600:1f18:dead::/56 were removed.
func (f *fakeEC2) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	f.vpcCalls++
	out := &ec2.DescribeVpcsOutput{}
	for _, id := range in.VpcIds {
		if id != "vpc-1" {
			continue
		}
		assoc := func(c string, st types.VpcCidrBlockStateCode) types.VpcCidrBlockAssociation {
			return types.VpcCidrBlockAssociation{CidrBlock: aws.String(c), CidrBlockState: &types.VpcCidrBlockState{State: st}}
		}
		assoc6 := func(c string, st types.VpcCidrBlockStateCode) types.VpcIpv6CidrBlockAssociation {
			return types.VpcIpv6CidrBlockAssociation{Ipv6CidrBlock: aws.String(c), Ipv6CidrBlockState: &types.VpcCidrBlockState{State: st}}
		}
		out.Vpcs = append(out.Vpcs, types.Vpc{VpcId: aws.String(id), CidrBlock: aws.String("10.0.0.0/16"), CidrBlockAssociationSet: []types.VpcCidrBlockAssociation{
			assoc("10.0.0.0/16", types.VpcCidrBlockStateCodeAssociated),
			assoc("100.64.0.0/16", types.VpcCidrBlockStateCodeAssociated),
			assoc("172.20.0.0/16", types.VpcCidrBlockStateCodeDisassociated),
		}, Ipv6CidrBlockAssociationSet: []types.VpcIpv6CidrBlockAssociation{
			assoc6("2600:1f18:29d5:1300::/56", types.VpcCidrBlockStateCodeAssociated),
			assoc6("2600:1f18:dead::/56", types.VpcCidrBlockStateCodeDisassociated),
		}})
	}
	return out, nil
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	r := types.Reservation{}
	for _, id := range in.InstanceIds {
		i, ok := f.instances[id]
		if !ok {
			return nil, notFound("InvalidInstanceID.NotFound")
		}
		r.Instances = append(r.Instances, i)
	}
	return &ec2.DescribeInstancesOutput{Reservations: []types.Reservation{r}}, nil
}

func (f *fakeEC2) AttachNetworkInterface(_ context.Context, in *ec2.AttachNetworkInterfaceInput, _ ...func(*ec2.Options)) (*ec2.AttachNetworkInterfaceOutput, error) {
	f.attaches = append(f.attaches, *in)
	if f.attachErr != nil {
		return nil, f.attachErr
	}
	e := f.enis[aws.ToString(in.NetworkInterfaceId)]
	e.Status = types.NetworkInterfaceStatusInUse
	e.Attachment = &types.NetworkInterfaceAttachment{
		AttachmentId: aws.String("eni-attach-" + aws.ToString(in.InstanceId)),
		InstanceId:   in.InstanceId,
		DeviceIndex:  in.DeviceIndex,
		Status:       types.AttachmentStatusAttached,
	}
	return &ec2.AttachNetworkInterfaceOutput{AttachmentId: e.Attachment.AttachmentId}, nil
}

func (f *fakeEC2) DetachNetworkInterface(_ context.Context, in *ec2.DetachNetworkInterfaceInput, _ ...func(*ec2.Options)) (*ec2.DetachNetworkInterfaceOutput, error) {
	f.detaches = append(f.detaches, aws.ToString(in.AttachmentId))
	f.forced = append(f.forced, aws.ToBool(in.Force))
	for _, e := range f.enis {
		if e.Attachment != nil && aws.ToString(e.Attachment.AttachmentId) == aws.ToString(in.AttachmentId) {
			e.Status = types.NetworkInterfaceStatusDetaching
			e.Attachment.Status = types.AttachmentStatusDetaching
		}
	}
	return &ec2.DetachNetworkInterfaceOutput{}, nil
}

const cluster = "prod"

func tag(k, v string) types.Tag { return types.Tag{Key: aws.String(k), Value: aws.String(v)} }

// goodENI passes every safety check.
func goodENI(id, zone string) *types.NetworkInterface {
	return &types.NetworkInterface{
		NetworkInterfaceId: aws.String(id),
		AvailabilityZone:   aws.String(zone),
		SubnetId:           aws.String("subnet-public-" + zone),
		VpcId:              aws.String("vpc-1"),
		PrivateIpAddress:   aws.String("10.0.0.10"),
		MacAddress:         aws.String("02:00:00:00:00:01"),
		InterfaceType:      types.NetworkInterfaceTypeInterface,
		Status:             types.NetworkInterfaceStatusAvailable,
		SourceDestCheck:    aws.Bool(false),
		Association:        &types.NetworkInterfaceAssociation{PublicIp: aws.String("203.0.113.10")},
		Groups:             []types.GroupIdentifier{{GroupId: aws.String("sg-egress")}},
		TagSet: []types.Tag{
			tag(v1.TagEgress, "true"), tag(v1.TagCluster, cluster), tag(TagNoManage, "true"),
		},
	}
}

func inbound(id string, perms ...types.IpPermission) types.SecurityGroup {
	for i := range perms {
		perms[i].IpProtocol = aws.String("-1")
	}
	return types.SecurityGroup{GroupId: aws.String(id), VpcId: aws.String("vpc-1"), IpPermissions: perms}
}

func newFake(enis ...*types.NetworkInterface) *fakeEC2 {
	f := &fakeEC2{
		enis: map[string]*types.NetworkInterface{},
		sgs: map[string]types.SecurityGroup{
			"sg-egress": {GroupId: aws.String("sg-egress")},
			"sg-open": {GroupId: aws.String("sg-open"), IpPermissions: []types.IpPermission{{
				IpProtocol: aws.String("tcp"), FromPort: aws.Int32(22), ToPort: aws.Int32(22),
				IpRanges: []types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}},
			}}},
			// What the Terraform module adds for bootstrap routes.
			"sg-vpc":       inbound("sg-vpc", types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("10.0.0.0/16")}}}),
			"sg-secondary": inbound("sg-secondary", types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("10.0.16.0/20")}, {CidrIp: aws.String("100.64.0.0/16")}}}),
			"sg-wider":     inbound("sg-wider", types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("10.0.0.0/8")}}}),
			"sg-removed":   inbound("sg-removed", types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("172.20.0.0/24")}}}),
			"sg-v6":        inbound("sg-v6", types.IpPermission{Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("::/0")}}}),
			// What the Terraform module adds for an IPv6 (NAT64) route.
			"sg-vpc6": inbound("sg-vpc6", types.IpPermission{
				IpRanges: []types.IpRange{{CidrIp: aws.String("10.0.0.0/16")}}, Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("2600:1f18:29d5:1300::/56")}},
			}),
			"sg-v6-subnet":  inbound("sg-v6-subnet", types.IpPermission{Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("2600:1f18:29d5:1301::/64")}}}),
			"sg-v6-wider":   inbound("sg-v6-wider", types.IpPermission{Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("2600:1f18::/32")}}}),
			"sg-v6-removed": inbound("sg-v6-removed", types.IpPermission{Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("2600:1f18:dead::/64")}}}),
			"sg-v4-as-v6":   inbound("sg-v4-as-v6", types.IpPermission{Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("::ffff:10.0.0.0/112")}}}),
			"sg-group":      inbound("sg-group", types.IpPermission{UserIdGroupPairs: []types.UserIdGroupPair{{GroupId: aws.String("sg-egress")}}}),
			"sg-prefix":     inbound("sg-prefix", types.IpPermission{PrefixListIds: []types.PrefixListId{{PrefixListId: aws.String("pl-1")}}}),
			"sg-mixed": inbound("sg-mixed",
				types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("10.0.0.0/16")}}},
				types.IpPermission{IpRanges: []types.IpRange{{CidrIp: aws.String("203.0.113.0/24")}}}),
		},
		tables: []types.RouteTable{
			{
				VpcId:        aws.String("vpc-1"),
				Associations: []types.RouteTableAssociation{{SubnetId: aws.String("subnet-public-us-east-2a")}, {SubnetId: aws.String("subnet-public-us-east-2b")}},
				Routes:       []types.Route{{DestinationCidrBlock: aws.String("0.0.0.0/0"), GatewayId: aws.String("igw-1")}},
			},
			{
				VpcId:        aws.String("vpc-1"),
				Associations: []types.RouteTableAssociation{{SubnetId: aws.String("subnet-private-us-east-2a")}},
				Routes:       []types.Route{{DestinationCidrBlock: aws.String("0.0.0.0/0"), NetworkInterfaceId: aws.String("eni-a")}},
			},
			{
				VpcId:        aws.String("vpc-1"),
				Associations: []types.RouteTableAssociation{{Main: aws.Bool(true)}},
				Routes:       []types.Route{{DestinationCidrBlock: aws.String("10.0.0.0/16"), GatewayId: aws.String("local")}},
			},
		},
		instances: map[string]types.Instance{
			"i-0a": instance("i-0a", "us-east-2a", tag("aws:eks:cluster-name", cluster)),
			"i-0b": instance("i-0b", "us-east-2b", tag("kubernetes.io/cluster/"+cluster, "owned")),
			"i-0f": instance("i-0f", "us-east-2a", tag("aws:eks:cluster-name", "someone-else")),
		},
	}
	for _, e := range enis {
		f.enis[aws.ToString(e.NetworkInterfaceId)] = e
	}
	return f
}

func instance(id, zone string, tags ...types.Tag) types.Instance {
	return types.Instance{
		InstanceId: aws.String(id),
		Placement:  &types.Placement{AvailabilityZone: aws.String(zone)},
		Tags:       tags,
		NetworkInterfaces: []types.InstanceNetworkInterface{{
			Attachment: &types.InstanceNetworkInterfaceAttachment{DeviceIndex: aws.Int32(0), NetworkCardIndex: aws.Int32(0)},
		}},
	}
}

func newProvider(f *fakeEC2) *Provider {
	p := New(f, cluster)
	p.pollInterval = time.Millisecond
	p.detachWait = time.Second
	return p
}

func slots(t *testing.T, f *fakeEC2) map[string]cloud.Slot {
	t.Helper()
	got, err := newProvider(f).Slots(context.Background(), cloud.Discovery{ClusterName: cluster})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]cloud.Slot{}
	for _, s := range got {
		m[s.ID] = s
	}
	return m
}

func TestDiscoveryFiltersByTags(t *testing.T) {
	other := goodENI("eni-other", "us-east-2a")
	other.TagSet[1] = tag(v1.TagCluster, "staging")
	untagged := goodENI("eni-untagged", "us-east-2a")
	untagged.TagSet = untagged.TagSet[1:]
	pooled := goodENI("eni-pooled", "us-east-2a")
	pooled.TagSet = append(pooled.TagSet, tag(v1.TagPool, "partners"))
	f := newFake(goodENI("eni-a", "us-east-2a"), other, untagged, pooled)

	got, err := newProvider(f).Slots(context.Background(), cloud.Discovery{ClusterName: cluster, ExtraTags: map[string]string{v1.TagPool: "partners"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "eni-pooled" {
		t.Fatalf("want only eni-pooled, got %+v", got)
	}
	names := []string{}
	for _, flt := range f.lastFilters {
		names = append(names, aws.ToString(flt.Name)+"="+flt.Values[0])
	}
	want := []string{"tag:natterjack.io/egress=true", "tag:natterjack.io/cluster=prod", "tag:natterjack.io/pool=partners"}
	if !slices.Equal(names, want) {
		t.Fatalf("filters %v, want %v", names, want)
	}

	if _, err := newProvider(f).Slots(context.Background(), cloud.Discovery{}); err == nil {
		t.Fatal("discovery without a cluster name must fail rather than match every cluster")
	}
}

func TestHealthySlot(t *testing.T) {
	s := slots(t, newFake(goodENI("eni-a", "us-east-2a")))["eni-a"]
	if !s.Usable() {
		t.Fatalf("problems on a correct slot: %v", s.Problems)
	}
	if s.PublicIP != "203.0.113.10" || s.Zone != "us-east-2a" || s.MAC == "" || !s.RouteTarget || s.SubnetCIDR != "10.0.1.0/24" {
		t.Fatalf("slot fields not reported: %+v", s)
	}
}

// A route to a slot that is not attached is a blackhole, which is when the
// slot most needs placing first: the nodes behind it have no way out.
func TestRouteToADetachedSlotCounts(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	for i := range f.tables {
		for j := range f.tables[i].Routes {
			if aws.ToString(f.tables[i].Routes[j].NetworkInterfaceId) == "eni-a" {
				f.tables[i].Routes[j].State = types.RouteStateBlackhole
			}
		}
	}
	if s := slots(t, f)["eni-a"]; !s.RouteTarget {
		t.Fatal("a blackholed route to a detached slot must still make it a route target")
	}
}

// Only routes in tables tagged for this cluster are the controller's to
// move; others still make the slot a route target.
func TestRoutesInTablesTaggedForThisCluster(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	if s := slots(t, f)["eni-a"]; !s.RouteTarget || len(s.Routes) != 0 {
		t.Fatalf("an untagged table's route: target %v, routes %v; want a target with no routes to move", s.RouteTarget, s.Routes)
	}
	f.tables[1].Tags = []types.Tag{{Key: aws.String(v1.TagRoutes), Value: aws.String("someone-else")}}
	if s := slots(t, f)["eni-a"]; len(s.Routes) != 0 {
		t.Fatalf("another cluster's table gave routes %v", s.Routes)
	}
	f.tables[1].RouteTableId = aws.String("rtb-private")
	f.tables[1].Tags = []types.Tag{{Key: aws.String(v1.TagRoutes), Value: aws.String(cluster)}}
	f.tables[1].Routes = append(f.tables[1].Routes, types.Route{DestinationIpv6CidrBlock: aws.String("64:ff9b::/96"), NetworkInterfaceId: aws.String("eni-a")})
	// The table serves subnet-private-us-east-2a only: that zone is its home.
	want := []cloud.Route{{Table: "rtb-private", Destination: "0.0.0.0/0", Zone: "us-east-2a"}, {Table: "rtb-private", Destination: "64:ff9b::/96", Zone: "us-east-2a"}}
	if s := slots(t, f)["eni-a"]; !slices.Equal(s.Routes, want) {
		t.Fatalf("routes %v; want %v", s.Routes, want)
	}
}

// A route to a slot in a table not tagged for this cluster is reported, so
// the controller can say that it will not move: a tag Terraform or a person
// stripped must not disable failover silently. Untagged tables that route
// to no slot are none of its business.
func TestUntaggedRoutesToASlotAreReported(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	for i, id := range []string{"rtb-public", "rtb-private", "rtb-main"} {
		f.tables[i].RouteTableId = aws.String(id)
	}
	// Another untagged table, routing to an interface that is not a slot.
	f.tables = append(f.tables, types.RouteTable{
		RouteTableId: aws.String("rtb-other"), VpcId: aws.String("vpc-1"),
		Routes: []types.Route{{DestinationCidrBlock: aws.String("192.0.2.0/24"), NetworkInterfaceId: aws.String("eni-not-a-slot")}},
	})
	untagged := []cloud.Route{{Table: "rtb-private", Destination: "0.0.0.0/0"}}

	// The tag stripped, or never there.
	if s := slots(t, f)["eni-a"]; !slices.Equal(s.UntaggedRoutes, untagged) || len(s.Routes) != 0 {
		t.Fatalf("untagged table: untagged %v, routes %v; want untagged %v and nothing to move", s.UntaggedRoutes, s.Routes, untagged)
	}
	// Tagged for another cluster is not tagged for this one.
	f.tables[1].Tags = []types.Tag{{Key: aws.String(v1.TagRoutes), Value: aws.String("someone-else")}}
	if s := slots(t, f)["eni-a"]; !slices.Equal(s.UntaggedRoutes, untagged) {
		t.Fatalf("another cluster's table: untagged %v; want %v", s.UntaggedRoutes, untagged)
	}
	// Either of this cluster's tags makes every route in the table its own.
	for _, key := range []string{v1.TagRoutes, v1.TagRoutesNAT64} {
		f.tables[1].Tags = []types.Tag{{Key: aws.String("Name"), Value: aws.String("private")}, {Key: aws.String(key), Value: aws.String(cluster)}}
		if s := slots(t, f)["eni-a"]; len(s.UntaggedRoutes) != 0 || len(s.Routes) != 1 {
			t.Fatalf("tagged %s: untagged %v, routes %v; want one route to move and none untagged", key, s.UntaggedRoutes, s.Routes)
		}
	}
}

func TestReplaceRoute(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(p.ReplaceRoute(context.Background(), "rtb-1", "0.0.0.0/0", "eni-b"))
	must(p.ReplaceRoute(context.Background(), "rtb-1", "64:ff9b::/96", "eni-b"))
	if len(f.replaced) != 2 {
		t.Fatalf("calls %d", len(f.replaced))
	}
	v4, v6 := f.replaced[0], f.replaced[1]
	if aws.ToString(v4.RouteTableId) != "rtb-1" || aws.ToString(v4.DestinationCidrBlock) != "0.0.0.0/0" || v4.DestinationIpv6CidrBlock != nil || aws.ToString(v4.NetworkInterfaceId) != "eni-b" {
		t.Fatalf("IPv4 route %+v", v4)
	}
	if aws.ToString(v6.DestinationIpv6CidrBlock) != "64:ff9b::/96" || v6.DestinationCidrBlock != nil {
		t.Fatalf("IPv6 route %+v", v6)
	}
}

func TestSafetyChecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*types.NetworkInterface)
		want   string
	}{
		{"no elastic ip", func(e *types.NetworkInterface) { e.Association = nil }, "no Elastic IP"},
		{"source dest check on", func(e *types.NetworkInterface) { e.SourceDestCheck = aws.Bool(true) }, "source/destination check is enabled"},
		{"source dest check unknown", func(e *types.NetworkInterface) { e.SourceDestCheck = nil }, "source/destination check is enabled"},
		{"vpc cni may manage it", func(e *types.NetworkInterface) { e.TagSet = e.TagSet[:2] }, TagNoManage},
		{"inbound rule", func(e *types.NetworkInterface) {
			e.Groups = append(e.Groups, types.GroupIdentifier{GroupId: aws.String("sg-open")})
		}, "sg-open allows inbound"},
		{"inbound from the whole private range", group("sg-wider"), "sg-wider allows inbound"},
		{"inbound from a removed vpc block", group("sg-removed"), "sg-removed allows inbound"},
		{"inbound over ipv6", group("sg-v6"), "sg-v6 allows inbound"},
		{"inbound over ipv6 from wider than the vpc", group("sg-v6-wider"), "sg-v6-wider allows inbound"},
		{"inbound over ipv6 from a removed vpc block", group("sg-v6-removed"), "sg-v6-removed allows inbound"},
		{"inbound over ipv6 from mapped ipv4", group("sg-v4-as-v6"), "sg-v4-as-v6 allows inbound"},
		{"inbound from a security group", group("sg-group"), "sg-group allows inbound"},
		{"inbound from a prefix list", group("sg-prefix"), "sg-prefix allows inbound"},
		{"inbound from the vpc and outside it", group("sg-mixed"), "sg-mixed allows inbound"},
		{"invisible group", func(e *types.NetworkInterface) {
			e.Groups = []types.GroupIdentifier{{GroupId: aws.String("sg-missing")}}
		}, "sg-missing allows inbound"},
		{"no group", func(e *types.NetworkInterface) { e.Groups = nil }, "no security group"},
		{"private subnet", func(e *types.NetworkInterface) { e.SubnetId = aws.String("subnet-private-us-east-2a") }, "no 0.0.0.0/0 route to an internet gateway"},
		{"ipv6-only subnet", func(e *types.NetworkInterface) { e.SubnetId = aws.String("subnet-ipv6only") }, "has no IPv4 CIDR block"},
		{"main table without igw", func(e *types.NetworkInterface) { e.SubnetId = aws.String("subnet-unassociated") }, "no 0.0.0.0/0 route to an internet gateway"},
		{"service managed", func(e *types.NetworkInterface) { e.RequesterManaged = aws.Bool(true) }, "managed by an AWS service"},
		{"load balancer interface", func(e *types.NetworkInterface) { e.InterfaceType = types.NetworkInterfaceTypeNetworkLoadBalancer }, "only a plain ENI"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := goodENI("eni-a", "us-east-2a")
			c.mutate(e)
			s := slots(t, newFake(e))["eni-a"]
			if s.Usable() {
				t.Fatal("slot is usable; want quarantined")
			}
			if !slices.ContainsFunc(s.Problems, func(p string) bool { return strings.Contains(p, c.want) }) {
				t.Fatalf("problems %q do not mention %q", s.Problems, c.want)
			}
		})
	}
}

func group(id string) func(*types.NetworkInterface) {
	return func(e *types.NetworkInterface) {
		e.Groups = append(e.Groups, types.GroupIdentifier{GroupId: aws.String(id)})
	}
}

// A bootstrap route sends the VPC's own traffic through a slot, and the VPC
// applies the slot's security groups to it: inbound rules from the VPC's own
// IPv4 blocks keep the slot usable.
func TestInboundFromTheVPCIsAllowed(t *testing.T) {
	for _, id := range []string{"sg-vpc", "sg-secondary", "sg-vpc6", "sg-v6-subnet"} {
		t.Run(id, func(t *testing.T) {
			e := goodENI("eni-a", "us-east-2a")
			group(id)(e)
			s := slots(t, newFake(e))["eni-a"]
			if !s.Usable() {
				t.Fatalf("a slot admitting only its VPC must be usable: %v", s.Problems)
			}
			// The gateway forwards routed traffic only from these, so a
			// packet spoofing any other source is dropped.
			// IPv4 only in RoutedSources: agents that predate NAT64 refuse
			// an assignment with anything else, which would take their
			// gateway out of service during an upgrade.
			if want := []string{"10.0.0.0/16", "100.64.0.0/16"}; !slices.Equal(s.RoutedSources, want) {
				t.Fatalf("RoutedSources = %v, want the VPC's associated IPv4 blocks %v", s.RoutedSources, want)
			}
			if want := []string{"2600:1f18:29d5:1300::/56"}; !slices.Equal(s.RoutedSources6, want) {
				t.Fatalf("RoutedSources6 = %v, want the VPC's associated IPv6 blocks %v", s.RoutedSources6, want)
			}
			if s.Router6 != "fe80:ec2::1" {
				t.Fatalf("Router6 = %q", s.Router6)
			}
		})
	}
	// Without inbound rules the VPC is never looked up, so the call needs
	// no permission until a cluster uses bootstrap routes, and nothing
	// routed can reach the slot, so it forwards nothing routed.
	f := newFake(goodENI("eni-a", "us-east-2a"))
	if s := slots(t, f)["eni-a"]; len(s.RoutedSources) != 0 {
		t.Fatalf("RoutedSources = %v without inbound rules, want none", s.RoutedSources)
	}
	if f.vpcCalls != 0 {
		t.Fatalf("DescribeVpcs called %d times with no inbound rules", f.vpcCalls)
	}
}

func TestMainRouteTableWithIGW(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	f.enis["eni-a"].SubnetId = aws.String("subnet-unassociated")
	f.tables[2].Routes = append(f.tables[2].Routes, types.Route{DestinationCidrBlock: aws.String("0.0.0.0/0"), GatewayId: aws.String("igw-1")})
	if s := slots(t, f)["eni-a"]; !s.Usable() {
		t.Fatalf("subnet using the main table with an IGW route must pass: %v", s.Problems)
	}
	f.tables[2].Routes[1].State = types.RouteStateBlackhole
	if s := slots(t, f)["eni-a"]; s.Usable() {
		t.Fatal("a blackholed IGW route must not count")
	}
}

func TestAttachedInstanceOwnership(t *testing.T) {
	attached := func(id, inst string) *types.NetworkInterface {
		e := goodENI(id, "us-east-2a")
		e.Status = types.NetworkInterfaceStatusInUse
		e.Attachment = &types.NetworkInterfaceAttachment{InstanceId: aws.String(inst), AttachmentId: aws.String("att-" + id), Status: types.AttachmentStatusAttached}
		return e
	}
	got := slots(t, newFake(attached("eni-eks", "i-0a"), attached("eni-k8s", "i-0b"), attached("eni-foreign", "i-0f")))
	if s := got["eni-eks"]; s.Instance != "i-0a" || !s.InstanceInCluster {
		t.Fatalf("EKS node not recognized: %+v", s)
	}
	if s := got["eni-k8s"]; !s.InstanceInCluster {
		t.Fatalf("kubernetes.io/cluster tag not recognized: %+v", s)
	}
	if s := got["eni-foreign"]; s.Instance != "i-0f" || s.InstanceInCluster {
		t.Fatalf("instance of another cluster reported as ours: %+v", s)
	}
}

func TestInstanceForProviderID(t *testing.T) {
	p := newProvider(newFake())
	got, err := p.InstanceForProviderID("aws:///us-east-2a/i-0123456789abcdef0")
	if err != nil || got.ID != "i-0123456789abcdef0" || got.Zone != "us-east-2a" {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, bad := range []string{"", "gce://p/z/n", "aws:///us-east-2a/", "aws:///us-east-2a/i-0123;rm"} {
		if _, err := p.InstanceForProviderID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAttach(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	inst := f.instances["i-0a"]
	inst.NetworkInterfaces = append(inst.NetworkInterfaces, types.InstanceNetworkInterface{
		Attachment: &types.InstanceNetworkInterfaceAttachment{DeviceIndex: aws.Int32(1), NetworkCardIndex: aws.Int32(0)},
	})
	f.instances["i-0a"] = inst
	p := newProvider(f)

	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil {
		t.Fatal(err)
	}
	if len(f.attaches) != 1 || aws.ToInt32(f.attaches[0].DeviceIndex) != 2 {
		t.Fatalf("want one attach at device index 2, got %+v", f.attaches)
	}
	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil || len(f.attaches) != 1 {
		t.Fatalf("re-attaching to the same instance must be a no-op: %v, %d calls", err, len(f.attaches))
	}
	if err := p.Attach(context.Background(), "eni-a", "i-0f"); !errors.Is(err, cloud.ErrAttachedElsewhere) {
		t.Fatalf("want ErrAttachedElsewhere, got %v", err)
	}
}

func TestAttachToAFullInstanceIsNoFreeSlot(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	f.attachErr = &smithy.GenericAPIError{Code: "AttachmentLimitExceeded", Message: "Interface count 4 exceeds the limit for m7g.large"}
	err := newProvider(f).Attach(context.Background(), "eni-a", "i-0a")
	if !errors.Is(err, cloud.ErrNoFreeDeviceIndex) {
		t.Fatalf("EC2's interface limit must read as no free slot, got %v", err)
	}
	if !strings.Contains(err.Error(), "exceeds the limit for m7g.large") {
		t.Fatalf("EC2's message must be kept: %v", err)
	}
}

func TestAttachRefusesOtherZone(t *testing.T) {
	f := newFake(goodENI("eni-b", "us-east-2b"))
	err := newProvider(f).Attach(context.Background(), "eni-b", "i-0a")
	if err == nil || !strings.Contains(err.Error(), "us-east-2a") || len(f.attaches) != 0 {
		t.Fatalf("cross-zone attach must be refused before calling EC2: %v", err)
	}
}

func TestAttachMissing(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	if err := p.Attach(context.Background(), "eni-gone", "i-0a"); !errors.Is(err, cloud.ErrNotFound) {
		t.Fatalf("missing ENI: %v", err)
	}
	if err := p.Attach(context.Background(), "eni-a", "i-gone"); !errors.Is(err, cloud.ErrNotFound) {
		t.Fatalf("missing instance: %v", err)
	}
}

func TestDetachWaitsUntilAvailable(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil {
		t.Fatal(err)
	}
	f.detachPolls = 3
	if err := p.Detach(context.Background(), "eni-a", false); err != nil {
		t.Fatal(err)
	}
	if len(f.detaches) != 1 || f.enis["eni-a"].Status != types.NetworkInterfaceStatusAvailable {
		t.Fatalf("detach did not complete: %d calls, status %s", len(f.detaches), f.enis["eni-a"].Status)
	}
	if err := p.Detach(context.Background(), "eni-a", false); err != nil || len(f.detaches) != 1 {
		t.Fatalf("detaching a free ENI must be a no-op: %v, %d calls", err, len(f.detaches))
	}
}

// A detach the cloud has not finished within the short wait is reported
// as still detaching, not failed: a later Detach waits for it again, and
// issues no second detach.
func TestDetachTimesOut(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	p.detachWait = 20 * time.Millisecond
	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil {
		t.Fatal(err)
	}
	f.detachPolls = 1 << 30
	if err := p.Detach(context.Background(), "eni-a", false); !errors.Is(err, cloud.ErrDetaching) {
		t.Fatalf("want cloud.ErrDetaching, got %v", err)
	}
	if err := p.Detach(context.Background(), "eni-a", false); !errors.Is(err, cloud.ErrDetaching) || len(f.detaches) != 1 {
		t.Fatalf("again: %v, %d detach calls; want still detaching, one call", err, len(f.detaches))
	}
}

// A plain detach that hangs is issued again when forced (its instance
// stopped answering), and the inventory reports the slot detaching
// meanwhile, so the planner sees it through rather than serving it.
func TestHungDetachIsForced(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	p.detachWait = 20 * time.Millisecond
	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil {
		t.Fatal(err)
	}
	f.detachPolls = 1 << 30
	if err := p.Detach(context.Background(), "eni-a", false); !errors.Is(err, cloud.ErrDetaching) {
		t.Fatalf("want cloud.ErrDetaching, got %v", err)
	}
	if s := slots(t, f)["eni-a"]; !s.Detaching || s.Instance == "" {
		t.Fatalf("slot %+v; want reported detaching from its instance", s)
	}
	if err := p.Detach(context.Background(), "eni-a", true); !errors.Is(err, cloud.ErrDetaching) {
		t.Fatalf("want cloud.ErrDetaching, got %v", err)
	}
	if !slices.Equal(f.forced, []bool{false, true}) {
		t.Fatalf("detach calls forced %v; want a plain one, then a forced one", f.forced)
	}
}

func TestForcedDetach(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	p := newProvider(f)
	if err := p.Attach(context.Background(), "eni-a", "i-0a"); err != nil {
		t.Fatal(err)
	}
	if err := p.Detach(context.Background(), "eni-a", true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.forced, []bool{true}) {
		t.Fatalf("force not passed to EC2: %v", f.forced)
	}
}

func TestSlotTags(t *testing.T) {
	e := goodENI("eni-a", "us-east-2a")
	e.TagSet = append(e.TagSet, tag(v1.TagPool, "partners"))
	s := slots(t, newFake(e))["eni-a"]
	if s.Tags[v1.TagPool] != "partners" || s.Tags[v1.TagCluster] != cluster {
		t.Fatalf("tags not reported: %v", s.Tags)
	}
}

func TestStrays(t *testing.T) {
	typo := goodENI("eni-typo", "us-east-2a")
	typo.TagSet[1] = tag(v1.TagCluster, "prdo")
	missing := goodENI("eni-missing", "us-east-2b")
	missing.TagSet = []types.Tag{tag(v1.TagEgress, "true")}
	f := newFake(goodENI("eni-ours", "us-east-2a"), typo, missing)
	got, err := newProvider(f).Strays(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	want := []cloud.Stray{{ID: "eni-missing", Zone: "us-east-2b"}, {ID: "eni-typo", Zone: "us-east-2a", Cluster: "prdo"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
