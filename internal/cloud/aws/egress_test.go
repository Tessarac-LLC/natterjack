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
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// egressENI is a slot with an egress address whose Elastic IP, as the
// Terraform module leaves it, is associated with nothing yet.
func egressENI(egress string) *types.NetworkInterface {
	const alloc = "eipalloc-a"
	e := goodENI("eni-a", "us-east-2a")
	e.Association = nil
	e.PrivateIpAddress = aws.String("10.0.1.10")
	e.TagSet = append(e.TagSet, tag(v1.TagEgressIP, egress), tag(v1.TagEgressEIP, alloc))
	e.PrivateIpAddresses = []types.NetworkInterfacePrivateIpAddress{
		{PrivateIpAddress: e.PrivateIpAddress, Primary: aws.Bool(true)},
		{PrivateIpAddress: aws.String(egress), Primary: aws.Bool(false)},
	}
	return e
}

func withEIP(f *fakeEC2, assoc *cloud.Association) *fakeEC2 {
	const alloc, public = "eipalloc-a", "198.51.100.7"
	if f.addresses == nil {
		f.addresses = map[string]*types.Address{}
	}
	a := &types.Address{AllocationId: aws.String(alloc), PublicIp: aws.String(public)}
	if assoc != nil {
		a.NetworkInterfaceId, a.PrivateIpAddress = aws.String(assoc.Slot), aws.String(assoc.PrivateIP)
	}
	f.addresses[alloc] = a
	return f
}

// A slot's Elastic IP on its egress address, wherever that address is, is
// its public IP: the slot is usable without an association on its primary
// address, and reports where the Elastic IP is associated now.
func TestSlotEgressAddress(t *testing.T) {
	f := withEIP(newFake(egressENI("10.0.1.30")),
		&cloud.Association{Slot: "eni-b", PrivateIP: "10.0.1.30"})
	got := slots(t, f)["eni-a"]
	if !got.Usable() {
		t.Fatalf("problems on a slot whose Elastic IP is on its egress address: %v", got.Problems)
	}
	if got.EgressIP != "10.0.1.30" || got.EgressAllocationID != "eipalloc-a" || got.PublicIP != "198.51.100.7" {
		t.Fatalf("egress %q alloc %q public %q", got.EgressIP, got.EgressAllocationID, got.PublicIP)
	}
	if got.EgressAssociation != (cloud.Association{Slot: "eni-b", PrivateIP: "10.0.1.30"}) {
		t.Fatalf("association %+v", got.EgressAssociation)
	}
	if !slices.Contains(got.SecondaryIPs, "10.0.1.30") {
		t.Fatalf("secondary %v", got.SecondaryIPs)
	}
	// Unassociated: the public IP is still the slot's.
	f = withEIP(newFake(egressENI("10.0.1.30")), nil)
	if got := slots(t, f)["eni-a"]; !got.Usable() || got.PublicIP != "198.51.100.7" || got.EgressAssociation != (cloud.Association{}) {
		t.Fatalf("unassociated: %+v", got)
	}
}

// A slot without egress tags reads no Elastic IPs at all, and keeps the
// association check on its primary address.
func TestSlotWithoutEgressAddress(t *testing.T) {
	f := newFake(goodENI("eni-a", "us-east-2a"))
	if got := slots(t, f)["eni-a"]; !got.Usable() || got.EgressIP != "" || got.PublicIP != "203.0.113.10" {
		t.Fatalf("%+v", got)
	}
	if f.addressCalls != 0 {
		t.Fatalf("%d DescribeAddresses calls for slots without egress tags", f.addressCalls)
	}
}

// Wrong egress tags quarantine the slot, each with its reason.
func TestSlotEgressProblems(t *testing.T) {
	for name, tc := range map[string]struct {
		eni  func() *types.NetworkInterface
		want string
	}{
		"allocation not found": {func() *types.NetworkInterface {
			e := egressENI("10.0.1.30")
			e.TagSet = append(slices.DeleteFunc(e.TagSet, func(t types.Tag) bool { return aws.ToString(t.Key) == v1.TagEgressEIP }), tag(v1.TagEgressEIP, "eipalloc-gone"))
			return e
		}, "does not exist"},
		"no allocation tag": {func() *types.NetworkInterface {
			e := egressENI("10.0.1.30")
			e.TagSet = slices.DeleteFunc(e.TagSet, func(t types.Tag) bool { return aws.ToString(t.Key) == v1.TagEgressEIP })
			return e
		}, "needs both"},
		"no address tag": {func() *types.NetworkInterface {
			e := egressENI("10.0.1.30")
			e.TagSet = slices.DeleteFunc(e.TagSet, func(t types.Tag) bool { return aws.ToString(t.Key) == v1.TagEgressIP })
			return e
		}, "needs both"},
		"outside the subnet":   {func() *types.NetworkInterface { return egressENI("10.9.1.30") }, "not a secondary IPv4 address"},
		"the primary address":  {func() *types.NetworkInterface { return egressENI("10.0.1.10") }, "not a secondary IPv4 address"},
		"not an address":       {func() *types.NetworkInterface { return egressENI("pick-one") }, "not a secondary IPv4 address"},
		"an IPv6 address":      {func() *types.NetworkInterface { return egressENI("2001:db8::1") }, "not a secondary IPv4 address"},
		"the subnet's network": {func() *types.NetworkInterface { return egressENI("10.0.1.0") }, "not a secondary IPv4 address"},
	} {
		t.Run(name, func(t *testing.T) {
			f := withEIP(newFake(tc.eni()), nil)
			got := slots(t, f)["eni-a"]
			if got.Usable() || !strings.Contains(strings.Join(got.Problems, "; "), tc.want) {
				t.Fatalf("problems %v; want one saying %q", got.Problems, tc.want)
			}
			if got.EgressIP != "" && tc.want != "does not exist" {
				t.Fatalf("a refused egress address is still reported: %q", got.EgressIP)
			}
		})
	}
}

// Moving an egress address reassigns it in one call; associating its
// Elastic IP takes it from wherever it was.
func TestMoveAndAssociateEgressIP(t *testing.T) {
	from, to := egressENI("10.0.1.30"), goodENI("eni-b", "us-east-2a")
	f := withEIP(newFake(from, to), &cloud.Association{Slot: "eni-a", PrivateIP: "10.0.1.30"})
	p := newProvider(f)
	if err := p.MoveEgressIP(context.Background(), "10.0.1.30", "eni-b"); err != nil {
		t.Fatal(err)
	}
	if len(f.assigned) != 1 || !aws.ToBool(f.assigned[0].AllowReassignment) || aws.ToString(f.assigned[0].NetworkInterfaceId) != "eni-b" {
		t.Fatalf("assigned %+v", f.assigned)
	}
	if err := p.AssociateEgressIP(context.Background(), "eipalloc-a", "10.0.1.30", "eni-b"); err != nil {
		t.Fatal(err)
	}
	if len(f.associated) != 1 || !aws.ToBool(f.associated[0].AllowReassociation) || aws.ToString(f.associated[0].PrivateIpAddress) != "10.0.1.30" {
		t.Fatalf("associated %+v", f.associated)
	}
	got := slots(t, f)
	if got["eni-a"].EgressAssociation != (cloud.Association{Slot: "eni-b", PrivateIP: "10.0.1.30"}) || !slices.Contains(got["eni-b"].SecondaryIPs, "10.0.1.30") {
		t.Fatalf("after the move: %+v, %+v", got["eni-a"], got["eni-b"])
	}
	if err := p.AssociateEgressIP(context.Background(), "eipalloc-gone", "10.0.1.30", "eni-b"); err == nil {
		t.Fatal("associating an allocation that does not exist succeeded")
	}
}

// Review C6: a failed DescribeAddresses does not fail discovery. Slots
// without egress tags are unaffected, and a slot with good egress tags is
// neither quarantined nor dropped: its Elastic IP is marked unknown.
func TestDescribeAddressesFailureMarksOnlyEgressSlotsUnknown(t *testing.T) {
	f := withEIP(newFake(egressENI("10.0.1.30"), goodENI("eni-b", "us-east-2a")), nil)
	f.addressErr = &smithy.GenericAPIError{Code: "RequestLimitExceeded", Message: "throttled"}
	got, err := newProvider(f).Slots(context.Background(), cloud.Discovery{ClusterName: "prod"})
	if err != nil {
		t.Fatalf("one failed DescribeAddresses failed discovery of every slot: %v", err)
	}
	by := map[string]cloud.Slot{}
	for _, s := range got {
		by[s.ID] = s
	}
	a, b := by["eni-a"], by["eni-b"]
	if !a.Usable() || a.EgressIP != "10.0.1.30" || a.EgressAllocationID != "eipalloc-a" || !strings.Contains(a.EgressUnknown, "RequestLimitExceeded") {
		t.Fatalf("egress slot: problems %v egress %q alloc %q unknown %q", a.Problems, a.EgressIP, a.EgressAllocationID, a.EgressUnknown)
	}
	if !b.Usable() || b.EgressUnknown != "" || b.PublicIP != "203.0.113.10" {
		t.Fatalf("slot without egress tags: %+v", b)
	}
}

// Review C1: giving a slot back an egress address no slot holds never
// takes the address from another interface: AWS refuses it if anything
// uses it now.
func TestAssignEgressIPNeverReassigns(t *testing.T) {
	a, other := egressENI("10.0.1.30"), goodENI("eni-b", "us-east-2a")
	a.PrivateIpAddresses = a.PrivateIpAddresses[:1] // the egress address is gone from eni-a
	other.PrivateIpAddresses = append(other.PrivateIpAddresses, types.NetworkInterfacePrivateIpAddress{PrivateIpAddress: aws.String("10.0.1.30"), Primary: aws.Bool(false)})
	f := withEIP(newFake(a, other), nil)
	p := newProvider(f)
	if err := p.AssignEgressIP(context.Background(), "10.0.1.30", "eni-a"); err == nil {
		t.Fatal("an address another interface uses was taken from it")
	}
	if len(f.assigned) != 0 {
		t.Fatalf("assigned %+v", f.assigned)
	}
	other.PrivateIpAddresses = other.PrivateIpAddresses[:len(other.PrivateIpAddresses)-1]
	if err := p.AssignEgressIP(context.Background(), "10.0.1.30", "eni-a"); err != nil {
		t.Fatal(err)
	}
	if len(f.assigned) != 1 || aws.ToBool(f.assigned[0].AllowReassignment) {
		t.Fatalf("assigned %+v; want one call without reassignment", f.assigned)
	}
}

// Third review, 5: a DescribeAddresses refused for lack of permission is
// marked as such on the slots it degrades; another failure is not.
func TestDescribeAddressesDeniedIsMarked(t *testing.T) {
	for code, want := range map[string]bool{"UnauthorizedOperation": true, "RequestLimitExceeded": false} {
		f := withEIP(newFake(egressENI("10.0.1.30")), nil)
		f.addressErr = &smithy.GenericAPIError{Code: code, Message: "refused"}
		got := slots(t, f)["eni-a"]
		if got.EgressDenied != want || got.EgressUnknown == "" || !got.Usable() {
			t.Fatalf("%s: denied %v unknown %q problems %v", code, got.EgressDenied, got.EgressUnknown, got.Problems)
		}
	}
}

// Untracked security groups: this cluster's group tagged
// natterjack.io/untracked, admitting all traffic from everywhere and
// letting it all out and nothing else, is the only group admitting the
// internet a slot may carry: no problem here, and it marks the slot
// Untracked (the controller manages it). Anything wider or narrower than
// exactly that shape, or an open group not tagged as this cluster's
// untracked one, stays a problem.
func TestUntrackedSecurityGroupShape(t *testing.T) {
	all4 := types.IpPermission{IpProtocol: aws.String("-1"), IpRanges: []types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}
	all6 := types.IpPermission{IpProtocol: aws.String("-1"), Ipv6Ranges: []types.Ipv6Range{{CidrIpv6: aws.String("::/0")}}}
	tcp4 := types.IpPermission{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(0), ToPort: aws.Int32(65535), IpRanges: []types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}
	half := types.IpPermission{IpProtocol: aws.String("-1"), IpRanges: []types.IpRange{{CidrIp: aws.String("0.0.0.0/1")}}}
	ours := []types.Tag{tag(v1.TagCluster, cluster), tag(v1.TagUntracked, "true")}
	for name, tc := range map[string]struct {
		in, out   []types.IpPermission
		tags      []types.Tag
		untracked bool
	}{
		"all in and out":               {[]types.IpPermission{all4}, []types.IpPermission{all4}, ours, true},
		"all in and out, IPv6 too":     {[]types.IpPermission{all4, all6}, []types.IpPermission{all4, all6}, ours, true},
		"not tagged as ours":           {[]types.IpPermission{all4}, []types.IpPermission{all4}, nil, false},
		"another cluster's":            {[]types.IpPermission{all4}, []types.IpPermission{all4}, []types.Tag{tag(v1.TagCluster, "other"), tag(v1.TagUntracked, "true")}, false},
		"no egress rule":               {[]types.IpPermission{all4}, nil, ours, false},
		"TCP only":                     {[]types.IpPermission{tcp4}, []types.IpPermission{all4}, ours, false},
		"half the internet":            {[]types.IpPermission{half}, []types.IpPermission{all4}, ours, false},
		"IPv6 only":                    {[]types.IpPermission{all6}, []types.IpPermission{all4}, ours, false},
		"all, and SSH from everywhere": {[]types.IpPermission{all4, tcp4}, []types.IpPermission{all4}, ours, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := egressENI("10.0.1.30")
			e.Groups = append(e.Groups, types.GroupIdentifier{GroupId: aws.String("sg-untracked")})
			f := withEIP(newFake(e), nil)
			f.sgs["sg-untracked"] = types.SecurityGroup{GroupId: aws.String("sg-untracked"), VpcId: aws.String("vpc-1"), IpPermissions: tc.in, IpPermissionsEgress: tc.out, Tags: tc.tags}
			got := slots(t, f)["eni-a"]
			if got.Untracked != tc.untracked || got.Usable() != tc.untracked {
				t.Fatalf("untracked %v problems %v; want untracked and usable %v", got.Untracked, got.Problems, tc.untracked)
			}
			want := ""
			if tc.untracked {
				want = "sg-untracked"
			}
			if got.UntrackedGroup != want {
				t.Fatalf("untracked group %q, want %q", got.UntrackedGroup, want)
			}
		})
	}
}

// SetUntracked adds the untracked group to a slot, or takes it off,
// leaving its other groups, and calls EC2 only for a change.
func TestSetUntracked(t *testing.T) {
	e := egressENI("10.0.1.30")
	f := withEIP(newFake(e), nil)
	p := newProvider(f)
	groups := func() []string {
		var out []string
		for _, g := range f.enis["eni-a"].Groups {
			out = append(out, aws.ToString(g.GroupId))
		}
		return out
	}
	if err := p.SetUntracked(t.Context(), "eni-a", []string{"sg-untracked"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := groups(); !slices.Equal(got, []string{"sg-egress", "sg-untracked"}) {
		t.Fatalf("groups %v after adding", got)
	}
	if err := p.SetUntracked(t.Context(), "eni-a", []string{"sg-untracked"}, nil); err != nil || len(f.modified) != 1 {
		t.Fatalf("adding again: %v, %d calls", err, len(f.modified))
	}
	if err := p.SetUntracked(t.Context(), "eni-a", nil, []string{"sg-untracked"}); err != nil {
		t.Fatal(err)
	}
	if got := groups(); !slices.Equal(got, []string{"sg-egress"}) {
		t.Fatalf("groups %v after taking off", got)
	}
	// A swap is one change: the new group in, the old out.
	f.enis["eni-a"].Groups = append(f.enis["eni-a"].Groups, types.GroupIdentifier{GroupId: aws.String("sg-other")})
	calls := len(f.modified)
	if err := p.SetUntracked(t.Context(), "eni-a", []string{"sg-untracked"}, []string{"sg-other"}); err != nil {
		t.Fatal(err)
	}
	if got := groups(); !slices.Equal(got, []string{"sg-egress", "sg-untracked"}) || len(f.modified) != calls+1 {
		t.Fatalf("groups %v, %d calls, after swapping", got, len(f.modified)-calls)
	}
	f.enis["eni-a"].Groups = f.enis["eni-a"].Groups[:1]
	// EC2 refusing (an untagged group on the slot fails the policy's
	// tag condition, say) is an error, the groups unchanged.
	f.failModify = errors.New("UnauthorizedOperation")
	if err := p.SetUntracked(t.Context(), "eni-a", []string{"sg-untracked"}, nil); err == nil || !strings.Contains(err.Error(), "UnauthorizedOperation") {
		t.Fatalf("a refused change: %v", err)
	}
	if got := groups(); !slices.Equal(got, []string{"sg-egress"}) {
		t.Fatalf("groups %v after a refused change", got)
	}
	f.failModify = nil
	f.enis["eni-a"].Groups = []types.GroupIdentifier{{GroupId: aws.String("sg-untracked")}}
	if err := p.SetUntracked(t.Context(), "eni-a", nil, []string{"sg-untracked"}); err == nil {
		t.Fatal("took a slot's only security group off")
	}
}

// Every one of the cluster's untracked groups in a VPC is the cluster's
// (one per CloudFormation slots stack): a slot carrying any of them is
// untracked and usable; it is given the one tagged for its subnet, or else
// the lowest ID; taking them off takes every one off.
func TestSeveralUntrackedGroups(t *testing.T) {
	all4 := types.IpPermission{IpProtocol: aws.String("-1"), IpRanges: []types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}
	group := func(id string, tags ...types.Tag) types.SecurityGroup {
		return types.SecurityGroup{
			GroupId: aws.String(id), VpcId: aws.String("vpc-1"), IpPermissions: []types.IpPermission{all4}, IpPermissionsEgress: []types.IpPermission{all4},
			Tags: append([]types.Tag{tag(v1.TagCluster, cluster), tag(v1.TagUntracked, "true")}, tags...),
		}
	}
	e := egressENI("10.0.1.30")
	e.Groups = append(e.Groups, types.GroupIdentifier{GroupId: aws.String("sg-cccc")}, types.GroupIdentifier{GroupId: aws.String("sg-dddd")})
	f := withEIP(newFake(e), nil)
	f.sgs["sg-aaaa"] = group("sg-aaaa")
	f.sgs["sg-cccc"] = group("sg-cccc")
	f.sgs["sg-dddd"] = group("sg-dddd")
	s := slots(t, f)["eni-a"]
	if !s.Untracked || !s.Usable() || !slices.Equal(s.UntrackedOn, []string{"sg-cccc", "sg-dddd"}) {
		t.Fatalf("untracked %v on %v, problems %v; want both of the cluster's groups counted, and usable", s.Untracked, s.UntrackedOn, s.Problems)
	}
	if s.UntrackedGroup != "sg-aaaa" {
		t.Fatalf("given %q; want the lowest ID, sg-aaaa", s.UntrackedGroup)
	}
	// One tagged for the slot's subnet wins.
	f.sgs["sg-eeee"] = group("sg-eeee", tag(v1.TagSubnet, aws.ToString(e.SubnetId)))
	if got := slots(t, f)["eni-a"].UntrackedGroup; got != "sg-eeee" {
		t.Fatalf("given %q; want sg-eeee, tagged for the slot's subnet", got)
	}
	if err := newProvider(f).SetUntracked(t.Context(), "eni-a", nil, s.UntrackedOn); err != nil {
		t.Fatal(err)
	}
	s = slots(t, f)["eni-a"]
	if s.Untracked || !slices.Equal(s.Groups, []string{"sg-egress"}) || len(f.modified) != 1 {
		t.Fatalf("after taking them off: untracked %v, groups %v, %d calls", s.Untracked, s.Groups, len(f.modified))
	}
}

// FixedPublic is a public address no egress move takes off the slot: one on
// its primary address, or any IPv6 address or prefix. An egress slot whose
// Elastic IP is on its egress address has none.
func TestSlotFixedPublic(t *testing.T) {
	f := withEIP(newFake(egressENI("10.0.1.30")), &cloud.Association{Slot: "eni-a", PrivateIP: "10.0.1.30"})
	if got := slots(t, f)["eni-a"]; got.FixedPublic {
		t.Fatalf("an egress slot with its Elastic IP on its egress address: FixedPublic, %+v", got)
	}
	if got := slots(t, newFake(goodENI("eni-a", "us-east-2a")))["eni-a"]; !got.FixedPublic {
		t.Fatalf("a slot with a public address on its primary address: not FixedPublic, %+v", got)
	}
	e := egressENI("10.0.1.30")
	e.Ipv6Addresses = []types.NetworkInterfaceIpv6Address{{Ipv6Address: aws.String("2600:1f14::10")}}
	if got := slots(t, withEIP(newFake(e), nil))["eni-a"]; !got.FixedPublic {
		t.Fatalf("a slot with an IPv6 address: not FixedPublic, %+v", got)
	}
	e = egressENI("10.0.1.30")
	e.Ipv6Prefixes = []types.Ipv6PrefixSpecification{{Ipv6Prefix: aws.String("2600:1f14::/80")}}
	if got := slots(t, withEIP(newFake(e), nil))["eni-a"]; !got.FixedPublic {
		t.Fatalf("a slot with an IPv6 prefix: not FixedPublic, %+v", got)
	}
}
