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
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/smithy-go"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

const (
	tgARN = "arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/natterjack/0123456789abcdef"
	lbARN = "arn:aws:elasticloadbalancing:us-east-2:111122223333:loadbalancer/gwy/natterjack/0123456789abcdef"
)

// fakeELB is a target group of IP targets over GENEVE behind one Gateway
// Load Balancer in two zones.
type fakeELB struct {
	targetType elbtypes.TargetTypeEnum
	protocol   elbtypes.ProtocolEnum
	targets    map[string]elbtypes.TargetHealthStateEnum
	reasons    map[string]elbtypes.TargetHealthReasonEnum
	delay      string
	noLB       bool
	registered [][]string
	err        error
}

func newELB() *fakeELB {
	return &fakeELB{
		targetType: elbtypes.TargetTypeEnumIp, protocol: elbtypes.ProtocolEnumGeneve, delay: "20",
		targets: map[string]elbtypes.TargetHealthStateEnum{"10.0.1.20": elbtypes.TargetHealthStateEnumHealthy, "10.0.2.20": elbtypes.TargetHealthStateEnumDraining},
	}
}

func (f *fakeELB) DescribeTargetGroups(_ context.Context, in *elb.DescribeTargetGroupsInput, _ ...func(*elb.Options)) (*elb.DescribeTargetGroupsOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !slices.Equal(in.TargetGroupArns, []string{tgARN}) {
		return &elb.DescribeTargetGroupsOutput{}, nil
	}
	tg := elbtypes.TargetGroup{TargetGroupArn: aws.String(tgARN), TargetType: f.targetType, Protocol: f.protocol}
	if !f.noLB {
		tg.LoadBalancerArns = []string{lbARN}
	}
	return &elb.DescribeTargetGroupsOutput{TargetGroups: []elbtypes.TargetGroup{tg}}, nil
}

func (f *fakeELB) DescribeTargetGroupAttributes(context.Context, *elb.DescribeTargetGroupAttributesInput, ...func(*elb.Options)) (*elb.DescribeTargetGroupAttributesOutput, error) {
	return &elb.DescribeTargetGroupAttributesOutput{Attributes: []elbtypes.TargetGroupAttribute{
		{Key: aws.String("stickiness.enabled"), Value: aws.String("false")},
		{Key: aws.String("deregistration_delay.timeout_seconds"), Value: aws.String(f.delay)},
	}}, nil
}

func (f *fakeELB) DescribeTargetHealth(context.Context, *elb.DescribeTargetHealthInput, ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error) {
	out := &elb.DescribeTargetHealthOutput{}
	for _, ip := range slices.Sorted(maps.Keys(f.targets)) {
		out.TargetHealthDescriptions = append(out.TargetHealthDescriptions, elbtypes.TargetHealthDescription{
			Target: &elbtypes.TargetDescription{Id: aws.String(ip)}, TargetHealth: &elbtypes.TargetHealth{State: f.targets[ip], Reason: f.reasons[ip]},
		})
	}
	return out, nil
}

func (f *fakeELB) DescribeLoadBalancers(_ context.Context, in *elb.DescribeLoadBalancersInput, _ ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	if !slices.Equal(in.LoadBalancerArns, []string{lbARN}) {
		return &elb.DescribeLoadBalancersOutput{}, nil
	}
	return &elb.DescribeLoadBalancersOutput{LoadBalancers: []elbtypes.LoadBalancer{{
		LoadBalancerArn: aws.String(lbARN),
		AvailabilityZones: []elbtypes.AvailabilityZone{
			{ZoneName: aws.String("us-east-2a"), SubnetId: aws.String("subnet-gwlb-us-east-2a")},
			{ZoneName: aws.String("us-east-2b"), SubnetId: aws.String("subnet-gwlb-us-east-2b")},
		},
	}}}, nil
}

func (f *fakeELB) RegisterTargets(_ context.Context, in *elb.RegisterTargetsInput, _ ...func(*elb.Options)) (*elb.RegisterTargetsOutput, error) {
	var ips []string
	for _, t := range in.Targets {
		ips = append(ips, aws.ToString(t.Id))
		if t.Port != nil {
			return nil, errors.New("a GENEVE target takes the group's port")
		}
	}
	f.registered = append(f.registered, ips)
	return &elb.RegisterTargetsOutput{}, nil
}

func (f *fakeELB) DeregisterTargets(context.Context, *elb.DeregisterTargetsInput, ...func(*elb.Options)) (*elb.DeregisterTargetsOutput, error) {
	return &elb.DeregisterTargetsOutput{}, nil
}

// gwlbENI is a network interface of type it in subnet, with its primary
// address ip, as AWS lists a Gateway Load Balancer's own interface (type
// gateway_load_balancer) or an endpoint's (gateway_load_balancer_endpoint).
func gwlbENI(id string, it types.NetworkInterfaceType, subnet, zone, ip string) *types.NetworkInterface {
	return &types.NetworkInterface{
		NetworkInterfaceId: aws.String(id), InterfaceType: it, SubnetId: aws.String(subnet), AvailabilityZone: aws.String(zone),
		VpcId: aws.String("vpc-1"), PrivateIpAddress: aws.String(ip), RequesterManaged: aws.Bool(true),
		Description:        aws.String("ELB gwy/natterjack/0123456789abcdef"),
		PrivateIpAddresses: []types.NetworkInterfacePrivateIpAddress{{PrivateIpAddress: aws.String(ip), Primary: aws.Bool(true)}},
	}
}

// lbFake is an EC2 holding the load balancer's interface in each of its two
// subnets, and interfaces that are not its own beside them.
func lbFake() *fakeEC2 {
	slot := goodENI("eni-slot", "us-east-2a")
	slot.SubnetId, slot.PrivateIpAddress = aws.String("subnet-gwlb-us-east-2a"), aws.String("10.0.1.10")
	return newFake(
		gwlbENI("eni-gwlb-a", types.NetworkInterfaceTypeGatewayLoadBalancer, "subnet-gwlb-us-east-2a", "us-east-2a", "10.0.1.5"),
		gwlbENI("eni-gwlb-b", types.NetworkInterfaceTypeGatewayLoadBalancer, "subnet-gwlb-us-east-2b", "us-east-2b", "10.0.2.5"),
		// Beside it in its subnet: a slot, and an endpoint. Neither sends
		// the load balancer's GENEVE.
		slot,
		gwlbENI("eni-gwlbe-a", types.NetworkInterfaceTypeGatewayLoadBalancerEndpoint, "subnet-gwlb-us-east-2a", "us-east-2a", "10.0.1.6"),
		// Another load balancer's interface in a subnet this one is not in.
		gwlbENI("eni-gwlb-other", types.NetworkInterfaceTypeGatewayLoadBalancer, "subnet-other-us-east-2a", "us-east-2a", "10.0.9.5"),
	)
}

func TestLoadBalancerState(t *testing.T) {
	ec := lbFake()
	p := newProvider(ec).LoadBalancing(newELB())
	st, err := p.LoadBalancerState(context.Background(), tgARN)
	if err != nil {
		t.Fatal(err)
	}
	if st.Registered["10.0.1.20"] != "healthy" || st.Registered["10.0.2.20"] != "draining" || len(st.Registered) != 2 {
		t.Fatalf("registered %v", st.Registered)
	}
	if st.DeregistrationDelay != 20*time.Second {
		t.Fatalf("deregistration delay %s, want 20s", st.DeregistrationDelay)
	}
	// Only the load balancer's own interface addresses, one host each, per
	// zone: never its subnets, whose other hosts could forge its GENEVE.
	want := map[string][]string{"us-east-2a": {"10.0.1.5/32"}, "us-east-2b": {"10.0.2.5/32"}}
	if !maps.EqualFunc(st.Sources, want, slices.Equal) {
		t.Fatalf("sources %v; want %v", st.Sources, want)
	}
	filters := map[string][]string{}
	for _, f := range ec.lastFilters {
		filters[aws.ToString(f.Name)] = f.Values
	}
	if !slices.Equal(filters["interface-type"], []string{"gateway_load_balancer"}) || !slices.Equal(filters["subnet-id"], []string{"subnet-gwlb-us-east-2a", "subnet-gwlb-us-east-2b"}) || len(filters) != 2 {
		t.Fatalf("listed interfaces with %v; want the load balancer's type in its subnets", filters)
	}
	if !aws.ToBool(ec.lastManaged) {
		t.Fatal("managed interfaces not asked for: an account that hides them would give no sources")
	}
}

// Every IPv4 address on the load balancer's interface is a source; none of
// its interfaces' neighbors is.
func TestLoadBalancerSourcesTakeEveryAddressOfItsInterface(t *testing.T) {
	ec := lbFake()
	e := ec.enis["eni-gwlb-a"]
	e.PrivateIpAddresses = append(e.PrivateIpAddresses, types.NetworkInterfacePrivateIpAddress{PrivateIpAddress: aws.String("10.0.1.7")})
	st, err := newProvider(ec).LoadBalancing(newELB()).LoadBalancerState(context.Background(), tgARN)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.Sources["us-east-2a"], []string{"10.0.1.5/32", "10.0.1.7/32"}) {
		t.Fatalf("zone a sources %v", st.Sources["us-east-2a"])
	}
}

// A zone whose load balancer interface is not listed (yet) has no sources,
// so its gateways take GENEVE from nobody, rather than from its subnet.
func TestLoadBalancerStateWithoutItsInterfaces(t *testing.T) {
	for name, ec := range map[string]*fakeEC2{
		"none":        newFake(),
		"zone b only": newFake(gwlbENI("eni-gwlb-b", types.NetworkInterfaceTypeGatewayLoadBalancer, "subnet-gwlb-us-east-2b", "us-east-2b", "10.0.2.5")),
		"no address":  newFake(gwlbENI("eni-gwlb-a", types.NetworkInterfaceTypeGatewayLoadBalancer, "subnet-gwlb-us-east-2a", "us-east-2a", "")),
	} {
		st, err := newProvider(ec).LoadBalancing(newELB()).LoadBalancerState(context.Background(), tgARN)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(st.Sources["us-east-2a"]) != 0 {
			t.Errorf("%s: zone a sources %v; want none", name, st.Sources["us-east-2a"])
		}
		if name == "zone b only" && !slices.Equal(st.Sources["us-east-2b"], []string{"10.0.2.5/32"}) {
			t.Errorf("%s: zone b sources %v", name, st.Sources["us-east-2b"])
		}
	}
}

// A failed interface listing fails the read: the planner then keeps what
// the gateways have rather than act on a guess.
func TestLoadBalancerStateWhenInterfacesCannotBeListed(t *testing.T) {
	ec := lbFake()
	ec.describeENIErr = &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "not allowed"}
	if _, err := newProvider(ec).LoadBalancing(newELB()).LoadBalancerState(context.Background(), tgARN); err == nil || !strings.Contains(err.Error(), "UnauthorizedOperation") {
		t.Fatalf("read with interfaces unlisted: %v", err)
	}
}

func TestLoadBalancerStateRefusesTheWrongTargetGroup(t *testing.T) {
	for name, mutate := range map[string]func(*fakeELB){
		"instance targets": func(f *fakeELB) { f.targetType = elbtypes.TargetTypeEnumInstance },
		"not GENEVE":       func(f *fakeELB) { f.protocol = elbtypes.ProtocolEnumTcp },
	} {
		f := newELB()
		mutate(f)
		if _, err := newProvider(newFake()).LoadBalancing(f).LoadBalancerState(context.Background(), tgARN); !errors.Is(err, cloud.ErrUnusableTargetGroup) {
			t.Errorf("%s: %v; want an unusable target group", name, err)
		}
	}
	// The API's own not-found error is not found too; a throttle is not.
	f := newELB()
	f.err = &smithy.GenericAPIError{Code: "TargetGroupNotFound", Message: "One or more target groups not found"}
	if _, err := newProvider(newFake()).LoadBalancing(f).LoadBalancerState(context.Background(), tgARN); !errors.Is(err, cloud.ErrNotFound) {
		t.Errorf("TargetGroupNotFound: %v; want not found", err)
	}
	f.err = &smithy.GenericAPIError{Code: "Throttling", Message: "Rate exceeded"}
	if _, err := newProvider(newFake()).LoadBalancing(f).LoadBalancerState(context.Background(), tgARN); err == nil || errors.Is(err, cloud.ErrNotFound) || errors.Is(err, cloud.ErrUnusableTargetGroup) {
		t.Errorf("Throttling: %v; want a transient error", err)
	}
	if _, err := newProvider(newFake()).LoadBalancing(newELB()).LoadBalancerState(context.Background(), "arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/other/fedcba9876543210"); !errors.Is(err, cloud.ErrNotFound) {
		t.Errorf("a missing target group: %v, want not found", err)
	}
	if _, err := newProvider(newFake()).LoadBalancerState(context.Background(), tgARN); err == nil {
		t.Error("read without a load balancing client")
	}
}

// A target group not yet behind a load balancer has no sources.
func TestLoadBalancerStateWithoutALoadBalancer(t *testing.T) {
	f := newELB()
	f.noLB = true
	st, err := newProvider(newFake()).LoadBalancing(f).LoadBalancerState(context.Background(), tgARN)
	if err != nil || len(st.Sources) != 0 || len(st.Registered) != 2 {
		t.Fatalf("state %+v, %v", st, err)
	}
}

func TestRegisterTargetsByIP(t *testing.T) {
	f := newELB()
	if err := newProvider(newFake()).LoadBalancing(f).RegisterTargets(context.Background(), tgARN, []string{"10.0.1.20", "10.0.1.21"}); err != nil {
		t.Fatal(err)
	}
	if len(f.registered) != 1 || !slices.Equal(f.registered[0], []string{"10.0.1.20", "10.0.1.21"}) {
		t.Fatalf("registered %v", f.registered)
	}
}

// A slot's target address comes from its tag; its secondary addresses from
// the interface.
func TestSlotTargetAddresses(t *testing.T) {
	e := goodENI("eni-a", "us-east-2a")
	e.TagSet = append(e.TagSet, tag(v1.TagTargetIP, "10.0.1.20"))
	e.PrivateIpAddresses = []types.NetworkInterfacePrivateIpAddress{
		{PrivateIpAddress: e.PrivateIpAddress, Primary: aws.Bool(true)},
		{PrivateIpAddress: aws.String("10.0.1.20"), Primary: aws.Bool(false)},
		{PrivateIpAddress: aws.String("10.0.1.21"), Primary: aws.Bool(false)},
	}
	got := slots(t, newFake(e))["eni-a"]
	if got.TargetIP != "10.0.1.20" || !slices.Equal(got.SecondaryIPs, []string{"10.0.1.20", "10.0.1.21"}) {
		t.Fatalf("target %q, secondary %v", got.TargetIP, got.SecondaryIPs)
	}
}

// Moving a target address takes it off the slot that held it, in one call.
func TestMoveTargetIP(t *testing.T) {
	from, to := goodENI("eni-a", "us-east-2a"), goodENI("eni-b", "us-east-2a")
	from.PrivateIpAddresses = []types.NetworkInterfacePrivateIpAddress{{PrivateIpAddress: aws.String("10.0.1.20")}}
	f := newFake(from, to)
	if err := newProvider(f).MoveTargetIP(context.Background(), "10.0.1.20", "eni-b"); err != nil {
		t.Fatal(err)
	}
	if len(f.assigned) != 1 || !aws.ToBool(f.assigned[0].AllowReassignment) {
		t.Fatalf("assigned %+v; want one reassignment", f.assigned)
	}
	if len(from.PrivateIpAddresses) != 0 || len(to.PrivateIpAddresses) != 1 {
		t.Fatalf("address on %v and %v; want it moved", from.PrivateIpAddresses, to.PrivateIpAddresses)
	}
}

// Unused is registered unless ELBv2 says the target is not: Target.NotInUse
// (no listener uses the group, or the zone is not enabled) is a registered
// target, kept so it can be deregistered; Target.NotRegistered is not one.
func TestUnusedTargetsByReason(t *testing.T) {
	f := newELB()
	f.targets = map[string]elbtypes.TargetHealthStateEnum{
		"10.0.1.20": elbtypes.TargetHealthStateEnumUnused, "10.0.1.21": elbtypes.TargetHealthStateEnumUnused,
		"10.0.1.22": elbtypes.TargetHealthStateEnumUnused, "10.0.1.23": elbtypes.TargetHealthStateEnumUnhealthyDraining,
	}
	f.reasons = map[string]elbtypes.TargetHealthReasonEnum{
		"10.0.1.20": elbtypes.TargetHealthReasonEnumNotInUse, "10.0.1.21": elbtypes.TargetHealthReasonEnumNotRegistered,
		"10.0.1.22": elbtypes.TargetHealthReasonEnumIpUnusable, "10.0.1.23": elbtypes.TargetHealthReasonEnumDeregistrationInProgress,
	}
	st, err := newProvider(lbFake()).LoadBalancing(f).LoadBalancerState(context.Background(), tgARN)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"10.0.1.20": "unused", "10.0.1.22": "unused", "10.0.1.23": "unhealthy.draining"}
	if !maps.Equal(st.Registered, want) {
		t.Fatalf("registered %v; want %v", st.Registered, want)
	}
	for ip, state := range st.Registered {
		if want := state != "unhealthy.draining"; cloud.TargetInService(state) != want {
			t.Errorf("%s (%s) in service %v; want %v", ip, state, !want, want)
		}
	}
}
