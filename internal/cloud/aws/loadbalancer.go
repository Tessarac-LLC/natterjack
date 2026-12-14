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
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/smithy-go"

	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// ELBv2 is the subset of the Elastic Load Balancing API the provider uses
// for the GatewayLoadBalancer route mode: reads, and target registration in
// the pool's target group (LoadBalancerPolicy).
type ELBv2 interface {
	DescribeTargetGroups(context.Context, *elb.DescribeTargetGroupsInput, ...func(*elb.Options)) (*elb.DescribeTargetGroupsOutput, error)
	DescribeTargetGroupAttributes(context.Context, *elb.DescribeTargetGroupAttributesInput, ...func(*elb.Options)) (*elb.DescribeTargetGroupAttributesOutput, error)
	DescribeTargetHealth(context.Context, *elb.DescribeTargetHealthInput, ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error)
	DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error)
	RegisterTargets(context.Context, *elb.RegisterTargetsInput, ...func(*elb.Options)) (*elb.RegisterTargetsOutput, error)
	DeregisterTargets(context.Context, *elb.DeregisterTargetsInput, ...func(*elb.Options)) (*elb.DeregisterTargetsOutput, error)
}

// LoadBalancing gives the provider an Elastic Load Balancing client, for
// pools in the GatewayLoadBalancer route mode.
func (p *Provider) LoadBalancing(c ELBv2) *Provider {
	p.elb = c
	return p
}

var _ cloud.LoadBalancer = (*Provider)(nil)

var errNoLoadBalancing = errors.New("the controller has no Elastic Load Balancing client")

// LoadBalancerState implements cloud.LoadBalancer.
func (p *Provider) LoadBalancerState(ctx context.Context, arn string) (cloud.LoadBalancerState, error) {
	st := cloud.LoadBalancerState{Registered: map[string]string{}, Sources: map[string][]string{}}
	if p.elb == nil {
		return st, errNoLoadBalancing
	}
	groups, err := p.elb.DescribeTargetGroups(ctx, &elb.DescribeTargetGroupsInput{TargetGroupArns: []string{arn}})
	var api smithy.APIError
	if errors.As(err, &api) && api.ErrorCode() == "TargetGroupNotFound" {
		return st, fmt.Errorf("target group %s: %w: %w", arn, cloud.ErrNotFound, err)
	}
	if err != nil {
		return st, fmt.Errorf("describe target group: %w", err)
	}
	if len(groups.TargetGroups) != 1 {
		return st, fmt.Errorf("target group %s: %w", arn, cloud.ErrNotFound)
	}
	tg := groups.TargetGroups[0]
	if tg.TargetType != elbtypes.TargetTypeEnumIp || tg.Protocol != elbtypes.ProtocolEnumGeneve {
		return st, fmt.Errorf("%w: %s has %s targets over %s; a gateway pool needs IP targets over GENEVE", cloud.ErrUnusableTargetGroup, arn, tg.TargetType, tg.Protocol)
	}
	health, err := p.elb.DescribeTargetHealth(ctx, &elb.DescribeTargetHealthInput{TargetGroupArn: aws.String(arn)})
	if err != nil {
		return st, fmt.Errorf("describe target health: %w", err)
	}
	// Called without targets, DescribeTargetHealth describes the group's
	// registered targets. ELBv2's reason Target.NotRegistered ("The target
	// is not registered with the target group") marks one that is not,
	// should it be listed: it is left out. Unused for any other reason is a
	// registered target.
	for _, d := range health.TargetHealthDescriptions {
		if d.Target == nil {
			continue
		}
		state := ""
		if h := d.TargetHealth; h != nil {
			if h.Reason == elbtypes.TargetHealthReasonEnumNotRegistered {
				continue
			}
			state = string(h.State)
		}
		st.Registered[aws.ToString(d.Target.Id)] = state
	}
	attrs, err := p.elb.DescribeTargetGroupAttributes(ctx, &elb.DescribeTargetGroupAttributesInput{TargetGroupArn: aws.String(arn)})
	if err != nil {
		return st, fmt.Errorf("describe target group attributes: %w", err)
	}
	for _, a := range attrs.Attributes {
		if aws.ToString(a.Key) == "deregistration_delay.timeout_seconds" {
			if s, err := strconv.Atoi(aws.ToString(a.Value)); err == nil && s >= 0 {
				st.DeregistrationDelay = time.Duration(s) * time.Second
			}
		}
	}
	if len(tg.LoadBalancerArns) == 0 {
		// No load balancer yet: nothing sends to the targets.
		return st, nil
	}
	lbs, err := p.elb.DescribeLoadBalancers(ctx, &elb.DescribeLoadBalancersInput{LoadBalancerArns: tg.LoadBalancerArns})
	if err != nil {
		return st, fmt.Errorf("describe load balancer: %w", err)
	}
	// The load balancer's encapsulated traffic comes from its own network
	// interface in each zone (AWS: "one network interface per zone"), which
	// EC2 lists with interface type gateway_load_balancer in the subnet the
	// load balancer was given for that zone. The gateway takes GENEVE from
	// those addresses only, never from their subnet: any other host there
	// could send GENEVE carrying another flow's inner header and receive
	// that flow's replies.
	//
	// The interface's description holds the load balancer's name, but in no
	// documented format, so it is not used to tell this load balancer from
	// another in the same subnets: the interfaces of every Gateway Load
	// Balancer in these subnets are sources.
	zoneOf := map[string]string{}
	var subnets []string
	for _, lb := range lbs.LoadBalancers {
		for _, az := range lb.AvailabilityZones {
			if id := aws.ToString(az.SubnetId); id != "" {
				zoneOf[id] = aws.ToString(az.ZoneName)
				subnets = append(subnets, id)
			}
		}
	}
	if len(subnets) == 0 {
		return st, nil
	}
	pager := ec2.NewDescribeNetworkInterfacesPaginator(p.ec2, &ec2.DescribeNetworkInterfacesInput{
		Filters: []types.Filter{
			{Name: aws.String("interface-type"), Values: []string{string(types.NetworkInterfaceTypeGatewayLoadBalancer)}},
			{Name: aws.String("subnet-id"), Values: unique(subnets)},
		},
		// An account can hide interfaces that AWS services manage; the load
		// balancer's are what is wanted here.
		IncludeManagedResources: aws.Bool(true),
	})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return st, fmt.Errorf("list the load balancer's network interfaces: %w", err)
		}
		for _, e := range page.NetworkInterfaces {
			zone := zoneOf[aws.ToString(e.SubnetId)]
			if zone == "" || e.InterfaceType != types.NetworkInterfaceTypeGatewayLoadBalancer {
				continue
			}
			for _, ip := range interfaceIPv4s(e) {
				st.Sources[zone] = append(st.Sources[zone], netip.PrefixFrom(ip, 32).String())
			}
		}
	}
	for z := range st.Sources {
		slices.Sort(st.Sources[z])
		st.Sources[z] = slices.Compact(st.Sources[z])
	}
	return st, nil
}

// interfaceIPv4s are an interface's private IPv4 addresses, primary and
// secondary.
func interfaceIPv4s(e types.NetworkInterface) []netip.Addr {
	var out []netip.Addr
	add := func(s string) {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	add(aws.ToString(e.PrivateIpAddress))
	for _, a := range e.PrivateIpAddresses {
		add(aws.ToString(a.PrivateIpAddress))
	}
	return out
}

func targets(ips []string) []elbtypes.TargetDescription {
	out := make([]elbtypes.TargetDescription, len(ips))
	for i, ip := range ips {
		out[i] = elbtypes.TargetDescription{Id: aws.String(ip)}
	}
	return out
}

// RegisterTargets implements cloud.LoadBalancer.
func (p *Provider) RegisterTargets(ctx context.Context, arn string, ips []string) error {
	if p.elb == nil {
		return errNoLoadBalancing
	}
	if _, err := p.elb.RegisterTargets(ctx, &elb.RegisterTargetsInput{TargetGroupArn: aws.String(arn), Targets: targets(ips)}); err != nil {
		return fmt.Errorf("register targets: %w", err)
	}
	return nil
}

// DeregisterTargets implements cloud.LoadBalancer.
func (p *Provider) DeregisterTargets(ctx context.Context, arn string, ips []string) error {
	if p.elb == nil {
		return errNoLoadBalancing
	}
	if _, err := p.elb.DeregisterTargets(ctx, &elb.DeregisterTargetsInput{TargetGroupArn: aws.String(arn), Targets: targets(ips)}); err != nil {
		return fmt.Errorf("deregister targets: %w", err)
	}
	return nil
}

// MoveTargetIP implements cloud.LoadBalancer: the address leaves whichever
// interface of the subnet holds it in the same call.
func (p *Provider) MoveTargetIP(ctx context.Context, ip, slotID string) error {
	_, err := p.ec2.AssignPrivateIpAddresses(ctx, &ec2.AssignPrivateIpAddressesInput{
		NetworkInterfaceId: aws.String(slotID),
		PrivateIpAddresses: []string{ip},
		AllowReassignment:  aws.Bool(true),
	})
	if err != nil {
		return fmt.Errorf("assign %s to %s: %w", ip, slotID, err)
	}
	return nil
}

var _ cloud.EgressMover = (*Provider)(nil)

// MoveEgressIP implements cloud.EgressMover: the address leaves whichever
// interface of the subnet holds it in the same call. Its Elastic IP stays
// where it was associated until AssociateEgressIP moves it (measured on
// AWS: test/gwlb-proto/RESULTS.md, sections 5 and 6).
func (p *Provider) MoveEgressIP(ctx context.Context, ip, slotID string) error {
	_, err := p.ec2.AssignPrivateIpAddresses(ctx, &ec2.AssignPrivateIpAddressesInput{
		NetworkInterfaceId: aws.String(slotID),
		PrivateIpAddresses: []string{ip},
		AllowReassignment:  aws.Bool(true),
	})
	if err != nil {
		return fmt.Errorf("assign %s to %s: %w", ip, slotID, err)
	}
	return nil
}

// AssignEgressIP implements cloud.EgressMover: no reassignment, so an
// address another interface of the subnet now uses is refused, never taken
// from it. Any error is a refusal; measured on AWS (us-east-1, 2026-12-13),
// an address another interface holds, as a secondary or its primary, fails
// with InvalidParameterValue, "[<ip>] assigned, but move is not allowed.",
// and stays where it is.
func (p *Provider) AssignEgressIP(ctx context.Context, ip, slotID string) error {
	_, err := p.ec2.AssignPrivateIpAddresses(ctx, &ec2.AssignPrivateIpAddressesInput{
		NetworkInterfaceId: aws.String(slotID),
		PrivateIpAddresses: []string{ip},
		AllowReassignment:  aws.Bool(false),
	})
	if err != nil {
		return fmt.Errorf("assign %s to %s: %w", ip, slotID, err)
	}
	return nil
}

// AssociateEgressIP implements cloud.EgressMover.
func (p *Provider) AssociateEgressIP(ctx context.Context, allocationID, ip, slotID string) error {
	_, err := p.ec2.AssociateAddress(ctx, &ec2.AssociateAddressInput{
		AllocationId:       aws.String(allocationID),
		NetworkInterfaceId: aws.String(slotID),
		PrivateIpAddress:   aws.String(ip),
		AllowReassociation: aws.Bool(true),
	})
	if err != nil {
		return fmt.Errorf("associate %s with %s on %s: %w", allocationID, ip, slotID, err)
	}
	return nil
}
