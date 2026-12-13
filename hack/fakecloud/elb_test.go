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

package main

import (
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
	awsprovider "github.com/Tessarac-LLC/natterjack/internal/cloud/aws"
)

const (
	fakeTG = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/natterjack/0123456789abcdef"
	fakeLB = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/gwy/natterjack/0123456789abcdef"
)

// lbProvider is the AWS provider, EC2 and Elastic Load Balancing clients
// both, talking to the fake with a load balancer in front of two slots.
func lbProvider(t *testing.T) (*awsprovider.Provider, *EC2, *ec2.Client) {
	t.Helper()
	cfg := testConfig()
	cfg.Slots[0].TargetIP = "10.250.1.20"
	cfg.Slots[0].Tags[v1.TagTargetIP] = "10.250.1.20"
	cfg.Slots[1].TargetIP = "10.250.2.20"
	cfg.LoadBalancer = &LoadBalancer{ARN: fakeLB, TargetGroupARN: fakeTG, Subnets: []string{"subnet-a", "subnet-b"}, DeregistrationDelay: 20, HealthCheckPort: 6088}
	cfg.Subnets[0].GWLBAddress = "10.250.1.5"
	cfg.Subnets[1].GWLBAddress = "10.250.2.5"
	fake, err := NewEC2(cfg, &recordLinks{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	ec := ec2.New(ec2.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}})
	p := awsprovider.New(ec, "e2e").
		LoadBalancing(elb.New(elb.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}}))
	return p, fake, ec
}

// The provider reads the fake's target group, registers in it and moves
// target addresses, through the real SDK clients: the fake speaks the
// Query API as EC2 and Elastic Load Balancing do.
func TestLoadBalancerThroughTheSDK(t *testing.T) {
	p, fake, _ := lbProvider(t)
	ctx := t.Context()
	if err := p.RegisterTargets(ctx, fakeTG, []string{"10.250.1.20", "10.250.2.20"}); err != nil {
		t.Fatal(err)
	}
	fake.SetHealth("10.250.1.20", "healthy")
	st, err := p.LoadBalancerState(ctx, fakeTG)
	if err != nil {
		t.Fatal(err)
	}
	if st.Registered["10.250.1.20"] != "healthy" || st.Registered["10.250.2.20"] != "initial" || len(st.Registered) != 2 {
		t.Fatalf("registered %v", st.Registered)
	}
	if st.DeregistrationDelay != 20*time.Second {
		t.Fatalf("deregistration delay %s", st.DeregistrationDelay)
	}
	// The load balancer's own interface in each zone, never the subnet it
	// shares with the slots.
	if !slices.Equal(st.Sources["zone-a"], []string{"10.250.1.5/32"}) || !slices.Equal(st.Sources["zone-b"], []string{"10.250.2.5/32"}) || len(st.Sources) != 2 {
		t.Fatalf("sources %v", st.Sources)
	}
	if err := p.DeregisterTargets(ctx, fakeTG, []string{"10.250.2.20"}); err != nil {
		t.Fatal(err)
	}
	if got := fake.Targets(); !slices.Equal(got, []string{"10.250.1.20"}) {
		t.Fatalf("targets %v after deregistering one", got)
	}

	slots, err := p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	a1 := bySlot(slots)["eni-a1"]
	if a1.TargetIP != "10.250.1.20" || !slices.Equal(a1.SecondaryIPs, []string{"10.250.1.20"}) {
		t.Fatalf("eni-a1 target %q, secondary %v", a1.TargetIP, a1.SecondaryIPs)
	}
	if err := p.MoveTargetIP(ctx, "10.250.1.20", "eni-other"); err != nil {
		t.Fatal(err)
	}
	if got := fake.HolderOf("10.250.1.20"); got != "eni-other" {
		t.Fatalf("the address is on %q; want eni-other", got)
	}
	// ELBv2 answers an unknown group with TargetGroupNotFound, an error, not
	// an empty list: it is not found all the same.
	if _, err := p.LoadBalancerState(ctx, "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/other/fedcba9876543210"); !errors.Is(err, cloud.ErrNotFound) {
		t.Fatalf("an unknown target group read: %v; want not found", err)
	}
}

// The load balancer's interfaces are listed as EC2 lists them, only by
// type and subnet, never as slots; a subnet without gwlbAddress has none.
func TestLoadBalancerInterfaces(t *testing.T) {
	p, fake, ec := lbProvider(t)
	ctx := t.Context()
	fake.cfg.Subnets[1].GWLBAddress = ""
	st, err := p.LoadBalancerState(ctx, fakeTG)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.Sources["zone-a"], []string{"10.250.1.5/32"}) || len(st.Sources["zone-b"]) != 0 {
		t.Fatalf("sources %v; want zone a's interface only", st.Sources)
	}
	slots, err := p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range slots {
		if strings.HasPrefix(s.ID, "eni-gwlb") {
			t.Fatalf("the load balancer's interface %s discovered as a slot", s.ID)
		}
	}
	out, err := ec.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{Filters: []ec2types.Filter{
		{Name: aws.String("interface-type"), Values: []string{"gateway_load_balancer"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.NetworkInterfaces) != 1 {
		t.Fatalf("%d load balancer interfaces; want one", len(out.NetworkInterfaces))
	}
	e := out.NetworkInterfaces[0]
	if e.InterfaceType != ec2types.NetworkInterfaceTypeGatewayLoadBalancer || aws.ToString(e.SubnetId) != "subnet-a" || aws.ToString(e.PrivateIpAddress) != "10.250.1.5" ||
		!aws.ToBool(e.RequesterManaged) || len(e.TagSet) != 0 {
		t.Fatalf("load balancer interface %+v", e)
	}
}

func TestGWLBAddressValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"no load balancer":        func(c *Config) { c.LoadBalancer = nil },
		"not a load balancer one": func(c *Config) { c.Subnets[2].GWLBAddress = "10.250.3.5" },
		"outside the subnet":      func(c *Config) { c.Subnets[0].GWLBAddress = "10.250.2.5" },
		"the network address":     func(c *Config) { c.Subnets[0].GWLBAddress = "10.250.1.0" },
		"not an address":          func(c *Config) { c.Subnets[0].GWLBAddress = "10.250.1.0/24" },
		"IPv6":                    func(c *Config) { c.Subnets[0].GWLBAddress = "2600:1f18::5" },
		"a slot's address":        func(c *Config) { c.Subnets[0].GWLBAddress = "10.250.1.10" },
		"a slot's target address": func(c *Config) { c.Subnets[0].GWLBAddress = "10.250.1.20" },
	} {
		cfg := testConfig()
		cfg.Slots[0].TargetIP = "10.250.1.20"
		cfg.LoadBalancer = &LoadBalancer{ARN: fakeLB, TargetGroupARN: fakeTG, Subnets: []string{"subnet-a", "subnet-b"}}
		cfg.Subnets[0].GWLBAddress = "10.250.1.5"
		mutate(&cfg)
		if name == "no load balancer" {
			cfg.Subnets[0].GWLBAddress = "10.250.1.5"
		}
		if _, err := NewEC2(cfg, &recordLinks{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
