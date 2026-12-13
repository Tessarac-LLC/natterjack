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
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
	awsprovider "github.com/Tessarac-LLC/natterjack/internal/cloud/aws"
)

type recordLinks struct {
	mu    sync.Mutex
	calls []string
}

func (l *recordLinks) Attach(s *Slot, in *Instance) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "attach "+s.ID+" "+in.Node)
	return nil
}

func (l *recordLinks) Detach(s *Slot) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "detach "+s.ID)
	return nil
}

func (l *recordLinks) RepointNAT64(subnet string, s *Slot) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "nat64 "+subnet+" "+s.ID)
	return nil
}

func (l *recordLinks) RepointDefault(subnet string, s *Slot) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "default "+subnet+" "+s.ID)
	return nil
}

func (l *recordLinks) MoveAddress(ip string, s *Slot) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "address "+ip+" "+s.ID)
	return nil
}

func (l *recordLinks) SetEgress(ip string, live bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, fmt.Sprintf("egress %s %v", ip, live))
	return nil
}

func (l *recordLinks) SetGroups(s *Slot, ips []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "groups "+s.ID+" "+strings.Join(s.Groups, ",")+" "+strings.Join(ips, ","))
	return nil
}

func (l *recordLinks) got() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

func slotTags(cluster string) map[string]string {
	return map[string]string{v1.TagEgress: "true", v1.TagCluster: cluster, awsprovider.TagNoManage: "true"}
}

func testConfig() Config {
	inCluster := map[string]string{"kubernetes.io/cluster/e2e": "owned"}
	noManage := slotTags("e2e")
	delete(noManage, awsprovider.TagNoManage)
	return Config{
		Cluster: "e2e", VPC: "vpc-fake",
		Subnets: []Subnet{
			{ID: "subnet-a", Zone: "zone-a", CIDR: "10.250.1.0/24"},
			{ID: "subnet-b", Zone: "zone-b", CIDR: "10.250.2.0/24"},
			{ID: "subnet-private", Zone: "zone-a", CIDR: "10.250.3.0/24", NoInternet: true},
		},
		SecurityGroups: []SecurityGroup{{ID: "sg-closed"}, {ID: "sg-open", Inbound: true}, {ID: "sg-routed", InboundFromVPC: true}, {ID: "sg-untracked", Untracked: true, Tags: map[string]string{"natterjack.io/cluster": "e2e", "natterjack.io/untracked": "true"}}},
		Slots: []Slot{
			{ID: "eni-a1", Subnet: "subnet-a", PrivateIP: "10.250.1.10", PublicIP: "198.51.100.10", MAC: "02:4e:4a:01:00:0a", Groups: []string{"sg-closed"}, Tags: slotTags("e2e")},
			{ID: "eni-b1", Subnet: "subnet-b", PrivateIP: "10.250.2.10", PublicIP: "198.51.100.20", MAC: "02:4e:4a:02:00:0a", Groups: []string{"sg-closed", "sg-routed", "sg-untracked"}, Tags: slotTags("e2e"), RouteTarget: true},
			{ID: "eni-bad", Subnet: "subnet-private", PrivateIP: "10.250.3.10", MAC: "02:4e:4a:03:00:0a", Groups: []string{"sg-open"}, SourceDestCheck: true, Tags: noManage},
			{ID: "eni-other", Subnet: "subnet-a", PrivateIP: "10.250.1.11", PublicIP: "198.51.100.11", MAC: "02:4e:4a:01:00:0b", Groups: []string{"sg-closed"}, Tags: slotTags("other")},
		},
		Instances: []Instance{
			{ID: "i-0000000000000001", Zone: "zone-a", Node: "worker", Tags: inCluster},
			{ID: "i-0000000000000002", Zone: "zone-b", Node: "worker2", Tags: inCluster},
			{ID: "i-0000000000000003", Zone: "zone-a", Node: "stranger"},
			{ID: "i-0000000000000004", Zone: "zone-b", Node: "full", Tags: inCluster, MaxInterfaces: 1},
		},
	}
}

func fakeProvider(t *testing.T) (*awsprovider.Provider, *recordLinks, *httptest.Server) {
	t.Helper()
	links := &recordLinks{}
	fake, err := NewEC2(testConfig(), links)
	if err != nil {
		t.Fatal(err)
	}
	fake.DetachDelay = 100 * time.Millisecond
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client := ec2.New(ec2.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.AnonymousCredentials{},
	})
	return awsprovider.New(client, "e2e"), links, srv
}

func bySlot(slots []cloud.Slot) map[string]cloud.Slot {
	out := map[string]cloud.Slot{}
	for _, s := range slots {
		out[s.ID] = s
	}
	return out
}

// TestProviderAgainstFake runs the real AWS provider against the fake, so
// the fake answers in the shapes the SDK and the provider read.
func TestProviderAgainstFake(t *testing.T) {
	p, links, _ := fakeProvider(t)
	ctx := t.Context()

	slots, err := p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	got := bySlot(slots)
	// The untracked group reads as the untracked shape, and no problem.
	if !got["eni-b1"].Untracked || !got["eni-b1"].Usable() || got["eni-a1"].Untracked {
		t.Fatalf("untracked: eni-b1 %v (problems %v), eni-a1 %v", got["eni-b1"].Untracked, got["eni-b1"].Problems, got["eni-a1"].Untracked)
	}
	if got["eni-a1"].UntrackedGroup != "sg-untracked" {
		t.Fatalf("eni-a1's untracked group %q; want the tagged sg-untracked", got["eni-a1"].UntrackedGroup)
	}
	// The controller adds the group to a held slot and takes it off: the
	// fake applies the slot's groups to the addresses it holds.
	if err := p.SetUntracked(ctx, "eni-a1", []string{"sg-untracked"}, true); err != nil {
		t.Fatal(err)
	}
	if err := p.SetUntracked(ctx, "eni-a1", []string{"sg-untracked"}, false); err != nil {
		t.Fatal(err)
	}
	var groups []string
	for _, c := range links.got() {
		if strings.HasPrefix(c, "groups eni-a1") {
			groups = append(groups, c)
		}
	}
	if want := []string{"groups eni-a1 sg-closed,sg-untracked 10.250.1.10", "groups eni-a1 sg-closed 10.250.1.10"}; !slices.Equal(groups, want) {
		t.Fatalf("group changes %v, want %v", groups, want)
	}
	if len(got) != 3 {
		t.Fatalf("slots %v, want eni-a1, eni-b1 and eni-bad", slices.Sorted(maps.Keys(got)))
	}
	a1 := got["eni-a1"]
	if !a1.Usable() || a1.PublicIP != "198.51.100.10" || a1.SubnetCIDR != "10.250.1.0/24" ||
		a1.MAC != "02:4e:4a:01:00:0a" || a1.Zone != "zone-a" || a1.PrivateIP != "10.250.1.10" || a1.Instance != "" {
		t.Errorf("eni-a1 = %+v", a1)
	}
	if b1 := got["eni-b1"]; !b1.Usable() {
		t.Errorf("eni-b1 admits only its VPC, yet: %v", b1.Problems)
	}
	if !got["eni-b1"].RouteTarget || got["eni-a1"].RouteTarget {
		t.Errorf("route targets: eni-b1 %v, eni-a1 %v", got["eni-b1"].RouteTarget, got["eni-a1"].RouteTarget)
	}
	bad := strings.Join(got["eni-bad"].Problems, "\n")
	for _, want := range []string{"no Elastic IP", "source/destination check", awsprovider.TagNoManage, "sg-open allows inbound", "no 0.0.0.0/0 route"} {
		if !strings.Contains(bad, want) {
			t.Errorf("eni-bad problems lack %q:\n%s", want, bad)
		}
	}

	strays, err := p.Strays(ctx, "e2e")
	if err != nil {
		t.Fatal(err)
	}
	if len(strays) != 1 || strays[0].ID != "eni-other" || strays[0].Cluster != "other" {
		t.Errorf("strays = %+v, want eni-other of cluster other", strays)
	}

	if err := p.Attach(ctx, "eni-a1", "i-0000000000000001"); err != nil {
		t.Fatal(err)
	}
	if err := p.Attach(ctx, "eni-a1", "i-0000000000000001"); err != nil {
		t.Fatalf("attaching again to the same instance: %v", err)
	}
	if err := p.Attach(ctx, "eni-a1", "i-0000000000000003"); !errors.Is(err, cloud.ErrAttachedElsewhere) {
		t.Errorf("attach to another instance: %v, want ErrAttachedElsewhere", err)
	}
	if err := p.Attach(ctx, "eni-b1", "i-0000000000000001"); err == nil || !strings.Contains(err.Error(), "zone-b") {
		t.Errorf("attach across zones: %v, want a zone error", err)
	}
	slots, err = p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	if a := bySlot(slots)["eni-a1"]; a.Instance != "i-0000000000000001" || !a.InstanceInCluster {
		t.Errorf("after attach eni-a1 = %+v", a)
	}

	if err := p.Detach(ctx, "eni-a1", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Detach(ctx, "eni-a1", false); err != nil {
		t.Fatalf("detaching a free slot: %v", err)
	}
	if err := p.Attach(ctx, "eni-a1", "i-0000000000000003"); err != nil {
		t.Fatal(err)
	}
	slots, err = p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	if a := bySlot(slots)["eni-a1"]; a.Instance != "i-0000000000000003" || a.InstanceInCluster {
		t.Errorf("on an instance outside the cluster eni-a1 = %+v", a)
	}
	want := []string{"groups eni-a1 sg-closed,sg-untracked 10.250.1.10", "groups eni-a1 sg-closed 10.250.1.10", "attach eni-a1 worker", "detach eni-a1", "attach eni-a1 stranger"}
	if !slices.Equal(links.got(), want) {
		t.Errorf("links calls %q, want %q", links.got(), want)
	}
}

// TestInterfaceLimit checks that an instance at its type's interface limit
// refuses an attach with EC2's error, which the provider reads as no free slot.
func TestInterfaceLimit(t *testing.T) {
	p, links, _ := fakeProvider(t)
	err := p.Attach(t.Context(), "eni-b1", "i-0000000000000004")
	if !errors.Is(err, cloud.ErrNoFreeDeviceIndex) || !strings.Contains(err.Error(), "AttachmentLimitExceeded") {
		t.Fatalf("attach to a full instance: %v", err)
	}
	if len(links.got()) != 0 {
		t.Fatalf("a refused attach moved the interface: %q", links.got())
	}
	if err := p.Attach(t.Context(), "eni-b1", "i-0000000000000002"); err != nil {
		t.Fatalf("attach to an instance with room: %v", err)
	}
}

func TestFaults(t *testing.T) {
	p, _, srv := fakeProvider(t)
	ctx := t.Context()
	fault := func(action, code string, n string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/_fake/fault?action="+action+"&code="+code+"&count="+n, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("fault: %s", resp.Status)
		}
	}

	// A transient error is retried by the SDK.
	fault("DescribeNetworkInterfaces", "Unavailable", "1")
	if _, err := p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"}); err != nil {
		t.Errorf("after one transient error: %v", err)
	}
	// A permission error is not.
	fault("AttachNetworkInterface", "UnauthorizedOperation", "1")
	if err := p.Attach(ctx, "eni-a1", "i-0000000000000001"); err == nil || !strings.Contains(err.Error(), "UnauthorizedOperation") {
		t.Errorf("attach with a permission error: %v", err)
	}
	if err := p.Attach(ctx, "eni-a1", "i-0000000000000001"); err != nil {
		t.Errorf("attach once the fault is spent: %v", err)
	}
	// Unknown IDs answer the way EC2 does.
	if err := p.Detach(ctx, "eni-missing", false); !errors.Is(err, cloud.ErrNotFound) {
		t.Errorf("detach of a missing slot: %v, want ErrNotFound", err)
	}
}

// TestProviderIPv6AgainstFake runs the real AWS provider against a fake VPC
// with an IPv6 block: a slot its subnet's route table sends NAT64 to, whose
// security group admits the VPC's IPv4 and IPv6 blocks, is a usable route
// target whose routed sources are those blocks; a slot whose group admits
// every IPv6 address is quarantined.
func TestProviderIPv6AgainstFake(t *testing.T) {
	cfg := testConfig()
	cfg.IPv6CIDR = "2001:db8:4e4a::/56"
	cfg.Subnets[0].IPv6CIDR = "2001:db8:4e4a:1::/64"
	cfg.Subnets[1].IPv6CIDR = "2001:db8:4e4a:2::/64"
	cfg.SecurityGroups = append(cfg.SecurityGroups, SecurityGroup{ID: "sg-open6", InboundIPv6: true})
	cfg.Slots[0].Groups = []string{"sg-routed"}
	cfg.Slots[0].NAT64Route = true
	cfg.Slots[1].Groups = []string{"sg-open6"}
	cfg.Slots[1].RouteTarget = false
	fake, err := NewEC2(cfg, &recordLinks{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	p := awsprovider.New(ec2.New(ec2.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{},
	}), "e2e")
	slots, err := p.Slots(t.Context(), cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	got := bySlot(slots)
	a1 := got["eni-a1"]
	if !a1.Usable() {
		t.Errorf("eni-a1 admits only its VPC's blocks, yet: %v", a1.Problems)
	}
	if !a1.RouteTarget {
		t.Error("eni-a1 is the NAT64 route's target, yet not a route target")
	}
	// IPv4 and IPv6 sources apart: agents that predate NAT64 refuse an
	// IPv6 entry in the IPv4 list.
	if want := []string{"10.250.1.0/24", "10.250.2.0/24", "10.250.3.0/24"}; !slices.Equal(a1.RoutedSources, want) {
		t.Errorf("eni-a1 IPv4 routed sources %q, want %q", a1.RoutedSources, want)
	}
	if want := []string{"2001:db8:4e4a::/56"}; !slices.Equal(a1.RoutedSources6, want) {
		t.Errorf("eni-a1 IPv6 routed sources %q, want %q", a1.RoutedSources6, want)
	}
	if a1.Router6 != "fe80:ec2::1" {
		t.Errorf("eni-a1 IPv6 router %q", a1.Router6)
	}
	b1 := got["eni-b1"]
	if b1.Usable() || !strings.Contains(strings.Join(b1.Problems, "\n"), "sg-open6 allows inbound") {
		t.Errorf("eni-b1 admits every IPv6 address, yet its problems are %q", b1.Problems)
	}
	if b1.RouteTarget {
		t.Error("eni-b1 is no route's target")
	}
}

func TestConfigIPv6Validation(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"subnet block without a VPC block": func(c *Config) { c.Subnets[0].IPv6CIDR = "2001:db8:4e4a:1::/64" },
		"subnet block outside the VPC's": func(c *Config) {
			c.IPv6CIDR = "2001:db8:4e4a::/56"
			c.Subnets[0].IPv6CIDR = "2001:db8:ffff:1::/64"
		},
		"subnet block not a /64": func(c *Config) {
			c.IPv6CIDR = "2001:db8:4e4a::/56"
			c.Subnets[0].IPv6CIDR = "2001:db8:4e4a:100::/56"
		},
		"IPv6 subnet without internet": func(c *Config) {
			c.IPv6CIDR = "2001:db8:4e4a::/56"
			c.Subnets[2].IPv6CIDR = "2001:db8:4e4a:3::/64"
		},
		"VPC block not IPv6":                   func(c *Config) { c.IPv6CIDR = "10.0.0.0/8" },
		"NAT64 route from an IPv4-only subnet": func(c *Config) { c.Slots[0].NAT64Route = true },
		"two NAT64 routes in one table": func(c *Config) {
			c.IPv6CIDR = "2001:db8:4e4a::/56"
			c.Subnets[0].IPv6CIDR = "2001:db8:4e4a:1::/64"
			c.Slots[0].NAT64Route = true
			c.Slots[3].NAT64Route = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			mutate(&cfg)
			if _, err := NewEC2(cfg, &recordLinks{}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	cfg := testConfig()
	cfg.IPv6CIDR = "2001:db8:4e4a::/56"
	cfg.Subnets[0].IPv6CIDR = "2001:db8:4e4a:1::/64"
	cfg.Slots[0].NAT64Route = true
	if _, err := NewEC2(cfg, &recordLinks{}); err != nil {
		t.Fatalf("a valid IPv6 VPC: %v", err)
	}
}

// The controller repoints a subnet's NAT64 route: the provider sees the
// route on its slot, in a table tagged for the cluster, with the subnet's
// zone as its home; ReplaceRoute moves it and the network follows.
func TestNAT64RouteRepoints(t *testing.T) {
	cfg := testConfig()
	cfg.IPv6CIDR = "2001:db8:a::/56"
	cfg.Subnets[0].IPv6CIDR = "2001:db8:a::/64"
	cfg.Slots[0].NAT64Route = true
	links := &recordLinks{}
	fake, err := NewEC2(cfg, links)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	p := awsprovider.New(ec2.New(ec2.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}}), "e2e")
	slots, err := p.Slots(t.Context(), cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	want := []cloud.Route{{Table: "rtb-subnet-a", Destination: NAT64Prefix, Zone: "zone-a"}}
	if got := bySlot(slots)["eni-a1"].Routes; !slices.Equal(got, want) {
		t.Fatalf("eni-a1 routes %v; want %v", got, want)
	}
	if err := p.ReplaceRoute(t.Context(), "rtb-subnet-a", NAT64Prefix, "eni-b1"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(links.got(), "nat64 subnet-a eni-b1") {
		t.Fatalf("the network did not follow: %v", links.got())
	}
	slots, err = p.Slots(t.Context(), cloud.Discovery{ClusterName: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	if got := bySlot(slots); len(got["eni-a1"].Routes) != 0 || !slices.Equal(got["eni-b1"].Routes, want) {
		t.Fatalf("after the move: eni-a1 %v, eni-b1 %v", got["eni-a1"].Routes, got["eni-b1"].Routes)
	}
	for _, bad := range [][3]string{
		{"rtb-subnet-b", NAT64Prefix, "eni-a1"},   // no NAT64 route in that table
		{"rtb-subnet-a", "0.0.0.0/0", "eni-b1"},   // not a route this fake moves
		{"rtb-subnet-a", NAT64Prefix, "eni-nope"}, // no such slot
	} {
		if err := p.ReplaceRoute(t.Context(), bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("ReplaceRoute %v succeeded", bad)
		}
	}
}
