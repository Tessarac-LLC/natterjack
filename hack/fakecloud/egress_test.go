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
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
	awsprovider "github.com/Tessarac-LLC/natterjack/internal/cloud/aws"
)

func egressConfig() Config {
	cfg := testConfig()
	tags := func(id, ip string) map[string]string {
		t := slotTags("e2e")
		t[v1.TagEgressIP], t[v1.TagEgressEIP] = ip, EgressAllocationID(id)
		return t
	}
	cfg.Slots = []Slot{
		{ID: "eni-a1", Subnet: "subnet-a", PrivateIP: "10.250.1.10", MAC: "02:4e:4a:01:00:0a", Groups: []string{"sg-closed"}, Tags: tags("eni-a1", "10.250.1.30"), EgressIP: "10.250.1.30", EgressEIP: "198.51.100.11"},
		{ID: "eni-a2", Subnet: "subnet-a", PrivateIP: "10.250.1.12", MAC: "02:4e:4a:01:00:0c", Groups: []string{"sg-closed"}, Tags: tags("eni-a2", "10.250.1.32"), EgressIP: "10.250.1.32", EgressEIP: "198.51.100.12"},
		{ID: "eni-b1", Subnet: "subnet-b", PrivateIP: "10.250.2.10", MAC: "02:4e:4a:02:00:0a", Groups: []string{"sg-closed"}, Tags: tags("eni-b1", "10.250.2.30"), EgressIP: "10.250.2.30", EgressEIP: "198.51.100.21"},
	}
	return cfg
}

// The real provider moves an egress address and its Elastic IP through
// the fake as EC2 would: the Elastic IP starts unassociated, and reaches
// the internet only while it is associated where its address is; the
// address does not leave its subnet.
func TestEgressThroughTheProvider(t *testing.T) {
	links := &recordLinks{}
	fake, err := NewEC2(egressConfig(), links)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	p := awsprovider.New(ec2.New(ec2.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Credentials: aws.AnonymousCredentials{}}), "e2e")
	ctx := t.Context()
	read := func() map[string]cloud.Slot {
		t.Helper()
		slots, err := p.Slots(ctx, cloud.Discovery{ClusterName: "e2e"})
		if err != nil {
			t.Fatal(err)
		}
		return bySlot(slots)
	}
	got := read()
	a1 := got["eni-a1"]
	if !a1.Usable() || a1.EgressIP != "10.250.1.30" || a1.PublicIP != "198.51.100.11" || a1.EgressAssociation != (cloud.Association{}) || !slices.Contains(a1.SecondaryIPs, "10.250.1.30") {
		t.Fatalf("eni-a1 %+v", a1)
	}
	if err := p.AssociateEgressIP(ctx, EgressAllocationID("eni-a1"), "10.250.1.30", "eni-a1"); err != nil {
		t.Fatal(err)
	}
	if got := read()["eni-a1"].EgressAssociation; got != (cloud.Association{Slot: "eni-a1", PrivateIP: "10.250.1.30"}) {
		t.Fatalf("association %+v", got)
	}
	// The move: the address leaves eni-a1; the Elastic IP stays behind and
	// stops reaching the internet until it is associated on eni-a2.
	if err := p.MoveEgressIP(ctx, "10.250.1.30", "eni-a2"); err != nil {
		t.Fatal(err)
	}
	got = read()
	if slices.Contains(got["eni-a1"].SecondaryIPs, "10.250.1.30") || !slices.Contains(got["eni-a2"].SecondaryIPs, "10.250.1.30") {
		t.Fatalf("after the move: %v, %v", got["eni-a1"].SecondaryIPs, got["eni-a2"].SecondaryIPs)
	}
	if got["eni-a1"].EgressAssociation.Slot != "eni-a1" {
		t.Fatalf("the Elastic IP followed its address: %+v", got["eni-a1"].EgressAssociation)
	}
	if err := p.AssociateEgressIP(ctx, EgressAllocationID("eni-a1"), "10.250.1.30", "eni-a2"); err != nil {
		t.Fatal(err)
	}
	want := []string{"egress 10.250.1.30 true", "address 10.250.1.30 eni-a2", "egress 10.250.1.30 false", "egress 10.250.1.30 true"}
	if calls := links.got(); !slices.Equal(calls, want) {
		t.Fatalf("world calls %v, want %v", calls, want)
	}
	// Refused as EC2 refuses them.
	if err := p.MoveEgressIP(ctx, "10.250.1.30", "eni-b1"); err == nil || !strings.Contains(err.Error(), "not in the subnet") {
		t.Fatalf("an address moved across subnets: %v", err)
	}
	if err := p.AssociateEgressIP(ctx, EgressAllocationID("eni-a1"), "10.250.1.30", "eni-a1"); err == nil {
		t.Fatal("an Elastic IP was associated with an address its interface does not hold")
	}
	if err := p.AssociateEgressIP(ctx, "eipalloc-nope", "10.250.1.30", "eni-a2"); err == nil {
		t.Fatal("an unknown allocation was associated")
	}
}

func TestEgressConfigValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"outside its subnet": func(c *Config) { c.Slots[0].EgressIP = "10.250.2.99" },
		"no Elastic IP":      func(c *Config) { c.Slots[0].EgressEIP = "" },
		"a primary EIP too":  func(c *Config) { c.Slots[0].PublicIP = "198.51.100.99" },
		"twice":              func(c *Config) { c.Slots[1].EgressIP = c.Slots[0].EgressIP },
		"a primary address":  func(c *Config) { c.Slots[1].EgressIP = c.Slots[0].PrivateIP },
	} {
		cfg := egressConfig()
		mutate(&cfg)
		if _, err := NewEC2(cfg, &recordLinks{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
