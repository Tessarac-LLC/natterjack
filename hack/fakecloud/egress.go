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
	"encoding/xml"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
)

// validateEgress checks the slots' egress addresses: each with its Elastic
// IP, inside its slot's subnet, and used once.
func (c *Config) validateEgress() error {
	seen := map[string]string{}
	for _, s := range c.Slots {
		seen[s.PrivateIP] = s.ID
		if s.TargetIP != "" {
			seen[s.TargetIP] = s.ID
		}
	}
	slots := map[string]bool{}
	for _, s := range c.Slots {
		slots[s.ID] = true
	}
	for _, sn := range c.Subnets {
		if sn.DefaultRoute != "" && !slots[sn.DefaultRoute] {
			return fmt.Errorf("subnet %s: its default route names slot %q, which does not exist", sn.ID, sn.DefaultRoute)
		}
	}
	for _, s := range c.Slots {
		if s.EgressIP == "" && s.EgressEIP == "" {
			continue
		}
		var cidr string
		for _, sn := range c.Subnets {
			if sn.ID == s.Subnet {
				cidr = sn.CIDR
			}
		}
		p, perr := netip.ParsePrefix(cidr)
		a, aerr := netip.ParseAddr(s.EgressIP)
		if perr != nil || aerr != nil || !a.Is4() || !p.Contains(a) {
			return fmt.Errorf("slot %s: egress address %q is not an IPv4 address in its subnet %s", s.ID, s.EgressIP, cidr)
		}
		if e, err := netip.ParseAddr(s.EgressEIP); err != nil || !e.Is4() {
			return fmt.Errorf("slot %s: an egress address needs its Elastic IP, not %q", s.ID, s.EgressEIP)
		}
		if s.PublicIP != "" {
			return fmt.Errorf("slot %s: a slot with an egress address has its Elastic IP there, not on its primary address", s.ID)
		}
		if id := seen[s.EgressIP]; id != "" {
			return fmt.Errorf("slot %s: egress address %s is already slot %s's", s.ID, s.EgressIP, id)
		}
		seen[s.EgressIP] = s.ID
	}
	return nil
}

// egressSlot is the slot whose egress Elastic IP has allocation id.
func (f *EC2) egressSlot(alloc string) *Slot {
	for i := range f.cfg.Slots {
		if s := &f.cfg.Slots[i]; s.EgressEIP != "" && EgressAllocationID(s.ID) == alloc {
			return s
		}
	}
	return nil
}

// syncEgress tells the world whether egress address ip reaches the
// internet: only while its Elastic IP is associated with it on the
// interface holding it.
func (f *EC2) syncEgress(ip string) error {
	for i := range f.cfg.Slots {
		s := &f.cfg.Slots[i]
		if s.EgressIP != ip {
			continue
		}
		a, ok := f.associated[EgressAllocationID(s.ID)]
		if err := f.links.SetEgress(ip, ok && a.PrivateIP == ip && a.Slot == f.secondary[ip]); err != nil {
			return fmt.Errorf("egress address %s: %w", ip, err)
		}
		return nil
	}
	return nil
}

type addressXML struct {
	AllocationID string `xml:"allocationId"`
	PublicIP     string `xml:"publicIp"`
	Domain       string `xml:"domain"`
	ENI          string `xml:"networkInterfaceId,omitempty"`
	PrivateIP    string `xml:"privateIpAddress,omitempty"`
	Association  string `xml:"associationId,omitempty"`
}

// describeAddresses serves DescribeAddresses for the egress Elastic IPs,
// by allocation ID or filter allocation-id, the way the provider asks.
func (f *EC2) describeAddresses(q query) (any, error) {
	ids := q.list("AllocationId")
	for name, values := range q.filters() {
		if name != "allocation-id" {
			return nil, invalid("the fake filters addresses by allocation-id only, not " + name)
		}
		ids = append(ids, values...)
	}
	var out []addressXML
	for i := range f.cfg.Slots {
		s := &f.cfg.Slots[i]
		alloc := EgressAllocationID(s.ID)
		if s.EgressEIP == "" || (len(ids) > 0 && !slices.Contains(ids, alloc)) {
			continue
		}
		x := addressXML{AllocationID: alloc, PublicIP: s.EgressEIP, Domain: "vpc"}
		if a, ok := f.associated[alloc]; ok {
			x.ENI, x.PrivateIP, x.Association = a.Slot, a.PrivateIP, "eipassoc-"+s.ID
		}
		out = append(out, x)
	}
	return struct {
		XMLName   xml.Name     `xml:"DescribeAddressesResponse"`
		Xmlns     string       `xml:"xmlns,attr"`
		RequestID string       `xml:"requestId"`
		Items     []addressXML `xml:"addressesSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

// associateAddress serves AssociateAddress with an allocation ID, an
// interface and a private IP of that interface, as the provider calls it.
func (f *EC2) associateAddress(q query) (any, error) {
	alloc := q.get("AllocationId")
	s := f.egressSlot(alloc)
	if s == nil {
		return nil, notFound("InvalidAllocationID.NotFound", alloc)
	}
	to := f.slot(q.get("NetworkInterfaceId"))
	if to == nil {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
	}
	ip := q.get("PrivateIpAddress")
	if ip != to.PrivateIP && f.secondary[ip] != to.ID {
		return nil, invalid(fmt.Sprintf("%s is not an address of %s", ip, to.ID))
	}
	if _, ok := f.associated[alloc]; ok && q.get("AllowReassociation") != "true" {
		return nil, &apiError{http.StatusBadRequest, "Resource.AlreadyAssociated", alloc + " is already associated"}
	}
	old := f.associated[alloc]
	f.associated[alloc] = association{Slot: to.ID, PrivateIP: ip}
	sync := []string{ip}
	if old.PrivateIP != "" && old.PrivateIP != ip {
		sync = append(sync, old.PrivateIP)
	}
	for _, a := range sync {
		if err := f.syncEgress(a); err != nil {
			return nil, &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
		}
	}
	return struct {
		XMLName       xml.Name `xml:"AssociateAddressResponse"`
		Xmlns         string   `xml:"xmlns,attr"`
		RequestID     string   `xml:"requestId"`
		Return        bool     `xml:"return"`
		AssociationID string   `xml:"associationId"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Return: true, AssociationID: "eipassoc-" + s.ID}, nil
}
