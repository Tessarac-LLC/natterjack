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
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config describes the fake VPC: its subnets, security groups, slots and
// the instances behind the cluster's nodes.
type Config struct {
	Cluster        string          `json:"cluster"`
	VPC            string          `json:"vpc"`
	Subnets        []Subnet        `json:"subnets"`
	SecurityGroups []SecurityGroup `json:"securityGroups"`
	Slots          []Slot          `json:"slots"`
	Instances      []Instance      `json:"instances"`
	// NodePublicIP is the address node traffic that no gateway carries
	// leaves from, as a NAT gateway would give it.
	NodePublicIP string `json:"nodePublicIP"`
	// LoadBalancer is a Gateway Load Balancer in front of the slots, for the
	// GatewayLoadBalancer route mode; nil for none.
	LoadBalancer *LoadBalancer `json:"loadBalancer,omitempty"`
	// IPv6CIDR is the VPC's IPv6 block. With it, the VPC routes IPv6: each
	// subnet with an IPv6 block gets an instance at its ::100 address, the
	// subnet router answers at fe80:ec2::1 as in EC2, and the NAT gateway
	// translates NAT64Prefix for everything else, such as the nodes.
	IPv6CIDR string `json:"ipv6CIDR,omitempty"`
}

// NAT64Prefix is the prefix DNS64 synthesizes addresses in, which a VPC
// route sends to a NAT gateway or a slot.
const NAT64Prefix = "64:ff9b::/96"

// Subnet is a subnet and the router at its first address.
type Subnet struct {
	ID   string `json:"id"`
	Zone string `json:"zone"`
	CIDR string `json:"cidr"`
	// NoInternet gives the subnet a route table without an internet gateway.
	NoInternet bool `json:"noInternet,omitempty"`
	// IPv6CIDR is the subnet's IPv6 block, a /64 inside the VPC's.
	IPv6CIDR string `json:"ipv6CIDR,omitempty"`
	// DefaultRoute makes the subnet a private one whose route table, of its
	// own and tagged natterjack.io/routes, sends 0.0.0.0/0 to this slot, as
	// a Direct install's bootstrap route does: its instance, in namespace
	// vpc-<subnet ID> at host 100, reaches the internet through the slot,
	// and the controller may repoint the route.
	DefaultRoute string `json:"defaultRoute,omitempty"`
	// GWLBAddress is the private IPv4 address of the load balancer's own
	// network interface in this subnet, where it sends GENEVE and health
	// checks from. DescribeNetworkInterfaces lists that interface as EC2
	// does: interface type gateway_load_balancer, managed by AWS, in this
	// subnet, with this as its only address. Set only on a subnet the load
	// balancer is in; without it, the load balancer has no interface there
	// and the controller gives that zone's gateways no sources.
	GWLBAddress string `json:"gwlbAddress,omitempty"`
}

// SecurityGroup is a security group. Inbound gives it an inbound rule from
// anywhere; InboundIPv6 one from every IPv6 address; InboundFromVPC one from
// the VPC's own IPv4 and IPv6 blocks, as a bootstrap or NAT64 route needs.
// Untracked gives it all protocols in from and out to 0.0.0.0/0, the shape
// that makes EC2 not track the connections of the interfaces it is on: the
// fake VPC then admits all inbound internet traffic to their addresses,
// where for any other slot it admits only replies to flows that started on
// that slot (World.nat).
type SecurityGroup struct {
	ID             string `json:"id"`
	Inbound        bool   `json:"inbound,omitempty"`
	InboundIPv6    bool   `json:"inboundIPv6,omitempty"`
	InboundFromVPC bool   `json:"inboundFromVPC,omitempty"`
	Untracked      bool   `json:"untracked,omitempty"`
	// Tags on the group: the controller finds a cluster's untracked group
	// by natterjack.io/cluster and natterjack.io/untracked=true.
	Tags map[string]string `json:"tags,omitempty"`
}

// Slot is an ENI. Its fields default to a slot that passes every safety check.
type Slot struct {
	ID        string `json:"id"`
	Subnet    string `json:"subnet"`
	PrivateIP string `json:"privateIP"`
	// PublicIP is the Elastic IP; empty for none.
	PublicIP         string            `json:"publicIP,omitempty"`
	MAC              string            `json:"mac"`
	Groups           []string          `json:"groups"`
	SourceDestCheck  bool              `json:"sourceDestCheck,omitempty"`
	InterfaceType    string            `json:"interfaceType,omitempty"`
	RequesterManaged bool              `json:"requesterManaged,omitempty"`
	Tags             map[string]string `json:"tags"`
	// RouteTarget makes a route table send traffic to the slot.
	RouteTarget bool `json:"routeTarget,omitempty"`
	// NAT64Route makes its subnet's route table send NAT64Prefix to the
	// slot, and the fake VPC route that subnet's NAT64 traffic to it.
	NAT64Route bool `json:"nat64Route,omitempty"`
	// TargetIP is a secondary private IP the slot starts with, its Gateway
	// Load Balancer target address (tag it natterjack.io/target-ip).
	TargetIP string `json:"targetIP,omitempty"`
	// EgressIP is a secondary private IP the slot starts with, its egress
	// address, and EgressEIP the Elastic IP that belongs on it, whose
	// allocation ID is "eipalloc-" and the slot's ID (tag them
	// natterjack.io/egress-ip and natterjack.io/egress-eip). The Elastic IP
	// starts unassociated, as the Terraform module leaves it: the
	// controller associates it.
	EgressIP  string `json:"egressIP,omitempty"`
	EgressEIP string `json:"egressEIP,omitempty"`
}

// EgressAllocationID is the allocation ID of a slot's egress Elastic IP.
func EgressAllocationID(slotID string) string { return "eipalloc-" + slotID }

// Instance is a node's machine. Node is the kind node container's hostname.
type Instance struct {
	ID   string            `json:"id"`
	Zone string            `json:"zone"`
	Node string            `json:"node"`
	Tags map[string]string `json:"tags"`
	// MaxInterfaces, when set, is the instance type's interface limit,
	// counting the primary interface.
	MaxInterfaces int `json:"maxInterfaces,omitempty"`
}

// Links moves a slot's interface between the fake VPC and a node.
type Links interface {
	Attach(s *Slot, in *Instance) error
	Detach(s *Slot) error
	// RepointNAT64 sends subnet's NAT64 route to slot s, as ReplaceRoute
	// does in EC2.
	RepointNAT64(subnet string, s *Slot) error
	// RepointDefault sends a private subnet's 0.0.0.0/0 route to slot s.
	RepointDefault(subnet string, s *Slot) error
	// MoveAddress delivers a secondary private IP to slot s, as EC2 does
	// once AssignPrivateIpAddresses moves it there.
	MoveAddress(ip string, s *Slot) error
	// SetEgress says whether egress address ip reaches the internet from
	// its Elastic IP: only while the Elastic IP is associated with it on
	// the interface that holds it.
	SetEgress(ip string, live bool) error
	// SetGroups applies slot s's security groups, as they are now, to the
	// addresses it holds (ips): an untracked group admits everything to
	// them; without one, only replies to flows they started.
	SetGroups(s *Slot, ips []string) error
}

// attachment is a slot's current attachment.
type attachment struct {
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Device   int    `json:"deviceIndex"`
	// Status is attached or detaching.
	Status string `json:"status"`
}

// fault makes the next Count calls of an action fail with Code.
type fault struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// EC2 serves the EC2 Query API calls the provider makes, plus /_fake/ for
// the test to read the state and inject faults.
type EC2 struct {
	cfg   Config
	links Links
	// DetachDelay is how long a detach stays in the detaching state.
	DetachDelay time.Duration

	// untrackedMoves are State.UntrackedMoves, trackedArrivals
	// State.TrackedArrivals.
	untrackedMoves, trackedArrivals []string

	mu       sync.Mutex
	attached map[string]*attachment // slot ID -> attachment
	// nat64 is the slot each subnet's NAT64 route targets now; a subnet
	// missing here targets the slot the configuration names. defaults is
	// the same for a private subnet's 0.0.0.0/0 route.
	nat64    map[string]string
	defaults map[string]string
	faults   map[string]*fault // action -> fault
	calls    map[string]int    // action -> count
	seq      int
	// secondary maps each secondary private IP to the slot holding it.
	secondary map[string]string
	// registered are the load balancer's registered IP targets; health is
	// what its health check last found for each (healthy or unhealthy).
	registered map[string]bool
	health     map[string]string
	// lbDrops counts replies the load balancer dropped.
	lbDrops int
	// associated maps each egress Elastic IP's allocation ID to where it is
	// associated: the interface and private IP. Missing: not associated.
	associated map[string]association
}

type association struct {
	Slot      string `json:"slot"`
	PrivateIP string `json:"privateIP"`
}

// NewEC2 returns the fake for cfg.
func NewEC2(cfg Config, links Links) (*EC2, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &EC2{
		cfg: cfg, links: links, DetachDelay: time.Second,
		attached: map[string]*attachment{}, faults: map[string]*fault{}, calls: map[string]int{}, nat64: map[string]string{}, defaults: map[string]string{},
		secondary: initialSecondary(cfg), registered: map[string]bool{}, health: map[string]string{},
		associated: map[string]association{},
	}, nil
}

// initialSecondary puts each slot's target address on the slot.
func initialSecondary(cfg Config) map[string]string {
	out := map[string]string{}
	for _, s := range cfg.Slots {
		if s.TargetIP != "" {
			out[s.TargetIP] = s.ID
		}
		if s.EgressIP != "" {
			out[s.EgressIP] = s.ID
		}
	}
	return out
}

func (c *Config) validate() error {
	subnets := map[string]bool{}
	var vpc6 netip.Prefix
	if c.IPv6CIDR != "" {
		p, err := netip.ParsePrefix(c.IPv6CIDR)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Masked() != p || p.Bits() > 64 {
			return fmt.Errorf("VPC IPv6 block %q is not an IPv6 network of at most /64", c.IPv6CIDR)
		}
		vpc6 = p
	}
	ipv6Subnets := map[string]bool{}
	taken := map[string]string{}
	for _, s := range c.Slots {
		taken[s.PrivateIP] = s.ID
		if s.TargetIP != "" {
			taken[s.TargetIP] = s.ID
		}
	}
	if err := c.validateEgress(); err != nil {
		return err
	}
	for _, s := range c.Subnets {
		subnets[s.ID] = true
		if s.GWLBAddress != "" {
			if c.LoadBalancer == nil || !slices.Contains(c.LoadBalancer.Subnets, s.ID) {
				return fmt.Errorf("subnet %s: gwlbAddress %s, but the load balancer is not in this subnet", s.ID, s.GWLBAddress)
			}
			p, err := netip.ParsePrefix(s.CIDR)
			a, aerr := netip.ParseAddr(s.GWLBAddress)
			if err != nil || aerr != nil || !a.Is4() || !p.Contains(a) || a == p.Masked().Addr() {
				return fmt.Errorf("subnet %s: gwlbAddress %q is not an IPv4 host address in %s", s.ID, s.GWLBAddress, s.CIDR)
			}
			if id := taken[s.GWLBAddress]; id != "" {
				return fmt.Errorf("subnet %s: gwlbAddress %s is slot %s's address", s.ID, s.GWLBAddress, id)
			}
		}
		if s.IPv6CIDR == "" {
			continue
		}
		p, err := netip.ParsePrefix(s.IPv6CIDR)
		if err != nil || p.Bits() != 64 || p.Masked() != p || !vpc6.IsValid() || !vpc6.Contains(p.Addr()) {
			return fmt.Errorf("subnet %s: IPv6 block %q is not a /64 inside the VPC's %q", s.ID, s.IPv6CIDR, c.IPv6CIDR)
		}
		if s.NoInternet {
			return fmt.Errorf("subnet %s: an IPv6 subnet without internet is not modeled", s.ID)
		}
		ipv6Subnets[s.ID] = true
	}
	nat64Routes := map[string]string{}
	groups := map[string]bool{}
	for _, g := range c.SecurityGroups {
		groups[g.ID] = true
	}
	for _, s := range c.Slots {
		if !subnets[s.Subnet] {
			return fmt.Errorf("slot %s: unknown subnet %q", s.ID, s.Subnet)
		}
		if s.NAT64Route {
			// A route table holds one route per destination.
			if other := nat64Routes[s.Subnet]; other != "" {
				return fmt.Errorf("slot %s: subnet %s already routes %s to %s", s.ID, s.Subnet, NAT64Prefix, other)
			}
			nat64Routes[s.Subnet] = s.ID
			if !ipv6Subnets[s.Subnet] {
				return fmt.Errorf("slot %s: subnet %s has no IPv6 block to route %s from", s.ID, s.Subnet, NAT64Prefix)
			}
		}
		for _, g := range s.Groups {
			if !groups[g] {
				return fmt.Errorf("slot %s: unknown security group %q", s.ID, g)
			}
		}
	}
	return nil
}

// apiError is an EC2 error response.
type apiError struct {
	status int
	code   string
	msg    string
}

func (e *apiError) Error() string { return e.code + ": " + e.msg }

func notFound(code, id string) error {
	return &apiError{http.StatusBadRequest, code, fmt.Sprintf("The ID '%s' does not exist", id)}
}

func invalid(msg string) error {
	return &apiError{http.StatusBadRequest, "InvalidParameterValue", msg}
}

const xmlns = "http://ec2.amazonaws.com/doc/2016-11-15/"

func (f *EC2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/_fake/") {
		f.admin(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeError(w, invalid(err.Error()))
		return
	}
	action := r.Form.Get("Action")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[action]++
	if ft := f.faults[action]; ft != nil && ft.Count > 0 {
		ft.Count--
		status := http.StatusBadRequest
		if ft.Code == "InternalError" || ft.Code == "Unavailable" {
			status = http.StatusServiceUnavailable
		}
		writeError(w, &apiError{status, ft.Code, "injected fault"})
		return
	}
	body, err := f.handle(action, r.Form)
	if err != nil {
		writeError(w, err)
		return
	}
	f.seq++
	w.Header().Set("Content-Type", "text/xml;charset=UTF-8")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		ae = &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
	}
	type errXML struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	w.Header().Set("Content-Type", "text/xml;charset=UTF-8")
	w.WriteHeader(ae.status)
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName   xml.Name `xml:"Response"`
		Errors    []errXML `xml:"Errors>Error"`
		RequestID string   `xml:"RequestID"`
	}{Errors: []errXML{{ae.code, ae.msg}}, RequestID: "fake"})
}

func (f *EC2) handle(action string, form map[string][]string) (any, error) {
	q := query(form)
	switch action {
	case "DescribeNetworkInterfaces":
		return f.describeENIs(q)
	case "DescribeSecurityGroups":
		return f.describeGroups(q)
	case "DescribeRouteTables":
		return f.describeRouteTables(q)
	case "DescribeInstances":
		return f.describeInstances(q)
	case "DescribeSubnets":
		return f.describeSubnets(q)
	case "DescribeVpcs":
		return f.describeVPCs(q)
	case "AttachNetworkInterface":
		return f.attach(q)
	case "DetachNetworkInterface":
		return f.detach(q)
	case "ReplaceRoute":
		return f.replaceRoute(q)
	case "ModifyNetworkInterfaceAttribute":
		return f.modifyInterface(q)
	case "AssignPrivateIpAddresses":
		return f.assignPrivateIPs(q)
	case "DescribeAddresses":
		return f.describeAddresses(q)
	case "AssociateAddress":
		return f.associateAddress(q)
	case "DescribeTargetGroups", "DescribeTargetGroupAttributes", "DescribeTargetHealth", "DescribeLoadBalancers", "RegisterTargets", "DeregisterTargets":
		return f.loadBalancing(action, q)
	}
	return nil, &apiError{http.StatusBadRequest, "InvalidAction", fmt.Sprintf("The action %s is not valid for this web service", action)}
}

// query reads EC2 Query list parameters such as NetworkInterfaceId.1 and
// Filter.1.Value.2.
type query map[string][]string

func (q query) get(k string) string {
	if v := q[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (q query) list(prefix string) []string {
	var out []string
	for i := 1; ; i++ {
		v := q.get(prefix + "." + strconv.Itoa(i))
		if v == "" {
			return out
		}
		out = append(out, v)
	}
}

func (q query) filters() map[string][]string {
	out := map[string][]string{}
	for i := 1; ; i++ {
		p := "Filter." + strconv.Itoa(i)
		name := q.get(p + ".Name")
		if name == "" {
			return out
		}
		out[name] = q.list(p + ".Value")
	}
}

type tagXML struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

func tagsXML(m map[string]string) []tagXML {
	out := make([]tagXML, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, tagXML{k, m[k]})
	}
	return out
}

type groupXML struct {
	ID string `xml:"groupId"`
}

type attachmentXML struct {
	ID          string `xml:"attachmentId"`
	Instance    string `xml:"instanceId,omitempty"`
	DeviceIndex int    `xml:"deviceIndex"`
	CardIndex   int    `xml:"networkCardIndex"`
	Status      string `xml:"status"`
}

type eniXML struct {
	ID               string     `xml:"networkInterfaceId"`
	Zone             string     `xml:"availabilityZone"`
	Subnet           string     `xml:"subnetId"`
	VPC              string     `xml:"vpcId"`
	PrivateIP        string     `xml:"privateIpAddress"`
	MAC              string     `xml:"macAddress"`
	Status           string     `xml:"status"`
	Type             string     `xml:"interfaceType"`
	Description      string     `xml:"description,omitempty"`
	RequesterManaged bool       `xml:"requesterManaged"`
	SourceDestCheck  bool       `xml:"sourceDestCheck"`
	Groups           []groupXML `xml:"groupSet>item"`
	Tags             []tagXML   `xml:"tagSet>item"`
	Association      *struct {
		PublicIP string `xml:"publicIp"`
	} `xml:"association"`
	Attachment *attachmentXML `xml:"attachment"`
	Private    []privateIPXML `xml:"privateIpAddressesSet>item"`
}

type privateIPXML struct {
	IP      string `xml:"privateIpAddress"`
	Primary bool   `xml:"primary"`
}

// nat64Target is the slot subnet's NAT64 route targets now.
func (f *EC2) nat64Target(subnet string) string {
	if id, ok := f.nat64[subnet]; ok {
		return id
	}
	for _, s := range f.cfg.Slots {
		if s.NAT64Route && s.Subnet == subnet {
			return s.ID
		}
	}
	return ""
}

// defaultTarget is the slot a private subnet's 0.0.0.0/0 route targets
// now, or "" for a subnet without one.
func (f *EC2) defaultTarget(subnet string) string {
	if id, ok := f.defaults[subnet]; ok {
		return id
	}
	if sn := f.subnet(subnet); sn != nil {
		return sn.DefaultRoute
	}
	return ""
}

// replaceRoute repoints a subnet table's NAT64 route, or a private
// subnet's 0.0.0.0/0 route: the only routes this fake lets the controller
// change.
func (f *EC2) replaceRoute(q query) (any, error) {
	if subnet, ok := strings.CutPrefix(q.get("RouteTableId"), "rtb-"); ok && f.defaultTarget(subnet) != "" && q.get("DestinationCidrBlock") == "0.0.0.0/0" {
		s := f.slot(q.get("NetworkInterfaceId"))
		if s == nil {
			return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
		}
		if err := f.links.RepointDefault(subnet, s); err != nil {
			return nil, &apiError{http.StatusInternalServerError, "InternalError", fmt.Sprintf("repoint %s's default route at %s: %v", subnet, s.ID, err)}
		}
		f.defaults[subnet] = s.ID
		return struct {
			XMLName   xml.Name `xml:"ReplaceRouteResponse"`
			Xmlns     string   `xml:"xmlns,attr"`
			RequestID string   `xml:"requestId"`
			Return    bool     `xml:"return"`
		}{Xmlns: xmlns, RequestID: f.requestID(), Return: true}, nil
	}
	table, dest := q.get("RouteTableId"), q.get("DestinationIpv6CidrBlock")
	subnet, ok := strings.CutPrefix(table, "rtb-")
	if !ok || f.nat64Target(subnet) == "" {
		return nil, notFound("InvalidRouteTableID.NotFound", table)
	}
	if dest != NAT64Prefix || q.get("DestinationCidrBlock") != "" {
		return nil, notFound("InvalidRoute.NotFound", fmt.Sprintf("no route to %s%s in %s", dest, q.get("DestinationCidrBlock"), table))
	}
	s := f.slot(q.get("NetworkInterfaceId"))
	if s == nil {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
	}
	if err := f.links.RepointNAT64(subnet, s); err != nil {
		return nil, &apiError{http.StatusInternalServerError, "InternalError", fmt.Sprintf("repoint %s's NAT64 route at %s: %v", subnet, s.ID, err)}
	}
	f.nat64[subnet] = s.ID
	return struct {
		XMLName   xml.Name `xml:"ReplaceRouteResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Return    bool     `xml:"return"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Return: true}, nil
}

func (f *EC2) subnet(id string) *Subnet {
	for i := range f.cfg.Subnets {
		if f.cfg.Subnets[i].ID == id {
			return &f.cfg.Subnets[i]
		}
	}
	return nil
}

func (f *EC2) slot(id string) *Slot {
	for i := range f.cfg.Slots {
		if f.cfg.Slots[i].ID == id {
			return &f.cfg.Slots[i]
		}
	}
	return nil
}

func (f *EC2) instance(id string) *Instance {
	for i := range f.cfg.Instances {
		if f.cfg.Instances[i].ID == id {
			return &f.cfg.Instances[i]
		}
	}
	return nil
}

func (f *EC2) eniXML(s *Slot) eniXML {
	e := eniXML{
		ID: s.ID, Zone: f.subnet(s.Subnet).Zone, Subnet: s.Subnet, VPC: f.cfg.VPC,
		PrivateIP: s.PrivateIP, MAC: s.MAC, Status: "available", Type: s.InterfaceType,
		RequesterManaged: s.RequesterManaged, SourceDestCheck: s.SourceDestCheck, Tags: tagsXML(s.Tags),
	}
	if e.Type == "" {
		e.Type = "interface"
	}
	for _, g := range s.Groups {
		e.Groups = append(e.Groups, groupXML{g})
	}
	if s.PublicIP != "" {
		e.Association = &struct {
			PublicIP string `xml:"publicIp"`
		}{s.PublicIP}
	}
	if a := f.attached[s.ID]; a != nil {
		e.Status = "in-use"
		e.Attachment = &attachmentXML{ID: a.ID, Instance: a.Instance, DeviceIndex: a.Device, Status: a.Status}
	}
	e.Private = []privateIPXML{{IP: s.PrivateIP, Primary: true}}
	for _, ip := range slices.Sorted(maps.Keys(f.secondary)) {
		if f.secondary[ip] == s.ID {
			e.Private = append(e.Private, privateIPXML{IP: ip})
		}
	}
	return e
}

func (f *EC2) describeENIs(q query) (any, error) {
	ids := q.list("NetworkInterfaceId")
	filters := q.filters()
	var out []eniXML
	for _, id := range ids {
		if f.slot(id) == nil {
			return nil, notFound("InvalidNetworkInterfaceID.NotFound", id)
		}
	}
	for i := range f.cfg.Slots {
		s := &f.cfg.Slots[i]
		if len(ids) > 0 && !slices.Contains(ids, s.ID) {
			continue
		}
		ok, err := f.matches(s, filters)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, f.eniXML(s))
		}
	}
	// The load balancer's own interfaces, listed only when asked for by
	// filter, as a list by ID names slots only.
	if len(ids) == 0 && f.cfg.LoadBalancer != nil {
		for i := range f.cfg.Subnets {
			sn := &f.cfg.Subnets[i]
			if sn.GWLBAddress == "" {
				continue
			}
			e := f.gwlbENIXML(sn)
			if gwlbENIMatches(e, filters) {
				out = append(out, e)
			}
		}
	}
	return struct {
		XMLName   xml.Name `xml:"DescribeNetworkInterfacesResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Items     []eniXML `xml:"networkInterfaceSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

// gwlbENIXML is the load balancer's network interface in sn, as EC2
// describes one: its description names the load balancer, in a format AWS
// does not document.
func (f *EC2) gwlbENIXML(sn *Subnet) eniXML {
	name := "natterjack"
	if parts := strings.Split(f.cfg.LoadBalancer.ARN, "/"); len(parts) >= 3 {
		name = strings.Join(parts[len(parts)-3:], "/")
	}
	return eniXML{
		ID: "eni-gwlb-" + sn.ID, Zone: sn.Zone, Subnet: sn.ID, VPC: f.cfg.VPC, PrivateIP: sn.GWLBAddress,
		MAC: "02:4e:4a:ff:00:01", Status: "in-use", Type: "gateway_load_balancer", RequesterManaged: true,
		Description: "ELB " + name, Private: []privateIPXML{{IP: sn.GWLBAddress, Primary: true}},
	}
}

// gwlbENIMatches applies the filters the fake knows to a load balancer
// interface, which has no tags.
func gwlbENIMatches(e eniXML, filters map[string][]string) bool {
	for name, values := range filters {
		switch name {
		case "interface-type":
			if !slices.Contains(values, e.Type) {
				return false
			}
		case "subnet-id":
			if !slices.Contains(values, e.Subnet) {
				return false
			}
		case "vpc-id":
			if !slices.Contains(values, e.VPC) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (f *EC2) matches(s *Slot, filters map[string][]string) (bool, error) {
	for name, values := range filters {
		switch {
		case strings.HasPrefix(name, "tag:"):
			v, ok := s.Tags[strings.TrimPrefix(name, "tag:")]
			if !ok || !slices.Contains(values, v) {
				return false, nil
			}
		case name == "vpc-id":
			if !slices.Contains(values, f.cfg.VPC) {
				return false, nil
			}
		case name == "interface-type":
			t := s.InterfaceType
			if t == "" {
				t = "interface"
			}
			if !slices.Contains(values, t) {
				return false, nil
			}
		case name == "subnet-id":
			if !slices.Contains(values, s.Subnet) {
				return false, nil
			}
		default:
			return false, invalid(fmt.Sprintf("The filter '%s' is invalid", name))
		}
	}
	return true, nil
}

func (f *EC2) describeGroups(q query) (any, error) {
	type rangeXML struct {
		CIDR string `xml:"cidrIp"`
	}
	type range6XML struct {
		CIDR string `xml:"cidrIpv6"`
	}
	type permXML struct {
		Protocol string      `xml:"ipProtocol"`
		Ranges   []rangeXML  `xml:"ipRanges>item"`
		Ranges6  []range6XML `xml:"ipv6Ranges>item"`
	}
	type sgXML struct {
		ID     string    `xml:"groupId"`
		VPC    string    `xml:"vpcId"`
		Perms  []permXML `xml:"ipPermissions>item"`
		Egress []permXML `xml:"ipPermissionsEgress>item"`
		Tags   []tagXML  `xml:"tagSet>item"`
	}
	var out []sgXML
	ids := q.list("GroupId")
	// By tag filter: every group whose tags match each filter.
	if flt := q.filters(); len(flt) > 0 {
		for _, g := range f.cfg.SecurityGroups {
			ok := true
			for name, values := range flt {
				k, isTag := strings.CutPrefix(name, "tag:")
				if !isTag || !slices.Contains(values, g.Tags[k]) {
					ok = false
				}
			}
			if ok {
				ids = append(ids, g.ID)
			}
		}
	}
	for _, id := range ids {
		i := slices.IndexFunc(f.cfg.SecurityGroups, func(g SecurityGroup) bool { return g.ID == id })
		if i < 0 {
			return nil, notFound("InvalidGroup.NotFound", id)
		}
		g := sgXML{ID: id, VPC: f.cfg.VPC}
		for _, k := range slices.Sorted(maps.Keys(f.cfg.SecurityGroups[i].Tags)) {
			g.Tags = append(g.Tags, tagXML{k, f.cfg.SecurityGroups[i].Tags[k]})
		}
		if f.cfg.SecurityGroups[i].Inbound {
			g.Perms = append(g.Perms, permXML{Protocol: "tcp", Ranges: []rangeXML{{"0.0.0.0/0"}}})
		}
		if f.cfg.SecurityGroups[i].InboundIPv6 {
			g.Perms = append(g.Perms, permXML{Protocol: "tcp", Ranges6: []range6XML{{"::/0"}}})
		}
		if f.cfg.SecurityGroups[i].Untracked {
			g.Perms = append(g.Perms, permXML{Protocol: "-1", Ranges: []rangeXML{{"0.0.0.0/0"}}})
			g.Egress = append(g.Egress, permXML{Protocol: "-1", Ranges: []rangeXML{{"0.0.0.0/0"}}})
		}
		if f.cfg.SecurityGroups[i].InboundFromVPC {
			p := permXML{Protocol: "-1"}
			for _, sn := range f.cfg.Subnets {
				p.Ranges = append(p.Ranges, rangeXML{sn.CIDR})
			}
			if f.cfg.IPv6CIDR != "" {
				p.Ranges6 = append(p.Ranges6, range6XML{f.cfg.IPv6CIDR})
			}
			g.Perms = append(g.Perms, p)
		}
		out = append(out, g)
	}
	return struct {
		XMLName   xml.Name `xml:"DescribeSecurityGroupsResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Items     []sgXML  `xml:"securityGroupInfo>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

func (f *EC2) describeRouteTables(q query) (any, error) {
	type assocXML struct {
		ID     string `xml:"routeTableAssociationId"`
		Main   bool   `xml:"main"`
		Subnet string `xml:"subnetId,omitempty"`
	}
	type routeXML struct {
		Dest    string `xml:"destinationCidrBlock,omitempty"`
		Dest6   string `xml:"destinationIpv6CidrBlock,omitempty"`
		Gateway string `xml:"gatewayId,omitempty"`
		ENI     string `xml:"networkInterfaceId,omitempty"`
		State   string `xml:"state"`
	}
	type rtXML struct {
		ID     string     `xml:"routeTableId"`
		VPC    string     `xml:"vpcId"`
		Assocs []assocXML `xml:"associationSet>item"`
		Routes []routeXML `xml:"routeSet>item"`
		Tags   []tagXML   `xml:"tagSet>item"`
	}
	for name, values := range q.filters() {
		if name != "vpc-id" {
			return nil, invalid(fmt.Sprintf("The filter '%s' is invalid", name))
		}
		if !slices.Contains(values, f.cfg.VPC) {
			return struct {
				XMLName   xml.Name `xml:"DescribeRouteTablesResponse"`
				RequestID string   `xml:"requestId"`
			}{RequestID: f.requestID()}, nil
		}
	}
	// The main table routes to the internet gateway; a subnet without
	// internet gets its own table without that route. Route targets sit
	// in the main table as routes to on-premises ranges.
	main := rtXML{
		ID: "rtb-main", VPC: f.cfg.VPC,
		Assocs: []assocXML{{ID: "rtbassoc-main", Main: true}},
		Routes: []routeXML{{Dest: "0.0.0.0/0", Gateway: "igw-fake", State: "active"}},
	}
	for i, s := range f.cfg.Slots {
		if s.RouteTarget {
			// As in EC2, a route to a detached interface is a blackhole.
			state := "blackhole"
			if f.attached[s.ID] != nil {
				state = "active"
			}
			main.Routes = append(main.Routes, routeXML{Dest: fmt.Sprintf("192.168.%d.0/24", i), ENI: s.ID, State: state})
		}
	}
	tables := []rtXML{main}
	// A private subnet sends 0.0.0.0/0 to a slot, from a table of its own
	// the controller may repoint.
	for _, sn := range f.cfg.Subnets {
		target := f.defaultTarget(sn.ID)
		if target == "" {
			continue
		}
		state := "blackhole"
		if f.attached[target] != nil {
			state = "active"
		}
		tables = append(tables, rtXML{
			ID: "rtb-" + sn.ID, VPC: f.cfg.VPC,
			Assocs: []assocXML{{ID: "rtbassoc-" + sn.ID, Subnet: sn.ID}},
			Routes: []routeXML{{Dest: "0.0.0.0/0", ENI: target, State: state}},
			Tags:   []tagXML{{Key: "natterjack.io/routes", Value: f.cfg.Cluster}},
		})
	}
	// A subnet whose route table sends NAT64 to a slot has a table of its
	// own: a table holds one route per destination, and each zone's
	// subnets send NAT64 to that zone's slot.
	// These tables carry natterjack.io/routes=<cluster>: the controller may
	// repoint them.
	for _, s := range f.cfg.Slots {
		if !s.NAT64Route {
			continue
		}
		target := f.nat64Target(s.Subnet)
		state := "blackhole"
		if f.attached[target] != nil {
			state = "active"
		}
		tables = append(tables, rtXML{
			ID: "rtb-" + s.Subnet, VPC: f.cfg.VPC,
			Assocs: []assocXML{{ID: "rtbassoc-" + s.Subnet, Subnet: s.Subnet}},
			Routes: []routeXML{
				{Dest: "0.0.0.0/0", Gateway: "igw-fake", State: "active"},
				{Dest6: NAT64Prefix, ENI: target, State: state},
			},
			Tags: []tagXML{{Key: "natterjack.io/routes-nat64", Value: f.cfg.Cluster}},
		})
	}
	for _, sn := range f.cfg.Subnets {
		if sn.NoInternet {
			tables = append(tables, rtXML{
				ID: "rtb-" + sn.ID, VPC: f.cfg.VPC,
				Assocs: []assocXML{{ID: "rtbassoc-" + sn.ID, Subnet: sn.ID}},
				Routes: []routeXML{{Dest: "10.0.0.0/8", Gateway: "local", State: "active"}},
			})
		}
	}
	return struct {
		XMLName   xml.Name `xml:"DescribeRouteTablesResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Items     []rtXML  `xml:"routeTableSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: tables}, nil
}

type instanceENIXML struct {
	ID         string        `xml:"networkInterfaceId"`
	Attachment attachmentXML `xml:"attachment"`
}

type instanceXML struct {
	ID        string `xml:"instanceId"`
	Placement struct {
		Zone string `xml:"availabilityZone"`
	} `xml:"placement"`
	Tags []tagXML         `xml:"tagSet>item"`
	ENIs []instanceENIXML `xml:"networkInterfaceSet>item"`
}

func (f *EC2) instanceXML(in *Instance) instanceXML {
	x := instanceXML{ID: in.ID, Tags: tagsXML(in.Tags)}
	x.Placement.Zone = in.Zone
	x.ENIs = []instanceENIXML{{ID: "eni-primary-" + in.ID, Attachment: attachmentXML{ID: "eni-attach-primary-" + in.ID, Status: "attached"}}}
	for _, id := range slices.Sorted(maps.Keys(f.attached)) {
		if a := f.attached[id]; a.Instance == in.ID {
			x.ENIs = append(x.ENIs, instanceENIXML{ID: id, Attachment: attachmentXML{ID: a.ID, DeviceIndex: a.Device, Status: a.Status}})
		}
	}
	return x
}

func (f *EC2) describeInstances(q query) (any, error) {
	type resXML struct {
		ID        string        `xml:"reservationId"`
		Instances []instanceXML `xml:"instancesSet>item"`
	}
	ids := q.list("InstanceId")
	var out []resXML
	for _, id := range ids {
		in := f.instance(id)
		if in == nil {
			return nil, notFound("InvalidInstanceID.NotFound", id)
		}
		out = append(out, resXML{ID: "r-" + id, Instances: []instanceXML{f.instanceXML(in)}})
	}
	if len(ids) == 0 {
		for i := range f.cfg.Instances {
			in := &f.cfg.Instances[i]
			out = append(out, resXML{ID: "r-" + in.ID, Instances: []instanceXML{f.instanceXML(in)}})
		}
	}
	return struct {
		XMLName   xml.Name `xml:"DescribeInstancesResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Items     []resXML `xml:"reservationSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

func (f *EC2) describeSubnets(q query) (any, error) {
	type subnetXML struct {
		ID   string `xml:"subnetId"`
		VPC  string `xml:"vpcId"`
		CIDR string `xml:"cidrBlock"`
		Zone string `xml:"availabilityZone"`
	}
	var out []subnetXML
	for _, id := range q.list("SubnetId") {
		sn := f.subnet(id)
		if sn == nil {
			return nil, notFound("InvalidSubnetID.NotFound", id)
		}
		out = append(out, subnetXML{sn.ID, f.cfg.VPC, sn.CIDR, sn.Zone})
	}
	return struct {
		XMLName   xml.Name    `xml:"DescribeSubnetsResponse"`
		Xmlns     string      `xml:"xmlns,attr"`
		RequestID string      `xml:"requestId"`
		Items     []subnetXML `xml:"subnetSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

// describeVPCs gives the fake VPC its subnets' blocks and its IPv6 block.
func (f *EC2) describeVPCs(q query) (any, error) {
	type stateXML struct {
		State string `xml:"state"`
	}
	type assocXML struct {
		CIDR  string   `xml:"cidrBlock"`
		State stateXML `xml:"cidrBlockState"`
	}
	type assoc6XML struct {
		CIDR  string   `xml:"ipv6CidrBlock"`
		State stateXML `xml:"ipv6CidrBlockState"`
	}
	type vpcXML struct {
		ID      string      `xml:"vpcId"`
		Blocks  []assocXML  `xml:"cidrBlockAssociationSet>item"`
		Blocks6 []assoc6XML `xml:"ipv6CidrBlockAssociationSet>item"`
	}
	var out []vpcXML
	for _, id := range q.list("VpcId") {
		if id != f.cfg.VPC {
			return nil, notFound("InvalidVpcID.NotFound", id)
		}
		v := vpcXML{ID: id}
		for _, sn := range f.cfg.Subnets {
			v.Blocks = append(v.Blocks, assocXML{sn.CIDR, stateXML{"associated"}})
		}
		if f.cfg.IPv6CIDR != "" {
			v.Blocks6 = append(v.Blocks6, assoc6XML{f.cfg.IPv6CIDR, stateXML{"associated"}})
		}
		out = append(out, v)
	}
	return struct {
		XMLName   xml.Name `xml:"DescribeVpcsResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Items     []vpcXML `xml:"vpcSet>item"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Items: out}, nil
}

func (f *EC2) attach(q query) (any, error) {
	s := f.slot(q.get("NetworkInterfaceId"))
	if s == nil {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
	}
	in := f.instance(q.get("InstanceId"))
	if in == nil {
		return nil, notFound("InvalidInstanceID.NotFound", q.get("InstanceId"))
	}
	device, err := strconv.Atoi(q.get("DeviceIndex"))
	if err != nil || device < 1 {
		return nil, invalid("DeviceIndex must be a positive integer")
	}
	if a := f.attached[s.ID]; a != nil {
		return nil, &apiError{
			http.StatusBadRequest, "InvalidParameterValue",
			fmt.Sprintf("Interface: [%s] in use.", s.ID),
		}
	}
	if zone := f.subnet(s.Subnet).Zone; zone != in.Zone {
		return nil, &apiError{
			http.StatusBadRequest, "InvalidParameterCombination",
			fmt.Sprintf("You may not attach a network interface to an instance if they are not in the same availability zone (%s, %s)", zone, in.Zone),
		}
	}
	for _, a := range f.attached {
		if a.Instance == in.ID && a.Device == device {
			return nil, invalid(fmt.Sprintf("Instance '%s' already has an interface attached at device index '%d'.", in.ID, device))
		}
	}
	if in.MaxInterfaces > 0 {
		count := 1
		for _, a := range f.attached {
			if a.Instance == in.ID {
				count++
			}
		}
		if count >= in.MaxInterfaces {
			return nil, &apiError{
				http.StatusBadRequest, "AttachmentLimitExceeded",
				fmt.Sprintf("Interface count %d exceeds the limit for this instance type", count+1),
			}
		}
	}
	f.noteUntracked(s, "attached")
	if err := f.links.Attach(s, in); err != nil {
		return nil, &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
	}
	a := &attachment{ID: fmt.Sprintf("eni-attach-%04d", f.seq), Instance: in.ID, Device: device, Status: "attached"}
	f.attached[s.ID] = a
	return struct {
		XMLName      xml.Name `xml:"AttachNetworkInterfaceResponse"`
		Xmlns        string   `xml:"xmlns,attr"`
		RequestID    string   `xml:"requestId"`
		AttachmentID string   `xml:"attachmentId"`
		CardIndex    int      `xml:"networkCardIndex"`
	}{Xmlns: xmlns, RequestID: f.requestID(), AttachmentID: a.ID}, nil
}

func (f *EC2) detach(q query) (any, error) {
	id := q.get("AttachmentId")
	var slotID string
	for sid, a := range f.attached {
		if a.ID == id {
			slotID = sid
		}
	}
	if slotID == "" {
		return nil, notFound("InvalidAttachmentID.NotFound", id)
	}
	a := f.attached[slotID]
	if a.Status != "detaching" {
		f.noteUntracked(f.slot(slotID), "detached")
		a.Status = "detaching"
		time.AfterFunc(f.DetachDelay, func() { f.finishDetach(slotID, a) })
	}
	return struct {
		XMLName   xml.Name `xml:"DetachNetworkInterfaceResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Return    bool     `xml:"return"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Return: true}, nil
}

func (f *EC2) finishDetach(slotID string, a *attachment) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attached[slotID] != a {
		return
	}
	if err := f.links.Detach(f.slot(slotID)); err != nil {
		// The slot stays detaching; the provider times out and retries.
		fmt.Printf("detach %s: %v\n", slotID, err)
		time.AfterFunc(f.DetachDelay, func() { f.finishDetach(slotID, a) })
		return
	}
	delete(f.attached, slotID)
}

func (f *EC2) requestID() string { return fmt.Sprintf("fake-%06d", f.seq) }

// State is what /_fake/state returns.
type State struct {
	Attached map[string]*attachment `json:"attached"`
	Calls    map[string]int         `json:"calls"`
	// Targets are the load balancer's registered targets and their health.
	Targets map[string]string `json:"targets,omitempty"`
	// Secondary is the slot holding each secondary private IP.
	Secondary map[string]string `json:"secondary,omitempty"`
	// LoadBalancerDrops counts replies the load balancer dropped.
	LoadBalancerDrops int `json:"loadBalancerDrops,omitempty"`
	// Associations are where each egress Elastic IP is associated, by
	// allocation ID.
	Associations map[string]association `json:"associations,omitempty"`
	// Defaults and NAT64 are the slot each private subnet's 0.0.0.0/0
	// route, and each subnet's NAT64 route, targets now, by subnet.
	Defaults map[string]string `json:"defaults,omitempty"`
	NAT64    map[string]string `json:"nat64,omitempty"`
	// Groups are each slot's security groups now, by slot.
	Groups map[string][]string `json:"groups,omitempty"`
	// UntrackedMoves lists each attach or detach of a slot that carried an
	// untracked group then, as "<slot> attached|detached": a slot must
	// never leave or reach a node with it.
	UntrackedMoves []string `json:"untrackedMoves,omitempty"`
	// TrackedArrivals lists each secondary address moved from one slot to
	// another that did not carry the untracked group then, where the
	// cluster has one, as "<ip> <from>-><to>": the replies of the TCP
	// connections that address carried would be dropped there.
	TrackedArrivals []string `json:"trackedArrivals,omitempty"`
}

func (f *EC2) state() State {
	st := State{Attached: f.attached, Calls: f.calls, Targets: f.targetStates(), Secondary: f.secondary, LoadBalancerDrops: f.lbDrops, Associations: f.associated, Defaults: map[string]string{}, NAT64: map[string]string{}, Groups: map[string][]string{}, UntrackedMoves: f.untrackedMoves, TrackedArrivals: f.trackedArrivals}
	for _, s := range f.cfg.Slots {
		st.Groups[s.ID] = slices.Clone(s.Groups)
	}
	for _, sn := range f.cfg.Subnets {
		if t := f.defaultTarget(sn.ID); t != "" {
			st.Defaults[sn.ID] = t
		}
		if t := f.nat64Target(sn.ID); t != "" {
			st.NAT64[sn.ID] = t
		}
	}
	return st
}

// admin serves GET /_fake/state, POST /_fake/fault?action=&code=&count=,
// and POST (fail) or GET (how many are left) /_fake/fail-self-test?ip=&count=.
func (f *EC2) admin(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/_fake/state" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.state())
	case r.URL.Path == "/_fake/fault" && r.Method == http.MethodPost:
		n, err := strconv.Atoi(r.URL.Query().Get("count"))
		if err != nil || r.URL.Query().Get("action") == "" || r.URL.Query().Get("code") == "" {
			http.Error(w, "want action, code and count", http.StatusBadRequest)
			return
		}
		f.faults[r.URL.Query().Get("action")] = &fault{Code: r.URL.Query().Get("code"), Count: n}
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/_fake/fail-self-test":
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil {
			http.Error(w, "want ip", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprintln(w, selfTestFaultsLeft(ip))
			return
		}
		n, err := strconv.Atoi(r.URL.Query().Get("count"))
		if err != nil {
			http.Error(w, "want count", http.StatusBadRequest)
			return
		}
		failSelfTests(ip, n)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// modifyInterface sets an interface's security groups, as
// ModifyNetworkInterfaceAttribute with SecurityGroupId.N does, and applies
// them to the addresses it holds.
func (f *EC2) modifyInterface(q query) (any, error) {
	s := f.slot(q.get("NetworkInterfaceId"))
	if s == nil {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
	}
	groups := q.list("SecurityGroupId")
	if len(groups) == 0 {
		return nil, invalid("only security groups can be modified here")
	}
	for _, g := range groups {
		if !slices.ContainsFunc(f.cfg.SecurityGroups, func(sg SecurityGroup) bool { return sg.ID == g }) {
			return nil, notFound("InvalidGroup.NotFound", g)
		}
	}
	s.Groups = slices.Clone(groups)
	ips := []string{s.PrivateIP}
	for ip, holder := range f.secondary {
		if holder == s.ID {
			ips = append(ips, ip)
		}
	}
	slices.Sort(ips)
	if err := f.links.SetGroups(s, ips); err != nil {
		return nil, &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
	}
	return struct {
		XMLName   xml.Name `xml:"ModifyNetworkInterfaceAttributeResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		Return    bool     `xml:"return"`
	}{Xmlns: xmlns, RequestID: f.requestID(), Return: true}, nil
}

// noteUntracked records an attach or detach of slot s while it carries an
// untracked group (State.UntrackedMoves).
func (f *EC2) noteUntracked(s *Slot, what string) {
	if s != nil && f.cfg.untracked(s) {
		f.untrackedMoves = append(f.untrackedMoves, s.ID+" "+what)
	}
}

// hasUntracked reports whether the cluster has an untracked group.
func (c *Config) hasUntracked() bool {
	return slices.ContainsFunc(c.SecurityGroups, func(g SecurityGroup) bool { return g.Untracked })
}

// untracked reports whether one of slot s's groups is untracked.
func (c *Config) untracked(s *Slot) bool {
	for _, g := range c.SecurityGroups {
		if g.Untracked && slices.Contains(s.Groups, g.ID) {
			return true
		}
	}
	return false
}
