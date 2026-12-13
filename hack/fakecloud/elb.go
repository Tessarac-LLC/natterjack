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
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// LoadBalancer is the fake's one Gateway Load Balancer and its target
// group of IP targets over GENEVE.
type LoadBalancer struct {
	ARN            string `json:"arn"`
	TargetGroupARN string `json:"targetGroupARN"`
	// Subnets are the subnets it has an address in, one per zone.
	Subnets []string `json:"subnets"`
	// DeregistrationDelay is the target group's, in seconds.
	DeregistrationDelay int `json:"deregistrationDelay"`
	// HealthCheckPort is where it checks targets: HTTP GET /healthz.
	HealthCheckPort int `json:"healthCheckPort"`
	// Clients are the subnets whose route tables send their instance to
	// the load balancer's endpoint.
	Clients []string `json:"clients"`
}

const elbXMLNS = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"

// elbResponse wraps an Elastic Load Balancing Query API result: result's
// fields become the children of <ActionResult>.
func elbResponse(action string, result any) any {
	inner, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"x"`
		Fields  any
	}{Fields: result})
	if err != nil {
		inner = nil
	}
	// Drop <x><Fields> and </Fields></x>: what is left is result's fields.
	body := strings.TrimSuffix(strings.TrimPrefix(string(inner), "<x><Fields>"), "</Fields></x>")
	if body == "<x></x>" || body == "<x><Fields></Fields></x>" {
		body = ""
	}
	type resultXML struct {
		XMLName xml.Name
		Inner   string `xml:",innerxml"`
	}
	return struct {
		XMLName  xml.Name
		Xmlns    string    `xml:"xmlns,attr"`
		Result   resultXML `xml:""`
		Metadata struct {
			RequestID string `xml:"RequestId"`
		} `xml:"ResponseMetadata"`
	}{XMLName: xml.Name{Local: action + "Response"}, Xmlns: elbXMLNS, Result: resultXML{XMLName: xml.Name{Local: action + "Result"}, Inner: body}}
}

func (f *EC2) loadBalancing(action string, q query) (any, error) {
	lb := f.cfg.LoadBalancer
	if lb == nil {
		return nil, &apiError{http.StatusBadRequest, "LoadBalancerNotFound", "this fake VPC has no load balancer"}
	}
	notFound := &apiError{http.StatusBadRequest, "TargetGroupNotFound", "One or more target groups not found"}
	tgArg := func() error {
		if q.get("TargetGroupArn") != lb.TargetGroupARN {
			return notFound
		}
		return nil
	}
	switch action {
	case "DescribeTargetGroups":
		arns := q.list("TargetGroupArns.member")
		if !slices.Equal(arns, []string{lb.TargetGroupARN}) {
			return nil, notFound
		}
		type tgXML struct {
			ARN        string   `xml:"TargetGroupArn"`
			Name       string   `xml:"TargetGroupName"`
			Protocol   string   `xml:"Protocol"`
			Port       int      `xml:"Port"`
			TargetType string   `xml:"TargetType"`
			LBs        []string `xml:"LoadBalancerArns>member"`
		}
		return elbResponse(action, struct {
			Groups []tgXML `xml:"TargetGroups>member"`
		}{[]tgXML{{lb.TargetGroupARN, "natterjack", "GENEVE", 6081, "ip", []string{lb.ARN}}}}), nil
	case "DescribeTargetGroupAttributes":
		if err := tgArg(); err != nil {
			return nil, err
		}
		type attrXML struct {
			Key   string `xml:"Key"`
			Value string `xml:"Value"`
		}
		return elbResponse(action, struct {
			Attrs []attrXML `xml:"Attributes>member"`
		}{[]attrXML{{"deregistration_delay.timeout_seconds", strconv.Itoa(lb.DeregistrationDelay)}, {"stickiness.enabled", "false"}}}), nil
	case "DescribeTargetHealth":
		if err := tgArg(); err != nil {
			return nil, err
		}
		type descXML struct {
			ID    string `xml:"Target>Id"`
			Port  int    `xml:"Target>Port"`
			State string `xml:"TargetHealth>State"`
		}
		var out []descXML
		for _, ip := range slices.Sorted(maps.Keys(f.registered)) {
			st := f.health[ip]
			if st == "" {
				st = "initial"
			}
			out = append(out, descXML{ip, 6081, st})
		}
		return elbResponse(action, struct {
			Descs []descXML `xml:"TargetHealthDescriptions>member"`
		}{out}), nil
	case "DescribeLoadBalancers":
		if !slices.Equal(q.list("LoadBalancerArns.member"), []string{lb.ARN}) {
			return nil, &apiError{http.StatusBadRequest, "LoadBalancerNotFound", "One or more load balancers not found"}
		}
		type azXML struct {
			Zone   string `xml:"ZoneName"`
			Subnet string `xml:"SubnetId"`
		}
		var azs []azXML
		for _, id := range lb.Subnets {
			sn := f.subnet(id)
			if sn == nil {
				return nil, fmt.Errorf("load balancer subnet %s is not in the fake VPC", id)
			}
			azs = append(azs, azXML{sn.Zone, sn.ID})
		}
		type lbXML struct {
			ARN  string  `xml:"LoadBalancerArn"`
			Type string  `xml:"Type"`
			AZs  []azXML `xml:"AvailabilityZones>member"`
		}
		return elbResponse(action, struct {
			LBs []lbXML `xml:"LoadBalancers>member"`
		}{[]lbXML{{lb.ARN, "gateway", azs}}}), nil
	case "RegisterTargets", "DeregisterTargets":
		if err := tgArg(); err != nil {
			return nil, err
		}
		for i := 1; ; i++ {
			ip := q.get(fmt.Sprintf("Targets.member.%d.Id", i))
			if ip == "" {
				break
			}
			if action == "RegisterTargets" {
				f.registered[ip] = true
			} else {
				delete(f.registered, ip)
				delete(f.health, ip)
			}
		}
		return elbResponse(action, struct{}{}), nil
	}
	return nil, &apiError{http.StatusBadRequest, "InvalidAction", action}
}

// assignPrivateIPs moves secondary private IPs to a slot, as EC2's
// AssignPrivateIpAddresses does with AllowReassignment; without it, an
// address another interface holds is refused.
func (f *EC2) assignPrivateIPs(q query) (any, error) {
	to := f.slot(q.get("NetworkInterfaceId"))
	if to == nil {
		return nil, notFound("InvalidNetworkInterfaceID.NotFound", q.get("NetworkInterfaceId"))
	}
	ips := q.list("PrivateIpAddress")
	subnet, _ := netip.ParsePrefix(f.subnet(to.Subnet).CIDR)
	for _, ip := range ips {
		if from, ok := f.secondary[ip]; ok && from != to.ID && q.get("AllowReassignment") != "true" {
			// As EC2 answers (measured, us-east-1, 2026-12-13).
			return nil, &apiError{http.StatusBadRequest, "InvalidParameterValue", fmt.Sprintf("[%s] assigned, but move is not allowed.", ip)}
		}
		// EC2 assigns an interface only addresses of its own subnet.
		if a, err := netip.ParseAddr(ip); err != nil || !subnet.Contains(a) {
			return nil, invalid(fmt.Sprintf("%s is not in the subnet of %s", ip, to.ID))
		}
	}
	for _, ip := range ips {
		if from, ok := f.secondary[ip]; ok && from != to.ID && f.cfg.hasUntracked() && !f.cfg.untracked(to) {
			// A connection's address arriving on a tracked interface:
			// EC2 drops the replies of TCP connections it did not see
			// start (State.TrackedArrivals).
			f.trackedArrivals = append(f.trackedArrivals, ip+" "+from+"->"+to.ID)
		}
		if err := f.links.MoveAddress(ip, to); err != nil {
			return nil, &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
		}
		f.secondary[ip] = to.ID
		// An Elastic IP does not follow its private address to another
		// interface (measured on AWS: test/gwlb-proto/RESULTS.md, sections
		// 5 and 6): it stops reaching the internet until it is associated
		// again where the address now is.
		if err := f.syncEgress(ip); err != nil {
			return nil, &apiError{http.StatusInternalServerError, "InternalError", err.Error()}
		}
	}
	return struct {
		XMLName   xml.Name `xml:"AssignPrivateIpAddressesResponse"`
		Xmlns     string   `xml:"xmlns,attr"`
		RequestID string   `xml:"requestId"`
		ENI       string   `xml:"networkInterfaceId"`
	}{Xmlns: xmlns, RequestID: f.requestID(), ENI: to.ID}, nil
}

// SetHealth records what the load balancer's health check found for a
// target, for DescribeTargetHealth.
func (f *EC2) SetHealth(ip, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registered[ip] {
		f.health[ip] = state
	}
}

// targetStates are the registered targets and their health.
func (f *EC2) targetStates() map[string]string {
	out := map[string]string{}
	for ip := range f.registered {
		st := f.health[ip]
		if st == "" {
			st = "initial"
		}
		out[ip] = st
	}
	return out
}

// Targets are the registered targets now.
func (f *EC2) Targets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(maps.Keys(f.registered))
}

// HolderOf is the slot holding a secondary address now.
func (f *EC2) HolderOf(ip string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secondary[ip]
}
