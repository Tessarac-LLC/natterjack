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

package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/smithy-go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// TargetMove moves a slot's Gateway Load Balancer target address to another
// slot's interface. The load balancer keeps sending the address's flows to
// it, so they reach whichever gateway holds it: a dead gateway's flows go to
// a live one in a second or two, where waiting for the load balancer's own
// health check or deregistration takes 15 s or more.
type TargetMove struct {
	Pool     string
	IP       string
	From, To string
	Reason   string
	// GaveUp: as RouteMove's.
	GaveUp bool
}

// TargetChange registers or deregisters IP targets in a target group.
type TargetChange struct {
	Pool           string
	TargetGroupARN string
	// Register is true to register IPs, false to deregister them.
	Register bool
	IPs      []string
	Reason   string
}

// planLoadBalancers plans each GatewayLoadBalancer pool's target addresses:
// where each slot's target address sits, which addresses are registered,
// and what each of the pool's gateways must take traffic on.
//
// A slot's target address stays on its own slot while that slot's gateway
// serves. When the gateway stops serving without warning, the address moves
// to the least loaded serving slot of the pool in the same zone (the load
// balancer does not cross zones), and comes back once its own slot serves
// again: the flows the stand-in carried for it then break, as they did when
// it moved away. A gateway drained on purpose is deregistered instead: the
// load balancer stops giving it new flows and lets the ones it has finish
// before the slot moves.
//
// A target group belongs to one pool. Of several pools naming it, the oldest
// keeps it; the others get nothing registered or moved, and their gateways
// take GENEVE from nobody, until their spec names another.
//
// With stateSync, a slot's target address goes wherever its egress address
// goes (planEgress), so the flows the load balancer sends to it meet the
// state cached for them, and comes home with it.
func planLoadBalancers(in Input, p *Plan, byInstance map[string]*Node, e egressPlan) {
	l := newLiveness(in, p, byInstance)
	draining := map[string]bool{}
	for _, w := range p.Agents {
		if !w.DrainStarted.IsZero() {
			draining[w.Gateway.SlotID] = true
		}
	}
	// What each agent's pod says now, for a target group not read this pass.
	written := map[string]*v1.Gateway{}
	for i := range in.Nodes {
		if a := in.Nodes[i].Agent; a != nil && a.Gateway != nil {
			written[a.Pod] = a.Gateway
		}
	}
	owner := targetGroupOwners(in.Pools)
	for _, pool := range in.Pools {
		lb := pool.Spec.GatewayLoadBalancer
		if pool.Spec.RouteMode != v1.RouteModeGatewayLoadBalancer || lb == nil {
			continue
		}
		gone, isGone := in.TargetGroupsGone[lb.TargetGroupARN]
		if isGone {
			if p.TargetGroupMissing == nil {
				p.TargetGroupMissing = map[string]string{}
			}
			p.TargetGroupMissing[pool.Name] = gone
		} else if _, read := in.LoadBalancers[lb.TargetGroupARN]; !read {
			if p.TargetGroupUnread == nil {
				p.TargetGroupUnread = map[string]bool{}
			}
			p.TargetGroupUnread[pool.Name] = true
		}
		if o := owner[lb.TargetGroupARN]; o != pool.Name {
			if p.TargetGroupShared == nil {
				p.TargetGroupShared = map[string]string{}
			}
			p.TargetGroupShared[pool.Name] = o
			// Its targets registered before it was refused (as when the
			// older pool moved to this group) would get flows its gateways
			// now refuse: they leave the group.
			if state, known := in.LoadBalancers[lb.TargetGroupARN]; known {
				var out []string
				for _, s := range in.Slots {
					if health, ok := state.Registered[s.TargetIP]; l.poolOf[s.ID] == pool.Name && s.TargetIP != "" && ok && cloud.TargetInService(health) {
						out = append(out, s.TargetIP)
					}
				}
				if len(out) > 0 {
					slices.Sort(out)
					p.TargetChanges = append(p.TargetChanges, TargetChange{Pool: pool.Name, TargetGroupARN: lb.TargetGroupARN, IPs: out, Reason: "pool " + o + ", older, keeps this target group"})
				}
			}
			for pod, w := range p.Agents {
				if w.Gateway.Pool == pool.Name {
					w.Gateway.LoadBalancer = &v1.GatewayLoadBalancer{TargetIPs: []string{}, Sources: []string{}, HealthCheckPort: healthCheckPort(lb)}
					p.Agents[pod] = w
				}
			}
			continue
		}
		state, known := in.LoadBalancers[lb.TargetGroupARN]
		var slots []cloud.Slot
		for _, s := range in.Slots {
			if l.poolOf[s.ID] == pool.Name {
				slots = append(slots, s)
			}
		}
		live := func(s cloud.Slot) bool {
			_, ok := l.serving(s)
			return ok && !draining[s.ID]
		}
		// holder is the slot whose interface has each target address now.
		holder := map[string]string{}
		byID := map[string]cloud.Slot{}
		for _, s := range slots {
			byID[s.ID] = s
			for _, ip := range s.SecondaryIPs {
				holder[ip] = s.ID
			}
		}
		held := map[string]int{} // slot -> target addresses it holds, after moves
		for _, s := range slots {
			if s.TargetIP != "" && holder[s.TargetIP] != "" {
				held[holder[s.TargetIP]]++
			}
		}
		// pick is the live slot of zone holding the fewest addresses, ties
		// to the lowest ID.
		pick := func(zone string) string {
			best := ""
			for _, s := range slots {
				if s.Zone != zone || !live(s) {
					continue
				}
				if best == "" || held[s.ID] < held[best] {
					best = s.ID
				}
			}
			return best
		}
		var register, deregister, untargeted []string
		final := map[string]string{} // target address -> slot that will hold it
		// incoming is each target address waiting for the taker of its
		// slot's egress address, by that taker: its gateway takes the
		// address from its assignment before the address moves, so the
		// load balancer's traffic is taken from the moment EC2 delivers it
		// there, not only once the assignment written after the move is
		// applied.
		incoming := map[string]string{}
		for _, s := range slots {
			ip := s.TargetIP
			if ip == "" {
				untargeted = append(untargeted, s.ID+": no "+v1.TagTargetIP+" tag")
				continue
			}
			from := holder[ip]
			if from == "" {
				// Not on any slot of the pool: nothing to move or register.
				untargeted = append(untargeted, s.ID+": its target address "+ip+" is on no slot of the pool")
				continue
			}
			to := from
			reason := ""
			h := byID[from]
			pending, gaveUp := false, false
			_, follows := e.to[s.ID]
			follows = follows && pool.Spec.StateSyncEnabled()
			switch {
			case follows:
				// Once the gateway its egress address went to holds it, with
				// the flows committed; until then it stays where it is.
				follow, ok := e.follows(s.ID)
				switch {
				case follow == from:
				case ok:
					to, reason = follow, "with the slot's egress address"
				case e.gaveUp[s.ID] != "":
					// The taker stopped serving or did not hold the address
					// in time: as without state sync. The clock is kept
					// until it has moved, so a failed move, or one with
					// nowhere to go yet, is retried every pass.
					if p.FollowWaiting == nil {
						p.FollowWaiting = map[string]bool{}
					}
					p.FollowWaiting[s.ID] = true
					if !live(h) {
						why, _ := l.serving(h)
						if alt := pick(s.Zone); alt != "" && alt != from {
							to, reason, gaveUp = alt, joinReason("the gateway holding it is not serving: "+why, "no longer waiting for the taker of its egress address: "+e.gaveUp[s.ID]), true
						}
					}
				default:
					// Registered meanwhile: it moves within a second.
					pending = true
					if taker := e.to[s.ID]; taker != "" && taker != from {
						incoming[ip] = taker
					}
					if p.FollowWaiting == nil {
						p.FollowWaiting = map[string]bool{}
					}
					p.FollowWaiting[s.ID] = true
				}
			case live(s) && from != s.ID:
				to, reason = s.ID, "back on its own slot, whose gateway serves again"
			case live(h):
			case draining[from]:
				// Drained on purpose: deregistered below, not moved.
			default:
				why, _ := l.serving(h)
				if alt := pick(s.Zone); alt != "" {
					to, reason = alt, "the gateway holding it is not serving: "+why
				}
			}
			if to != from {
				held[from]--
				held[to]++
				p.TargetMoves = append(p.TargetMoves, TargetMove{Pool: pool.Name, IP: ip, From: from, To: to, Reason: reason, GaveUp: gaveUp})
			}
			final[ip] = to
			want := live(byID[to]) || follows && (e.home[to] || pending)
			if !known {
				continue
			}
			// A draining target is deregistered already: one whose
			// gateway serves is registered again at once (AWS: "You can
			// register the target with the target group again when you are
			// ready for it to resume receiving traffic"), and one whose
			// gateway does not is left to finish.
			health, listed := state.Registered[ip]
			inService := listed && cloud.TargetInService(health)
			// A target that came home with its egress address stays
			// registered while its gateway, holding the flows, passes its
			// self-tests; a new one is not registered before it serves.
			if follows && e.settling[to] && inService {
				want = true
			}
			switch {
			case want && !inService:
				register = append(register, ip)
			case !want && inService:
				deregister = append(deregister, ip)
			}
		}
		if len(untargeted) > 0 {
			slices.Sort(untargeted)
			if p.Untargeted == nil {
				p.Untargeted = map[string][]string{}
			}
			p.Untargeted[pool.Name] = untargeted
		}
		if len(register) > 0 {
			slices.Sort(register)
			p.TargetChanges = append(p.TargetChanges, TargetChange{Pool: pool.Name, TargetGroupARN: lb.TargetGroupARN, Register: true, IPs: register, Reason: "their gateways serve"})
		}
		if len(deregister) > 0 {
			slices.Sort(deregister)
			p.TargetChanges = append(p.TargetChanges, TargetChange{Pool: pool.Name, TargetGroupARN: lb.TargetGroupARN, IPs: deregister, Reason: "their gateways are draining or not serving"})
		}
		// Every gateway of the pool takes the load balancer's traffic on
		// the addresses it will hold, from the load balancer's addresses in
		// its zone. A target group not read this pass keeps the sources the
		// gateway already has for its slot: a failed read is no reason to
		// stop taking the load balancer's traffic.
		for pod, w := range p.Agents {
			if w.Gateway.Pool != pool.Name {
				continue
			}
			s, ok := byID[w.Gateway.SlotID]
			if !ok {
				continue
			}
			var ips []string
			for ip, slot := range final {
				if slot == s.ID || incoming[ip] == s.ID {
					ips = append(ips, ip)
				}
			}
			slices.Sort(ips)
			sources := slices.Clone(state.Sources[s.Zone])
			// Only when the read failed: a group that is gone keeps no
			// sources, since the load balancer's addresses go back to the
			// subnet, where another interface may take them.
			if g := written[pod]; !known && !isGone && g != nil && g.SlotID == s.ID && g.LoadBalancer != nil {
				sources = slices.Clone(g.LoadBalancer.Sources)
			}
			slices.Sort(sources)
			w.Gateway.LoadBalancer = &v1.GatewayLoadBalancer{TargetIPs: ips, Sources: sources, HealthCheckPort: healthCheckPort(lb)}
			p.Agents[pod] = w
		}
	}
}

// targetGroupOwners maps each target group of a GatewayLoadBalancer pool to
// the pool that keeps it: the oldest naming it, ties to the lowest name.
func targetGroupOwners(pools []Pool) map[string]string {
	owner := map[string]Pool{}
	for _, pl := range pools {
		lb := pl.Spec.GatewayLoadBalancer
		if pl.Spec.RouteMode != v1.RouteModeGatewayLoadBalancer || lb == nil {
			continue
		}
		o, ok := owner[lb.TargetGroupARN]
		if !ok || pl.Created.Before(o.Created) || (pl.Created.Equal(o.Created) && pl.Name < o.Name) {
			owner[lb.TargetGroupARN] = pl
		}
	}
	out := map[string]string{}
	for arn, pl := range owner {
		out[arn] = pl.Name
	}
	return out
}

// healthCheckPort is the pool's, or the API default when unset (as in a
// pool written before defaulting).
func healthCheckPort(lb *v1.GatewayLoadBalancerSpec) int32 {
	if lb.HealthCheckPort == 0 {
		return 6088
	}
	return lb.HealthCheckPort
}

// targetGroups are the target groups of the input's GatewayLoadBalancer
// pools, sorted.
func targetGroups(pools []Pool) []string {
	set := map[string]bool{}
	for _, p := range pools {
		if p.Spec.RouteMode == v1.RouteModeGatewayLoadBalancer && p.Spec.GatewayLoadBalancer != nil {
			set[p.Spec.GatewayLoadBalancer.TargetGroupARN] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// joinIPs lists addresses for a message.
func joinIPs(ips []string) string { return strings.Join(ips, ", ") }

// loadBalancers reads the target group of every GatewayLoadBalancer pool.
// One that cannot be read is left out, and its pools get a warning: the
// planner leaves its targets as they are rather than act on nothing.
//
// A target group that does not exist, or cannot carry a pool, is returned in
// gone rather than as an error: no retry will fix it, and the pool's
// TargetGroupMissing condition says so.
func (r *Reconciler) loadBalancers(ctx context.Context, pools []Pool, byName map[string]*v1.EgressPool) (_ map[string]cloud.LoadBalancerState, gone map[string]string, _ []error) {
	arns := targetGroups(pools)
	if len(arns) == 0 {
		return nil, nil, nil
	}
	warn := func(arn string, err error) {
		for _, p := range pools {
			if lb := p.Spec.GatewayLoadBalancer; lb != nil && lb.TargetGroupARN == arn {
				if obj := byName[p.Name]; obj != nil {
					r.Recorder.Eventf(obj, nil, corev1.EventTypeWarning, "TargetGroupUnreadable", "DescribeTargetGroups", "reading target group %s: %v", arn, err)
				}
			}
		}
	}
	lb, ok := r.Provider.(cloud.LoadBalancer)
	if !ok {
		err := errors.New("this cloud provider has no Gateway Load Balancer support")
		for _, arn := range arns {
			warn(arn, err)
		}
		return nil, nil, []error{err}
	}
	out := map[string]cloud.LoadBalancerState{}
	var errs []error
	for _, arn := range arns {
		st, err := lb.LoadBalancerState(ctx, arn)
		if errors.Is(err, cloud.ErrNotFound) || errors.Is(err, cloud.ErrUnusableTargetGroup) {
			if gone == nil {
				gone = map[string]string{}
			}
			gone[arn] = goneReason(arn, err)
			continue
		}
		if err != nil {
			errs = append(errs, r.cloudError("read target group "+arn, err))
			warn(arn, err)
			continue
		}
		out[arn] = st
	}
	return out, gone, errs
}

// goneReason says why a target group cannot be used, in words that stay the
// same from pass to pass: an SDK error's text carries the request's ID,
// which would make the pool's condition, and its Warning event, change on
// every pass.
func goneReason(arn string, err error) string {
	if errors.Is(err, cloud.ErrUnusableTargetGroup) {
		// Built by the provider from the group's type and protocol.
		return err.Error()
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		return fmt.Sprintf("target group %s does not exist (%s: %s)", arn, api.ErrorCode(), api.ErrorMessage())
	}
	return fmt.Sprintf("target group %s does not exist", arn)
}

// targetsFinalizer holds a GatewayLoadBalancer pool until its targets are
// deregistered; AnnotationTargetGroup remembers the target group, which the
// spec no longer names once the pool leaves the mode.
const (
	targetsFinalizer      = v1.Group + "/targets"
	AnnotationTargetGroup = v1.Group + "/target-group"
)

// settleTargets keeps a GatewayLoadBalancer pool's finalizer and target
// group annotation current, and deregisters the pool's targets when it is
// deleted or leaves the mode. gone reports a pool being deleted, which is no
// longer planned. pools are every pool, p among them.
func (r *Reconciler) settleTargets(ctx context.Context, p *v1.EgressPool, pools []v1.EgressPool, slots []cloud.Slot) (gone bool, err error) {
	deleting := p.DeletionTimestamp != nil
	lb := p.Spec.GatewayLoadBalancer
	inMode := !deleting && p.Spec.RouteMode == v1.RouteModeGatewayLoadBalancer && lb != nil
	held := slices.Contains(p.Finalizers, targetsFinalizer)
	arn := p.Annotations[AnnotationTargetGroup]
	switch {
	case inMode && (!held || arn != lb.TargetGroupARN):
		if held && arn != "" && arn != lb.TargetGroupARN {
			// The pool moved to another target group: leave the old one
			// clean first.
			if err := r.deregisterAll(ctx, arn, poolSlots(p, pools, arn, slots)); err != nil {
				return false, err
			}
		}
		patch := client.MergeFrom(p.DeepCopy())
		controllerutil.AddFinalizer(p, targetsFinalizer)
		if p.Annotations == nil {
			p.Annotations = map[string]string{}
		}
		p.Annotations[AnnotationTargetGroup] = lb.TargetGroupARN
		if err := r.Client.Patch(ctx, p, patch); err != nil {
			return false, fmt.Errorf("hold pool %s until its targets are deregistered: %w", p.Name, err)
		}
		return false, nil
	case inMode || !held:
		return deleting, nil
	}
	if arn != "" {
		if err := r.deregisterAll(ctx, arn, poolSlots(p, pools, arn, slots)); err != nil {
			return deleting, err
		}
	}
	patch := client.MergeFrom(p.DeepCopy())
	controllerutil.RemoveFinalizer(p, targetsFinalizer)
	delete(p.Annotations, AnnotationTargetGroup)
	if err := r.Client.Patch(ctx, p, patch); err != nil {
		return deleting, fmt.Errorf("release pool %s: %w", p.Name, err)
	}
	r.Recorder.Eventf(p, nil, corev1.EventTypeNormal, "TargetsDeregistered", "DeregisterTargets", "deregistered this cluster's targets from %s", arn)
	return deleting, nil
}

// poolSlots are the slots whose targets p may deregister from arn: those
// it claims, less any another pool still serving from arn claims too. Only
// these: another pool's targets in the same group, or a slot both claim,
// stay registered when p leaves.
func poolSlots(p *v1.EgressPool, pools []v1.EgressPool, arn string, slots []cloud.Slot) []cloud.Slot {
	in := []Pool{{Name: p.Name, Spec: p.Spec}}
	for i := range pools {
		o := &pools[i]
		lb := o.Spec.GatewayLoadBalancer
		if o.Name == p.Name || o.DeletionTimestamp != nil || o.Spec.RouteMode != v1.RouteModeGatewayLoadBalancer || lb == nil || lb.TargetGroupARN != arn {
			continue
		}
		in = append(in, Pool{Name: o.Name, Spec: o.Spec})
	}
	owners, _ := matchPools(in, slots)
	var out []cloud.Slot
	for _, s := range slots {
		if slices.Equal(owners[s.ID], []string{p.Name}) {
			out = append(out, s)
		}
	}
	return out
}

// deregisterAll deregisters every target of arn that is the target address
// of one of slots and is registered, unused included; a draining one is
// deregistered already. A target group that no longer exists has nothing
// left to deregister.
func (r *Reconciler) deregisterAll(ctx context.Context, arn string, slots []cloud.Slot) error {
	lb, ok := r.Provider.(cloud.LoadBalancer)
	if !ok {
		return errors.New("this cloud provider has no Gateway Load Balancer support")
	}
	st, err := lb.LoadBalancerState(ctx, arn)
	// A group that is gone, or of a type that cannot carry a pool, holds
	// nothing of this cluster's: the controller registers only in a group
	// LoadBalancerState accepts.
	if errors.Is(err, cloud.ErrNotFound) || errors.Is(err, cloud.ErrUnusableTargetGroup) {
		return nil
	}
	if err != nil {
		return r.cloudError("read target group "+arn, err)
	}
	var ips []string
	for _, s := range slots {
		if health, ok := st.Registered[s.TargetIP]; ok && s.TargetIP != "" && cloud.TargetInService(health) {
			ips = append(ips, s.TargetIP)
		}
	}
	if len(ips) == 0 {
		return nil
	}
	slices.Sort(ips)
	if err := lb.DeregisterTargets(ctx, arn, ips); err != nil {
		return r.cloudError("deregister "+joinIPs(ips), err)
	}
	return nil
}
