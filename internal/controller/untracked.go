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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// UntrackedChange adds the untracked groups in Add to a slot and takes
// those in Remove off, in one call: On (Add not empty) gives a held slot
// its group, or swaps another of the cluster's for its own; otherwise it
// takes every one of the cluster's untracked groups off.
type UntrackedChange struct {
	Pool, Slot  string
	Add, Remove []string
	On          bool
	Reason      string
}

// planUntracked gives a state sync slot its untracked security group
// (cloud.Slot.UntrackedGroup: all traffic in and out, so EC2 tracks none
// of its connections, which a takeover's TCP flows need) only while it is
// held: its gateway, on a ready node that agents do not see down, with its
// agent running, says its gateway namespace holds the interface
// (ConditionSlotHeld) and keeps the slot this pass. Every other slot has
// it taken off: one leaving its node, one whose node or agent stops
// reporting (a node rebooting is seen down by its peers' probes within
// about two seconds, and its agent's container is not ready until it runs
// again, well before a host could bring the interface up), and a slot of a
// pool without stateSync, which never needs it and is named in the pool's
// EgressAddressMissing condition until it is off. The gateway namespace's
// default-drop chains keep the internet out of a held slot; nothing in AWS
// would keep it out of a slot the host namespace holds.
func planUntracked(in Input, p *Plan, byInstance map[string]*Node) {
	l := newLiveness(in, p, byInstance)
	sync := map[string]bool{}
	for _, pool := range in.Pools {
		sync[pool.Name] = pool.Spec.StateSyncEnabled()
	}
	leaving := map[string]bool{}
	for _, d := range p.Detaches {
		leaving[d.Slot] = true
	}
	movingOff := map[string][]string{}
	for _, m := range p.EgressMoves {
		if m.From != "" {
			movingOff[m.From] = append(movingOff[m.From], m.IP)
		}
	}
	for _, s := range in.Slots {
		if s.UntrackedGroup == "" && !s.Untracked {
			continue
		}
		pool := l.poolOf[s.ID]
		if s.Untracked && pool != "" && sync[pool] && len(s.ForeignGroups) == 0 && (leaving[s.ID] || s.Detaching) {
			if ips, ok := deadSlotUnreachable(s, byInstance, movingOff[s.ID]); ok {
				// Kept until the cloud lets the slot go (see
				// deadSlotUnreachable); taken off this pass after all if
				// an address it counts on moving away does not move
				// (Plan.keepUnmoved).
				if p.untrackedKept == nil {
					p.untrackedKept = map[string]keptUntracked{}
				}
				p.untrackedKept[s.ID] = keptUntracked{
					change: UntrackedChange{Pool: pool, Slot: s.ID, Remove: slices.Clone(s.UntrackedOn), Reason: "the slot leaves its node, and an address it was to give up stayed on it"},
					ips:    ips,
				}
				continue
			}
		}
		want, why := false, ""
		switch {
		case pool == "":
			why = "no pool claims the slot"
		case !sync[pool]:
			why = "its pool does not sync state"
			if s.Untracked && len(s.ForeignGroups) == 0 {
				if p.EgressMissing == nil {
					p.EgressMissing = map[string][]string{}
				}
				p.EgressMissing[pool] = append(p.EgressMissing[pool], s.ID+": it carries the untracked security group "+strings.Join(s.UntrackedOn, ", ")+", which only a slot of a pool with stateSync Enabled may, while its gateway holds it; taking it off")
				slices.Sort(p.EgressMissing[pool])
			}
		case leaving[s.ID]:
			why = "the slot leaves its node"
		default:
			want, why = slotHeld(s, l, byInstance)
		}
		if s.Untracked && !want {
			if p.UntrackedUnheld == nil {
				p.UntrackedUnheld = map[string]int{}
			}
			p.UntrackedUnheld[pool]++
		}
		if len(s.ForeignGroups) > 0 && pool != "" && (sync[pool] || s.Untracked) {
			// The controller's policy lets it write a slot's groups only
			// when every one is the cluster's: any change would fail, every
			// pass, until these are tagged or off, so none is tried; the
			// condition says why. (A slot of a pool without state sync
			// that does not carry the group needs no change, and its own
			// group may be untagged.)
			if p.EgressMissing == nil {
				p.EgressMissing = map[string][]string{}
			}
			p.EgressMissing[pool] = append(p.EgressMissing[pool], s.ID+": it carries security groups not tagged "+v1.TagCluster+" for this cluster ("+strings.Join(s.ForeignGroups, ", ")+"), so the controller cannot add or remove its untracked group: tag the slot's own group "+v1.TagCluster+" with this cluster's name (a stack or module built without state sync leaves it untagged), and take any other off the slot")
			slices.Sort(p.EgressMissing[pool])
			continue
		}
		c := UntrackedChange{Pool: pool, Slot: s.ID, Reason: why}
		switch {
		case want && s.UntrackedGroup == "":
			continue
		case want && !s.Untracked:
			c.Add, c.On, c.Reason = []string{s.UntrackedGroup}, true, "its gateway holds it in its gateway namespace"
		case want && !slices.Equal(s.UntrackedOn, []string{s.UntrackedGroup}):
			// Held, carrying another of the cluster's untracked groups
			// (another zone's stack's, which that stack's deletion would
			// then wait on): its own group in, the others out, in one
			// call, so it is never without one.
			c.Add, c.On = []string{s.UntrackedGroup}, true
			c.Remove = slices.DeleteFunc(slices.Clone(s.UntrackedOn), func(g string) bool { return g == s.UntrackedGroup })
			c.Reason = "its gateway holds it; swapping " + strings.Join(c.Remove, ", ") + " for its own subnet's " + s.UntrackedGroup
		case !want && s.Untracked:
			c.Remove = slices.Clone(s.UntrackedOn)
		default:
			continue
		}
		p.UntrackedChanges = append(p.UntrackedChanges, c)
	}
}

// keptUntracked is a dead node's slot that keeps its untracked group while
// the cloud detaches it: change takes it off, and the reconciler applies it
// after all if any of ips (the secondary addresses this pass moves off the
// slot) does not move.
type keptUntracked struct {
	change UntrackedChange
	ips    []string
}

// deadSlotUnreachable reports whether slot s, leaving a node that is not
// ready (or an instance of the cluster no node stands for), keeps its
// untracked group until the cloud has let it go, and which of its
// addresses must move away this pass for that.
//
// Taking the group off the moment the node failed, while EC2 still had the
// interface attached, cost a taken-over TCP connection 26 to 28 seconds on
// EKS: its packets left the stand-in and none reached the server until the
// dead slot's detach finished, while the other connections of the same
// address carried on. The group stays only where no address of the slot is
// left for the internet to reach: every secondary address moves off this
// pass, and none it keeps is public (FixedPublic). Its private address then
// admits, besides the VPC every slot admits, only what the VPC routes to it
// from elsewhere (a peering, a VPN), and only until the detach the
// controller forced finishes: seconds, well before a rebooted host could
// configure the interface.
func deadSlotUnreachable(s cloud.Slot, byInstance map[string]*Node, movingOff []string) ([]string, bool) {
	if s.Instance == "" || s.FixedPublic {
		return nil, false
	}
	if n := byInstance[s.Instance]; n != nil && n.Ready {
		return nil, false
	} else if n == nil && !s.InstanceInCluster {
		return nil, false
	}
	for _, ip := range s.SecondaryIPs {
		if !slices.Contains(movingOff, ip) {
			return nil, false
		}
	}
	return slices.Clone(movingOff), true
}

// slotHeld reports whether slot s is held by its gateway, or why not.
func slotHeld(s cloud.Slot, l liveness, byInstance map[string]*Node) (bool, string) {
	n := byInstance[s.Instance]
	switch {
	case s.Instance == "" || n == nil:
		return false, "the slot is on no node of this cluster"
	case !n.Ready:
		return false, "node " + n.Name + " is not ready"
	case n.Agent == nil || !n.Agent.Ready:
		return false, "the agent on node " + n.Name + " is not running"
	case n.Agent.Gateway == nil || n.Agent.Gateway.SlotID != s.ID || n.Agent.SlotHeld != s.ID:
		return false, "the gateway on node " + n.Name + " does not hold the slot in its gateway namespace"
	case l.down[n.Name] != "" && n.Agent.GatewayReady:
		// A gateway that served and stopped answering the agents' probes.
		// One still coming up (self-testing, waiting for its address or
		// its flows) answers none yet, and holds the slot all the same:
		// on EKS every agent saw it down for 10 s, and the group came off
		// a second after it went on, and on again once it answered.
		return false, l.down[n.Name]
	}
	return true, ""
}

// setUntracked applies the plan's untracked security group changes, on or
// off. A failure is reported (a Warning, the metric, and the returned
// errors, which the pass logs and retries without failing) and never
// stops what follows: failover must not wait on it.
func (r *Reconciler) setUntracked(ctx context.Context, plan Plan, on bool, poolsByName map[string]*v1.EgressPool) []error {
	var changes []UntrackedChange
	for _, c := range plan.UntrackedChanges {
		if c.On == on {
			changes = append(changes, c)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	u, ok := r.Provider.(cloud.Untracker)
	if !ok {
		return []error{errors.New("this cloud provider cannot set a slot's security groups")}
	}
	var errs []error
	for _, c := range changes {
		verb := "took the untracked security group off"
		if c.On {
			verb = "added the untracked security group to"
		}
		if err := u.SetUntracked(ctx, c.Slot, c.Add, c.Remove); err != nil {
			errs = append(errs, r.cloudError("set the security groups of "+c.Slot, err))
			r.event(poolsByName, plan, c.Slot, corev1.EventTypeWarning, "UntrackedGroupFailed", "SetSecurityGroups", "could not set the untracked security group %s on slot %s (on: %v): %v", strings.Join(append(slices.Clone(c.Add), c.Remove...), ", "), c.Slot, c.On, err)
			untrackedChanges.WithLabelValues(c.Pool, "failed").Inc()
			if c.On {
				// Its egress address no longer waits for the group
				// (Input.UntrackedFailed).
				r.mu.Lock()
				if r.untrackedFailed == nil {
					r.untrackedFailed = map[string]time.Time{}
				}
				r.untrackedFailed[c.Slot] = r.Now()
				r.mu.Unlock()
			}
			continue
		}
		untrackedChanges.WithLabelValues(c.Pool, onOff(c.On)).Inc()
		r.event(poolsByName, plan, c.Slot, corev1.EventTypeNormal, "UntrackedGroupSet", "SetSecurityGroups", "%s slot %s: %s", verb, c.Slot, c.Reason)
	}
	return errs
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
