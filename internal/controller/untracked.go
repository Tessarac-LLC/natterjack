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

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

// UntrackedChange adds a slot's untracked security group (On), or takes it
// off.
type UntrackedChange struct {
	Pool, Slot, Group string
	On                bool
	Reason            string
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
	for _, s := range in.Slots {
		if s.UntrackedGroup == "" {
			continue
		}
		pool := l.poolOf[s.ID]
		want, why := false, ""
		switch {
		case pool == "":
			why = "no pool claims the slot"
		case !sync[pool]:
			why = "its pool does not sync state"
			if s.Untracked {
				if p.EgressMissing == nil {
					p.EgressMissing = map[string][]string{}
				}
				p.EgressMissing[pool] = append(p.EgressMissing[pool], s.ID+": it carries the untracked security group "+s.UntrackedGroup+", which only a slot of a pool with stateSync Enabled may, while its gateway holds it; taking it off")
				slices.Sort(p.EgressMissing[pool])
			}
		case leaving[s.ID]:
			why = "the slot leaves its node"
		default:
			want, why = slotHeld(s, l, byInstance)
		}
		if want == s.Untracked {
			continue
		}
		if want {
			why = "its gateway holds it in its gateway namespace"
		}
		p.UntrackedChanges = append(p.UntrackedChanges, UntrackedChange{Pool: pool, Slot: s.ID, Group: s.UntrackedGroup, On: want, Reason: why})
	}
}

// slotHeld reports whether slot s is held by its gateway, or why not.
func slotHeld(s cloud.Slot, l liveness, byInstance map[string]*Node) (bool, string) {
	n := byInstance[s.Instance]
	switch {
	case s.Instance == "" || n == nil:
		return false, "the slot is on no node of this cluster"
	case !n.Ready:
		return false, "node " + n.Name + " is not ready"
	case l.down[n.Name] != "":
		return false, l.down[n.Name]
	case n.Agent == nil || !n.Agent.Ready:
		return false, "the agent on node " + n.Name + " is not running"
	case n.Agent.Gateway == nil || n.Agent.Gateway.SlotID != s.ID || n.Agent.SlotHeld != s.ID:
		return false, "the gateway on node " + n.Name + " does not hold the slot in its gateway namespace"
	}
	return true, ""
}

// setUntracked applies the plan's untracked security group changes, on or
// off. A failure is reported (an event and the returned errors, which
// retry the pass) and never stops what follows: failover must not wait on
// it.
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
		if err := u.SetUntracked(ctx, c.Slot, c.Group, c.On); err != nil {
			errs = append(errs, r.cloudError("set the security groups of "+c.Slot, err))
			r.event(poolsByName, plan, c.Slot, corev1.EventTypeWarning, "UntrackedGroupFailed", "SetSecurityGroups", "could not set the untracked security group %s on slot %s (on: %v): %v", c.Group, c.Slot, c.On, err)
			untrackedChanges.WithLabelValues(c.Pool, "failed").Inc()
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
