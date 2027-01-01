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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
	"github.com/Tessarac-LLC/natterjack/internal/retry"
)

// Disruption taints set by tools that remove nodes.
var disruptionTaints = map[string]string{
	"karpenter.sh/disrupted":            "Karpenter is removing node %s",
	"ToBeDeletedByClusterAutoscaler":    "the cluster autoscaler is removing node %s",
	"node.kubernetes.io/out-of-service": "node %s is out of service",
}

const terminationHandlerTaintPrefix = "aws-node-termination-handler/"

// DefaultAvoidFor is how long a node that refused an attach (no free
// network interface slot) is skipped, unless Reconciler.AvoidFor says
// otherwise.
const DefaultAvoidFor = 10 * time.Minute

// AgentRestartGrace is how long a slot stays on a node whose agent pod is
// gone, so that a rolling update of the agents moves no slot. A node that
// fails goes not ready and loses its slot at once.
const AgentRestartGrace = 60 * time.Second

// detachTimeout is how long a slot may stay detaching before the detach is
// reported as failed: a Warning and the cloud error metric each pass.
const detachTimeout = 2 * time.Minute

// Reconciler assigns every pool's slots to nodes. It runs as one reconcile
// for all pools, because a node holds at most one slot whatever the pool.
type Reconciler struct {
	Client   client.Client
	Provider cloud.Provider
	Recorder events.EventRecorder
	// ClusterName is the value of the natterjack.io/cluster tag.
	ClusterName string
	// Namespace and AgentSelector find the agent pods.
	Namespace     string
	AgentSelector labels.Selector
	// ControllerSelector finds the controller's own pods: slots avoid their
	// nodes, and a replica found on a gateway node is evicted. Nil turns
	// both off.
	ControllerSelector labels.Selector
	// ServiceAccount the controller runs as, named in credential errors.
	ServiceAccount string
	// IdentityHint, when set, is added to cloud errors: why this pod may
	// have no credentials and what to do.
	IdentityHint string
	// Resync is how often the cloud is re-read when nothing in the cluster
	// changes.
	Resync time.Duration
	Health *Health
	Now    func() time.Time
	// CASecret names the Secret, in Namespace, holding the state sync CA,
	// which signs the certificates of the gateways of pools with
	// stateSync. Empty signs nothing. CAReader reads it, uncached; nil
	// reads through Client.
	CASecret string
	CAReader client.Reader
	// TakeoverTimeout is how long a dead slot's routes and target address
	// wait for the taker of its egress address to hold it
	// (DefaultTakeoverTimeout when zero).
	TakeoverTimeout time.Duration
	// AvoidFor is how long a node that refused an attach (no free network
	// interface slot) is skipped before it is tried again (DefaultAvoidFor
	// when zero).
	AvoidFor time.Duration

	mu    sync.Mutex
	avoid map[string]avoided
	// evictNext is when a controller replica may next be evicted off a
	// gateway node, and evictWait the wait after the next attempt: it
	// doubles while misplaced replicas keep turning up, as when a
	// replacement lands on a gateway again, and resets only once none has
	// been seen for evictMaxWait. lastMisplaced is when one was last seen.
	evictNext     time.Time
	evictWait     time.Duration
	lastMisplaced time.Time
	// stuck is the replica and reason last reported as not movable, so the
	// report is made once, not every pass.
	stuck  string
	strays string
	// caStalled is the serial of the next CA last warned about as stalled.
	caStalled string
	// agents remembers, per node, the slot its agent last served and since
	// when it has had no running agent.
	agents map[string]agentSeen
	// recentEgress are the egress addresses this replica moved within
	// RecentEgressFor, and followSince when each dead slot's routes or
	// target address started waiting for a taker (Input).
	recentEgress map[string]RecentEgress
	followSince  map[string]time.Time
	// untrackedFailed is Input.UntrackedFailed.
	untrackedFailed map[string]time.Time
	// detachStarts are the detaches the cloud has not finished, by slot.
	detachStarts map[string]detachStart
}

// detachStart is a detach under way: when it was first issued, for which
// node and why (its SlotDetached event says so once it is done), and
// whether it was issued with force (once is enough).
type detachStart struct {
	at     time.Time
	node   string
	reason string
	forced bool
}

type agentSeen struct {
	served string
	gone   time.Time
	// addr is the node's last known probe address: on a node whose
	// InternalIP is IPv6 it comes from its agent pod, which may be gone
	// when its gateway dies.
	addr netip.Addr
}

type avoided struct {
	reason string
	until  time.Time
}

// watched reports whether a pod's events start a reconcile: agent pods, and
// the controller's own, whose placement decides whether one is moved off a
// gateway node.
func (r *Reconciler) watched(o client.Object) bool {
	if o.GetNamespace() != r.Namespace {
		return false
	}
	set := labels.Set(o.GetLabels())
	return r.AgentSelector.Matches(set) || (r.ControllerSelector != nil && !r.ControllerSelector.Empty() && r.ControllerSelector.Matches(set))
}

// request is the single key every event maps to.
var request = reconcile.Request{NamespacedName: types.NamespacedName{Name: "natterjack"}}

// SetupWithManager registers the reconciler.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{request}
	})
	agents := predicate.NewPredicateFuncs(r.watched)
	err := ctrl.NewControllerManagedBy(mgr).
		Named("egresspool").
		Watches(&v1.EgressPool{}, all, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Node{}, all, builder.WithPredicates(nodeChanged)).
		Watches(&corev1.Pod{}, all, builder.WithPredicates(agents)).
		WithOptions(controller.Options{RateLimiter: retry.Limiter(r.Resync)}).
		Complete(r)
	if err != nil {
		return fmt.Errorf("set up egresspool controller: %w", err)
	}
	return nil
}

// nodeChanged ignores heartbeat-only node updates.
var nodeChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, okO := e.ObjectOld.(*corev1.Node)
		n, okN := e.ObjectNew.(*corev1.Node)
		if !okO || !okN {
			return true
		}
		return o.Spec.Unschedulable != n.Spec.Unschedulable ||
			!equality.Semantic.DeepEqual(o.Spec.Taints, n.Spec.Taints) ||
			!equality.Semantic.DeepEqual(o.Labels, n.Labels) ||
			nodeReady(o) != nodeReady(n) ||
			o.DeletionTimestamp != n.DeletionTimestamp
	},
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	log := logf.FromContext(ctx)
	now := r.Now()

	var pools v1.EgressPoolList
	if err := r.Client.List(ctx, &pools); err != nil {
		return reconcile.Result{}, fmt.Errorf("list egress pools: %w", err)
	}
	var nodeList corev1.NodeList
	if err := r.Client.List(ctx, &nodeList); err != nil {
		return reconcile.Result{}, fmt.Errorf("list nodes: %w", err)
	}
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(r.Namespace), client.MatchingLabelsSelector{Selector: r.AgentSelector}); err != nil {
		return reconcile.Result{}, fmt.Errorf("list agent pods: %w", err)
	}

	// Where the controller's own pods run only refines placement: failing
	// to read it must never hold up the rest, failover above all.
	controllers, err := r.controllerPods(ctx)
	controllersKnown := err == nil
	if err != nil {
		log.Error(err, "cannot read where the controller's pods run; slots ignore it and no replica is moved this pass")
	}

	slots, err := r.Provider.Slots(ctx, cloud.Discovery{ClusterName: r.ClusterName})
	if err != nil {
		return reconcile.Result{}, r.cloudDown(ctx, pools.Items, r.cloudError("discover slots", err))
	}
	strays, err := r.Provider.Strays(ctx, r.ClusterName)
	if err != nil {
		return reconcile.Result{}, r.cloudDown(ctx, pools.Items, r.cloudError("list slots of other clusters", err))
	}
	r.Health.Set(nil)
	// Missing permission to read the Elastic IPs is a configuration fault:
	// the slots that need them degrade (cloud.Slot.EgressUnknown), and the
	// controller says so on its readiness, with the identity in use, as for
	// any refused discovery.
	for _, s := range slots {
		if s.EgressDenied {
			r.Health.Set(r.cloudError("read the slots' Elastic IPs", errors.New(s.EgressUnknown)))
			break
		}
	}

	nodes, agents := r.observe(ctx, nodeList.Items, pods.Items, now)
	onNode := map[string]bool{}
	for _, c := range controllers {
		onNode[c.Node] = true
	}
	for i := range nodes {
		nodes[i].Controller = onNode[nodes[i].Name]
	}
	// A slot whose Elastic IP could not be read keeps the public address
	// its pool last reported, so its gateway's assignment and self-test
	// do not change for a failed read.
	lastPublic := map[string]string{}
	for i := range pools.Items {
		for _, st := range pools.Items[i].Status.Slots {
			if st.PublicIP != "" {
				lastPublic[st.ID] = st.PublicIP
			}
		}
	}
	for i := range slots {
		if slots[i].EgressUnknown != "" && slots[i].PublicIP == "" {
			slots[i].PublicIP = lastPublic[slots[i].ID]
		}
	}
	avoid := r.avoided(now)
	r.mu.Lock()
	recent := map[string]RecentEgress{}
	for ip, m := range r.recentEgress {
		if now.Sub(m.At) < RecentEgressFor {
			recent[ip] = m
		}
	}
	r.recentEgress = recent
	carrying := map[string]bool{}
	for _, s := range slots {
		carrying[s.ID] = s.Untracked
	}
	for id := range r.untrackedFailed {
		if on, ok := carrying[id]; !ok || on {
			// It carries the group now, or it is gone.
			delete(r.untrackedFailed, id)
		}
	}
	in := Input{
		Slots: slots, Nodes: nodes, Now: now, Avoid: avoid, AgentGrace: AgentRestartGrace,
		RecentEgress: maps.Clone(recent), FollowSince: maps.Clone(r.followSince), TakeoverTimeout: r.TakeoverTimeout,
		UntrackedFailed: maps.Clone(r.untrackedFailed),
	}
	r.mu.Unlock()
	var errs []error
	// A pool on its way out, or out of the GatewayLoadBalancer mode, has its
	// targets deregistered first: the load balancer must not keep sending
	// flows to addresses no gateway serves.
	live := pools.Items[:0:0]
	for i := range pools.Items {
		gone, err := r.settleTargets(ctx, &pools.Items[i], pools.Items, slots)
		if err != nil {
			errs = append(errs, err)
		}
		if !gone {
			live = append(live, pools.Items[i])
		}
	}
	pools.Items = live
	for i := range pools.Items {
		pl := &pools.Items[i]
		in.Pools = append(in.Pools, Pool{
			Name: pl.Name, Spec: pl.Spec, Created: pl.CreationTimestamp.Time,
			MovedRoutes: parseMovedRoutes(pl.Annotations[AnnotationMovedRoutes]),
		})
	}
	poolsByName := map[string]*v1.EgressPool{}
	for i := range pools.Items {
		poolsByName[pools.Items[i].Name] = &pools.Items[i]
	}
	lbs, gone, lbErrs := r.loadBalancers(ctx, in.Pools, poolsByName)
	in.LoadBalancers, in.TargetGroupsGone, errs = lbs, gone, append(errs, lbErrs...)
	plan := Compute(in)

	r.mu.Lock()
	since := map[string]time.Time{}
	for slot := range plan.FollowWaiting {
		since[slot] = r.followSince[slot]
		if since[slot].IsZero() {
			since[slot] = now
		}
	}
	r.followSince = since
	r.mu.Unlock()

	changed := false
	// The routes about to move with a dead slot's egress address are
	// recorded before they move, and those going home forgotten only once
	// they are home: a pass that dies or fails in between loses none.
	// Recording failing does not hold the moves up: a route left on a dead
	// gateway is an outage, one not brought home later only a detour.
	errs = append(errs, r.rememberMovedRoutes(ctx, plan.movedRoutesBefore(), poolsByName)...)
	failedRoutes := map[string]bool{}
	// Route moves first: they repair route-table traffic in about a second,
	// where moving the slot itself takes tens of seconds.
	for _, m := range plan.Routes {
		if err := r.Provider.ReplaceRoute(ctx, m.Table, m.Destination, m.To); err != nil {
			failedRoutes[routeKey(m.Table, m.Destination)] = true
			errs = append(errs, r.cloudError("repoint route "+m.Destination+" in "+m.Table, err))
			r.event(poolsByName, plan, m.From, corev1.EventTypeWarning, "RouteMoveFailed", "ReplaceRoute", "moving route %s in %s from slot %s to %s: %v", m.Destination, m.Table, m.From, m.To, err)
			continue
		}
		changed = true
		routeMoves.WithLabelValues(poolOf(plan, m.From)).Inc()
		kind := corev1.EventTypeNormal
		if m.GaveUp {
			kind = corev1.EventTypeWarning
			takeoverWaitsExpired.WithLabelValues(poolOf(plan, m.From)).Inc()
		}
		r.event(poolsByName, plan, m.From, kind, "RouteMoved", "ReplaceRoute", "moved route %s in %s from slot %s to %s: %s", m.Destination, m.Table, m.From, m.To, m.Reason)
	}
	// Target address moves with them, for the same reason; then target
	// registration.
	if lb, ok := r.Provider.(cloud.LoadBalancer); ok {
		for _, m := range plan.TargetMoves {
			if err := lb.MoveTargetIP(ctx, m.IP, m.To); err != nil {
				errs = append(errs, r.cloudError("move target address "+m.IP+" to "+m.To, err))
				r.event(poolsByName, plan, m.From, corev1.EventTypeWarning, "TargetMoveFailed", "MoveTarget", "moving target address %s from slot %s to %s: %v", m.IP, m.From, m.To, err)
				continue
			}
			changed = true
			targetMoves.WithLabelValues(m.Pool).Inc()
			kind := corev1.EventTypeNormal
			if m.GaveUp {
				kind = corev1.EventTypeWarning
				takeoverWaitsExpired.WithLabelValues(m.Pool).Inc()
			}
			r.event(poolsByName, plan, m.From, kind, "TargetMoved", "MoveTarget", "moved target address %s from slot %s to %s: %s", m.IP, m.From, m.To, m.Reason)
		}
		for _, c := range plan.TargetChanges {
			var err error
			action, reason := "RegisterTargets", "TargetsRegistered"
			if c.Register {
				err = lb.RegisterTargets(ctx, c.TargetGroupARN, c.IPs)
			} else {
				action, reason = "DeregisterTargets", "TargetsDeregistered"
				err = lb.DeregisterTargets(ctx, c.TargetGroupARN, c.IPs)
			}
			p := poolsByName[c.Pool]
			if err != nil {
				errs = append(errs, r.cloudError(action+" "+joinIPs(c.IPs), err))
				if p != nil {
					r.Recorder.Eventf(p, nil, corev1.EventTypeWarning, action+"Failed", action, "%s %s: %v", action, joinIPs(c.IPs), err)
				}
				continue
			}
			changed = true
			if p != nil {
				r.Recorder.Eventf(p, nil, corev1.EventTypeNormal, reason, action, "%s %s: %s", action, joinIPs(c.IPs), c.Reason)
			}
		}
	}
	// A taker held without its untracked group gets it before a dead
	// gateway's addresses move to it, so they arrive on an interface EC2
	// does not track (Plan.UntrackedFirst); every other held slot gets it
	// last. A failure is reported and the move goes on: failover does not
	// wait on it, nor longer than untrackedFirstTimeout (addUntrackedFirst).
	first, last := plan, plan
	first.UntrackedChanges, last.UntrackedChanges = nil, nil
	for _, c := range plan.UntrackedChanges {
		if c.On && plan.UntrackedFirst[c.Slot] {
			first.UntrackedChanges = append(first.UntrackedChanges, c)
		} else {
			last.UntrackedChanges = append(last.UntrackedChanges, c)
		}
	}
	untrackedErrs := r.addUntrackedFirst(ctx, first, poolsByName)
	// Egress addresses move with the routes and targets, before their new
	// gateways are told; their Elastic IPs follow once they are.
	unmoved, egressErrs := r.moveEgress(ctx, plan, poolsByName)
	plan.keepUnmoved(unmoved)
	r.mu.Lock()
	for _, m := range plan.EgressMoves {
		if !unmoved[m.IP] {
			if r.recentEgress == nil {
				r.recentEgress = map[string]RecentEgress{}
			}
			r.recentEgress[m.IP] = RecentEgress{To: m.To, At: now}
		}
	}
	r.mu.Unlock()
	if len(plan.EgressMoves) > len(unmoved) {
		changed = true
	}
	errs = append(errs, egressErrs...)
	ca, err := r.signAgents(ctx, plan, agents, now)
	if err != nil {
		errs = append(errs, err)
	}
	// Whether every gateway of a pool with stateSync was given its
	// assignment, with the CA bundle, this pass: the CA was read and every
	// write succeeded. A refused certificate request is not counted: the
	// bundle is written to that pod all the same, and one bad request must
	// not hold a rotation up.
	allSynced := ca != nil
	// A slot that is not held loses its untracked security group: after
	// the route and address moves, the fastest repairs, which it must not
	// delay, and before any slot is detached, so a slot never leaves its
	// gateway namespace with it. A failure is retried next pass; it does
	// not hold up a detach (a dead node's slot must move), and the planner
	// attaches no slot that carries it (planner.run). Nor does it fail the
	// pass: a failed pass is retried on controller-runtime's backoff,
	// which would replace the plan's own requeues (an agent's grace, a
	// drain's deadline) and make every timed failover late while one
	// slot's group is stuck. Its Warning and metric report it, and the
	// pass comes back within untrackedRetry.
	untrackedErrs = append(untrackedErrs, r.setUntracked(ctx, plan, false, poolsByName)...)
	if len(plan.UntrackedChanges) > 0 {
		// A slot whose group came off may be attached next pass.
		changed = true
	}
	// Every agent this pass's detaches and attaches do not touch is told
	// its assignment now, before them: a detach waits until the cloud has
	// let the interface go (on EKS, some 20 s for a terminating instance's
	// slot), and a taker told only after it commits the dead gateway's
	// flows, says it holds its address and has its routes and target
	// address follow that much later, its connections stalled meanwhile.
	told := map[string]bool{}
	touched := map[string]bool{}
	for _, d := range plan.Detaches {
		touched[agentOn(nodes, d.Node)] = true
	}
	for _, a := range plan.Attaches {
		touched[agentOn(nodes, a.Node)] = true
	}
	tell := func(name string) {
		told[name] = true
		var want *AgentWant
		if w, ok := plan.Agents[name]; ok {
			want = &w
		}
		if err := r.setAgent(ctx, agents[name], want); err != nil {
			errs = append(errs, err)
			if want != nil && want.Gateway.StateSync != nil {
				allSynced = false
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(agents)) {
		// A terminating agent keeps what it has: clearing it could make
		// it tear down the gateway its replacement takes over.
		if !touched[name] && agents[name].DeletionTimestamp == nil {
			tell(name)
		}
	}
	// So do the Elastic IPs of the addresses on the slots of the agents
	// just told: they follow their address once its gateway is told.
	late := map[string]bool{}
	for name := range touched {
		if w, ok := plan.Agents[name]; ok {
			late[w.Gateway.SlotID] = true
		}
	}
	early, rest := plan, plan
	early.EgressAssociations, rest.EgressAssociations = nil, nil
	for _, a := range plan.EgressAssociations {
		if late[a.Slot] {
			rest.EgressAssociations = append(rest.EgressAssociations, a)
		} else {
			early.EgressAssociations = append(early.EgressAssociations, a)
		}
	}
	associated, failedAssoc := r.associateEgress(ctx, early, poolsByName, unmoved)
	if associated {
		changed = true
	}
	errs = append(errs, failedAssoc...)
	detached := func(slot, node, reason string) {
		changed = true
		slotMoves.WithLabelValues(poolOf(plan, slot)).Inc()
		r.event(poolsByName, plan, slot, corev1.EventTypeNormal, "SlotDetached", "Detach", "detached slot %s from node %s: %s", slot, node, reason)
	}
	// The detaches the cloud finished between passes.
	inventory := map[string]cloud.Slot{}
	for _, s := range slots {
		inventory[s.ID] = s
	}
	starts := map[string]detachStart{}
	r.mu.Lock()
	maps.Copy(starts, r.detachStarts)
	r.mu.Unlock()
	for _, slot := range slices.Sorted(maps.Keys(starts)) {
		if s, ok := inventory[slot]; !ok || s.Instance == "" || !s.Detaching {
			if ok && s.Instance == "" {
				st := starts[slot]
				detached(slot, st.node, st.reason)
			}
			delete(starts, slot)
		}
	}
	detaching := map[string]bool{}
	freed := false
	for _, d := range plan.Detaches {
		if a := agentOn(nodes, d.Node); a != "" {
			if err := r.setAgent(ctx, agents[a], nil); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		st, started := starts[d.Slot]
		if !started {
			st = detachStart{at: now, node: d.Node, reason: d.Reason}
		}
		// A detach under way is issued again only to force it, once:
		// a plain one can hang on an instance that stopped answering.
		force := d.Force && !st.forced
		err := r.Provider.Detach(ctx, d.Slot, force)
		st.forced = st.forced || force
		if errors.Is(err, cloud.ErrDetaching) {
			// The cloud has not let it go yet (a terminating instance's
			// slot can take 20 s): the pass does not wait for it, so the
			// next one, which moves the routes and target addresses to a
			// taker once it holds its addresses, is not held up. The next
			// passes see it through and attach it once free; one that
			// takes longer than detachTimeout is reported.
			starts[d.Slot] = st
			detaching[d.Slot] = true
			if took := now.Sub(st.at); took >= detachTimeout {
				err = fmt.Errorf("still detaching after %s: %w", took.Round(time.Second), err)
				errs = append(errs, r.cloudError("detach "+d.Slot, err))
				r.event(poolsByName, plan, d.Slot, corev1.EventTypeWarning, "DetachFailed", "Detach", "detaching slot %s: %v", d.Slot, err)
			}
			continue
		} else if err != nil {
			errs = append(errs, r.cloudError("detach "+d.Slot, err))
			r.event(poolsByName, plan, d.Slot, corev1.EventTypeWarning, "DetachFailed", "Detach", "detaching slot %s: %v", d.Slot, err)
			continue
		}
		delete(starts, d.Slot)
		detached(d.Slot, st.node, st.reason)
		if !slices.ContainsFunc(plan.Attaches, func(a Attach) bool { return a.Slot == d.Slot }) {
			// Free now, but planned while still attached: the next pass
			// attaches it.
			freed = true
		}
	}
	r.mu.Lock()
	r.detachStarts = starts
	r.mu.Unlock()
	for _, a := range plan.Attaches {
		if detaching[a.Slot] {
			// Not free yet: its new node is told nothing this pass.
			delete(plan.Agents, agentOn(nodes, a.Node))
			continue
		}
		err := r.Provider.Attach(ctx, a.Slot, a.Instance)
		if err != nil {
			delete(plan.Agents, agentOn(nodes, a.Node))
			if errors.Is(err, cloud.ErrNoFreeDeviceIndex) {
				r.avoidNode(a.Node, "no free network interface slot", now)
			}
			errs = append(errs, r.cloudError("attach "+a.Slot, err))
			r.event(poolsByName, plan, a.Slot, corev1.EventTypeWarning, "AttachFailed", "Attach", "attaching slot %s to node %s: %v", a.Slot, a.Node, err)
			continue
		}
		changed = true
		r.event(poolsByName, plan, a.Slot, corev1.EventTypeNormal, "SlotAttached", "Attach", "attached slot %s to node %s", a.Slot, a.Node)
	}
	// The rest: the agents of nodes a slot left or joined this pass (an
	// attach that failed took its agent's assignment out of the plan).
	for _, name := range slices.Sorted(maps.Keys(agents)) {
		if !told[name] && agents[name].DeletionTimestamp == nil {
			tell(name)
		}
	}
	for name, w := range plan.Agents {
		if p := agents[name]; w.Gateway.StateSync != nil && (p == nil || p.DeletionTimestamp != nil) {
			allSynced = false
		}
	}
	if allSynced {
		if err := r.caShipped(ctx, ca, now); err != nil {
			errs = append(errs, err)
		}
	}

	// Last, a held slot gets its untracked security group.
	untrackedErrs = append(untrackedErrs, r.setUntracked(ctx, last, true, poolsByName)...)
	associated, failedAssoc = r.associateEgress(ctx, rest, poolsByName, unmoved)
	if associated {
		changed = true
	}
	errs = append(errs, failedAssoc...)
	errs = append(errs, r.rememberMovedRoutes(ctx, plan.movedRoutesAfter(failedRoutes), poolsByName)...)

	zones := nodeZones(nodes)
	for _, pool := range poolsByName {
		if err := r.updateStatus(ctx, pool, plan.Pools[pool.Name], plan.UntaggedRoutes[pool.Name], zones, plan); err != nil {
			errs = append(errs, err)
		}
	}
	r.reportStrays(poolsByName, plan.Unmatched, strays)
	record(plan, strays)
	// Last, once every route move and attachment is done, failed or not: the
	// replica evicted may be this one, and its shutdown then interrupts
	// nothing; and a fault elsewhere, such as a route move the cloud
	// refuses, must not keep the leader on a gateway node.
	// Not knowing where the replicas run is not knowing none is misplaced:
	// leave the gauge, the reports and the backoff as they are.
	if controllersKnown {
		r.evictMisplaced(ctx, controllers, nodes, now)
	}

	for _, err := range untrackedErrs {
		log.Error(err, "untracked security group change failed; retried")
	}
	if len(errs) > 0 {
		return reconcile.Result{}, errors.Join(append(errs, untrackedErrs...)...)
	}
	after := r.Resync
	if plan.RequeueAfter > 0 && plan.RequeueAfter < after {
		after = plan.RequeueAfter
	}
	if changed {
		// Observe the attachments the cloud just made.
		after = min(after, 5*time.Second)
	}
	if len(detaching) > 0 || freed {
		// Attach the slots still detaching once they are free, and those
		// whose detach finished this pass at once: until then their zone
		// has a gateway fewer.
		after = min(after, time.Second)
	}
	if len(untrackedErrs) > 0 {
		after = min(after, untrackedRetry)
	}
	log.V(1).Info("reconciled", "slots", len(slots), "attaches", len(plan.Attaches), "detaches", len(plan.Detaches), "requeueAfter", after)
	return reconcile.Result{RequeueAfter: after}, nil
}

// evictEvery is the least time between attempts to evict a controller
// replica, so an evicted pod is rescheduled and ready before another is
// considered; evictMaxWait is the most, while attempts keep being needed.
const (
	evictEvery   = time.Minute
	evictMaxWait = 30 * time.Minute
)

// evictTimeout bounds one eviction call; a variable for tests.
var evictTimeout = 10 * time.Second

// controllerPods returns the controller's own running pods.
func (r *Reconciler) controllerPods(ctx context.Context) ([]Replica, error) {
	if r.ControllerSelector == nil || r.ControllerSelector.Empty() {
		return nil, nil
	}
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(r.Namespace), client.MatchingLabelsSelector{Selector: r.ControllerSelector}); err != nil {
		return nil, fmt.Errorf("list controller pods: %w", err)
	}
	var out []Replica
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning && p.Spec.NodeName != "" {
			out = append(out, Replica{Name: p.Name, Node: p.Spec.NodeName, Ready: podReady(p), NodeSelector: p.Spec.NodeSelector, Tolerations: p.Spec.Tolerations})
		}
	}
	return out, nil
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// evictMisplaced evicts a controller replica that runs on a gateway node
// (see planMove). Placement cannot always prevent this: during a rollout a
// replica can be scheduled onto a node after a slot went there. The
// eviction goes through the Eviction API, so the controller's
// PodDisruptionBudget applies. Attempts, made or refused, are spaced by a
// wait that doubles while misplaced replicas keep turning up. A refusal,
// and a replica that cannot be moved, are reported as Warning events and
// metrics; neither blocks the reconcile.
func (r *Reconciler) evictMisplaced(ctx context.Context, pods []Replica, nodes []Node, now time.Time) {
	log := logf.FromContext(ctx)
	p, verdict := planMove(pods, nodes)
	r.mu.Lock()
	if verdict == noneMisplaced {
		controllersOnGateways.Set(0)
		if quietLongEnough(now, r.lastMisplaced) {
			r.evictWait, r.evictNext = 0, time.Time{}
		}
		r.stuck = ""
		r.mu.Unlock()
		return
	}
	controllersOnGateways.Set(1)
	r.lastMisplaced = now
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: r.Namespace}}
	if verdict != moveIt {
		report := p.Name + "/" + verdict.String()
		first := r.stuck != report
		r.stuck = report
		r.mu.Unlock()
		if first {
			log.Info("a controller replica runs on a gateway node and cannot be moved: if that node dies, route-table failover also waits for a new leader", "pod", p.Name, "node", p.Node, "reason", verdict.String())
			r.Recorder.Eventf(pod, nil, corev1.EventTypeWarning, "ControllerOnGateway", "Evict",
				"runs on gateway node %s and is not moved: %s; if the node dies, route-table failover also waits for a new leader", p.Node, verdict)
		}
		return
	}
	r.stuck = ""
	if now.Before(r.evictNext) {
		r.mu.Unlock()
		return
	}
	r.evictWait = nextWait(r.evictWait)
	r.evictNext = now.Add(r.evictWait)
	wait := r.evictWait
	r.mu.Unlock()

	log = log.WithValues("pod", p.Name, "node", p.Node)
	ev := &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: r.Namespace}}
	// Bounded: an eviction the API server does not answer, as while a
	// disruption budget's status is not yet computed, must not hold up the
	// reconciles that follow.
	evictCtx, cancel := context.WithTimeout(ctx, evictTimeout)
	defer cancel()
	err := r.Client.SubResource("eviction").Create(evictCtx, pod, ev)
	if apierrors.IsNotFound(err) {
		// Gone since the list: nothing on that gateway node any more.
		log.V(1).Info("the controller replica on a gateway node is already gone")
		return
	}
	if err != nil {
		result := evictionRefusal(err)
		controllerEvictions.WithLabelValues(result).Inc()
		log.Info("could not evict a controller replica from a gateway node", "result", result, "error", err.Error(), "retryIn", wait)
		r.Recorder.Eventf(pod, nil, corev1.EventTypeWarning, "ControllerMoveRefused", "Evict",
			"could not evict from gateway node %s (%s), so it and the controller leader may die together; retrying in %s: %v", p.Node, result, wait, err)
		return
	}
	controllerEvictions.WithLabelValues("evicted").Inc()
	log.Info("evicted a controller replica from a gateway node, so the gateway and the leader cannot die together")
	r.Recorder.Eventf(pod, nil, corev1.EventTypeNormal, "ControllerMoved", "Evict", "evicted from gateway node %s; another replica is ready on a node with no gateway", p.Node)
}

// nextWait is the wait after an eviction attempt, given the last one: a
// minute at first, doubling, at most evictMaxWait.
func nextWait(last time.Duration) time.Duration {
	return min(max(2*last, evictEvery), evictMaxWait)
}

// quietLongEnough reports whether no replica has been misplaced since last
// for evictMaxWait, so the wait starts over.
func quietLongEnough(now, last time.Time) bool {
	return now.Sub(last) >= evictMaxWait
}

// evictionRefusal names why an eviction failed, for the metric: the
// disruption budget (expected while a replica is not ready), a denial (an
// admission policy or RBAC refusing it, a configuration fault), or another
// error, such as a timeout.
func evictionRefusal(err error) string {
	switch {
	case apierrors.IsTooManyRequests(err):
		return "budget"
	case apierrors.IsForbidden(err), apierrors.IsInvalid(err):
		return "denied"
	default:
		return "error"
	}
}

// observe turns nodes and agent pods into the planner's view. Nodes the
// provider cannot map to an instance (for example, serverless nodes) are
// left out: they can neither hold a slot nor need one.
func (r *Reconciler) observe(ctx context.Context, nodeList []corev1.Node, pods []corev1.Pod, now time.Time) ([]Node, map[string]*corev1.Pod) {
	log := logf.FromContext(ctx)
	agents := map[string]*corev1.Pod{}
	byNode := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		agents[p.Name] = p
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning || p.Spec.NodeName == "" {
			continue
		}
		// During a rollout the older pod keeps the gateway.
		if cur := byNode[p.Spec.NodeName]; cur == nil || p.CreationTimestamp.Before(&cur.CreationTimestamp) {
			byNode[p.Spec.NodeName] = p
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]agentSeen{}
	var nodes []Node
	for i := range nodeList {
		n := &nodeList[i]
		inst, err := r.Provider.InstanceForProviderID(n.Spec.ProviderID)
		if err != nil {
			log.V(1).Info("skipping node without a usable provider ID", "node", n.Name, "providerID", n.Spec.ProviderID)
			continue
		}
		node := Node{
			Name: n.Name, Instance: inst.ID, Zone: inst.Zone, Created: n.CreationTimestamp.Time,
			Labels: n.Labels, Taints: n.Spec.Taints, Ready: nodeReady(n), Disruption: disruption(n),
		}
		was := r.agents[n.Name]
		node.Addr = probeAddr(n, byNode[n.Name])
		if node.Addr.IsValid() {
			was.addr = node.Addr
		} else {
			node.Addr = was.addr
		}
		if p := byNode[n.Name]; p != nil {
			node.Agent = agentOf(p)
			switch a := node.Agent; {
			case a.GatewayReady:
				was.served = a.Gateway.SlotID
			case a.Gateway == nil && a.Serves == "" && !a.Pending:
				was.served = ""
			}
			was.gone = time.Time{}
		} else if was.gone.IsZero() {
			was.gone = now
		}
		node.AgentGone, node.LastServed = was.gone, was.served
		seen[n.Name] = was
		nodes = append(nodes, node)
	}
	r.agents = seen
	return nodes, agents
}

func agentOf(p *corev1.Pod) *Agent {
	a := &Agent{Pod: p.Name, Pending: true}
	for _, c := range p.Status.Conditions {
		switch c.Type {
		case corev1.ContainersReady:
			a.Ready = c.Status == corev1.ConditionTrue
		case v1.ConditionGatewayReady:
			a.Pending = c.Reason == v1.ReasonSelfTestPending
			if c.Reason == v1.ReasonStandby {
				a.Standby, _ = strings.CutPrefix(c.Message, v1.StandbyMessage(""))
			}
			if slot, ok := strings.CutPrefix(c.Message, v1.GatewayReadyMessage("")); ok && c.Status == corev1.ConditionTrue {
				a.Serves = slot
			}
		}
	}
	if raw := p.Annotations[v1.AnnotationGateway]; raw != "" {
		var g v1.Gateway
		if json.Unmarshal([]byte(raw), &g) == nil {
			a.Gateway = &g
			a.GatewayReady = v1.GatewayReady(p, g.SlotID)
		}
	}
	a.Down, a.Probed, a.Reported = v1.GatewaysDown(p)
	a.Held, a.HeldFor = v1.EgressHeld(p)
	a.SlotHeld = v1.SlotHeld(p)
	a.GatewayRaw = p.Annotations[v1.AnnotationGateway]
	if raw := p.Annotations[v1.AnnotationDrainStarted]; raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			a.DrainStarted = t
		}
	}
	return a
}

// probeAddr is the address agents probe the node's gateway at, as they
// address it: its IPv4 InternalIP, or for a node whose InternalIP is IPv6,
// the IPv4 address its own agent publishes.
func probeAddr(n *corev1.Node, agentPod *corev1.Pod) netip.Addr {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		if ip, err := netip.ParseAddr(a.Address); err == nil && ip.Is4() {
			return ip
		}
	}
	if agentPod != nil {
		if ip, err := netip.ParseAddr(v1.NodeIPv4(agentPod)); err == nil && ip.Is4() {
			return ip
		}
	}
	return netip.Addr{}
}

func nodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func disruption(n *corev1.Node) string {
	if n.DeletionTimestamp != nil {
		return fmt.Sprintf("node %s is being deleted", n.Name)
	}
	for _, t := range n.Spec.Taints {
		if msg, ok := disruptionTaints[t.Key]; ok {
			return fmt.Sprintf(msg, n.Name)
		}
		if strings.HasPrefix(t.Key, terminationHandlerTaintPrefix) {
			return fmt.Sprintf("AWS Node Termination Handler is removing node %s (%s)", n.Name, strings.TrimPrefix(t.Key, terminationHandlerTaintPrefix))
		}
	}
	if n.Spec.Unschedulable {
		return fmt.Sprintf("node %s is cordoned", n.Name)
	}
	return ""
}

func agentOn(nodes []Node, node string) string {
	for _, n := range nodes {
		if n.Name == node && n.Agent != nil {
			return n.Agent.Pod
		}
	}
	return ""
}

func nodeZones(nodes []Node) []string {
	z := map[string]bool{}
	for _, n := range nodes {
		if n.Agent != nil {
			z[n.Zone] = true
		}
	}
	return slices.Sorted(maps.Keys(z))
}

// untrackedRetry is how soon a pass whose untracked security group change
// failed comes back to retry it, unless the plan wants it sooner.
const untrackedRetry = 10 * time.Second

// untrackedFirstTimeout bounds each untracked group addition made before a
// dead gateway's addresses move (Plan.UntrackedFirst), and so the wait
// before the moves, the additions running at once: past it the move goes
// on, to a taker still tracked.
const untrackedFirstTimeout = 2 * time.Second

// setAgent writes the desired assignment on an agent pod, or clears it when
// want is nil. It patches only when something differs.
func (r *Reconciler) setAgent(ctx context.Context, pod *corev1.Pod, want *AgentWant) error {
	if pod == nil {
		return nil
	}
	labelsWant := map[string]string{}
	annWant := map[string]string{}
	if want != nil {
		raw, err := json.Marshal(want.Gateway)
		if err != nil {
			return fmt.Errorf("encode gateway: %w", err)
		}
		labelsWant[v1.LabelGateway] = "true"
		labelsWant[v1.LabelPool] = want.Gateway.Pool
		annWant[v1.AnnotationGateway] = string(raw)
		if !want.DrainStarted.IsZero() {
			annWant[v1.AnnotationDrainStarted] = want.DrainStarted.UTC().Format(time.RFC3339)
		}
		if want.SyncCert != "" {
			annWant[v1.AnnotationStateSyncCert] = want.SyncCert
		}
		if want.SyncCA != "" {
			annWant[v1.AnnotationStateSyncCA] = want.SyncCA
		}
	}
	labelsPatch := diff(pod.Labels, labelsWant, v1.LabelGateway, v1.LabelPool)
	annPatch := diff(pod.Annotations, annWant, v1.AnnotationGateway, v1.AnnotationDrainStarted, v1.AnnotationStateSyncCert, v1.AnnotationStateSyncCA)
	if len(labelsPatch) == 0 && len(annPatch) == 0 {
		return nil
	}
	meta := map[string]any{}
	if len(labelsPatch) > 0 {
		meta["labels"] = labelsPatch
	}
	if len(annPatch) > 0 {
		meta["annotations"] = annPatch
	}
	body, err := json.Marshal(map[string]any{"metadata": meta})
	if err != nil {
		return fmt.Errorf("encode patch: %w", err)
	}
	if err := r.Client.Patch(ctx, pod, client.RawPatch(types.MergePatchType, body)); err != nil {
		return fmt.Errorf("update agent pod %s: %w", pod.Name, err)
	}
	return nil
}

// diff returns a merge patch for the given keys: the wanted value, or null
// to remove a key that should not be there.
func diff(have, want map[string]string, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		w, wok := want[k]
		h, hok := have[k]
		switch {
		case wok && (!hok || h != w):
			out[k] = w
		case !wok && hok:
			out[k] = nil
		}
	}
	return out
}

func (r *Reconciler) updateStatus(ctx context.Context, pool *v1.EgressPool, slots []v1.SlotStatus, untagged []UntaggedRoute, zones []string, plan Plan) error {
	st := Status(pool.Generation, slots, zones, untagged, pool.Status.Conditions)
	loadBalancerConditions(&st, pool, plan)
	egressConditions(&st, pool, plan)
	r.transitions(pool, slots)
	r.untaggedTransition(pool, st)
	r.conditionWarnings(pool, st, v1.ConditionUntargetedSlots, v1.ConditionTargetGroupShared, v1.ConditionTargetGroupMissing, v1.ConditionEgressAddressMissing)
	if equality.Semantic.DeepEqual(ignoreTimes(pool.Status), ignoreTimes(st)) {
		return nil
	}
	before := pool.DeepCopy()
	pool.Status = st
	if err := r.Client.Status().Patch(ctx, pool, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("update status of pool %s: %w", pool.Name, err)
	}
	return nil
}

// cloudDown reports a failed cloud read on the readiness probe and on every
// pool, where kubectl and doctor show it, and returns err for a retry.
func (r *Reconciler) cloudDown(ctx context.Context, pools []v1.EgressPool, err error) error {
	r.Health.Set(err)
	errs := []error{err}
	for i := range pools {
		pool := &pools[i]
		before := pool.DeepCopy()
		meta.SetStatusCondition(&pool.Status.Conditions, metav1.Condition{
			Type: v1.ConditionCloudAccess, Status: metav1.ConditionFalse, Reason: "CloudCallFailed",
			Message: err.Error(), ObservedGeneration: pool.Generation,
		})
		if equality.Semantic.DeepEqual(ignoreTimes(before.Status), ignoreTimes(pool.Status)) {
			continue
		}
		if perr := r.Client.Status().Patch(ctx, pool, client.MergeFrom(before)); perr != nil {
			errs = append(errs, fmt.Errorf("update status of pool %s: %w", pool.Name, perr))
		}
	}
	return errors.Join(errs...)
}

// ignoreTimes drops condition transition times, which SetStatusCondition
// keeps unless the status flips.
func ignoreTimes(st v1.EgressPoolStatus) v1.EgressPoolStatus {
	st = *st.DeepCopy()
	for i := range st.Conditions {
		st.Conditions[i].LastTransitionTime = metav1.Time{}
	}
	return st
}

// transitions emits an event for each slot whose state changed.
func (r *Reconciler) transitions(pool *v1.EgressPool, slots []v1.SlotStatus) {
	old := map[string]v1.SlotState{}
	for _, s := range pool.Status.Slots {
		old[s.ID] = s.State
	}
	for _, s := range slots {
		if old[s.ID] == s.State {
			continue
		}
		kind := corev1.EventTypeNormal
		switch s.State {
		case v1.SlotQuarantined, v1.SlotUnschedulable, v1.SlotForeign:
			kind = corev1.EventTypeWarning
		}
		note := fmt.Sprintf("slot %s (%s) is %s", s.ID, s.Zone, s.State)
		if s.Node != "" {
			note += " on node " + s.Node
		}
		if s.Reason != "" {
			note += ": " + s.Reason
		}
		r.Recorder.Eventf(pool, nil, kind, "Slot"+string(s.State), "Reconcile", "%s", note)
	}
}

// conditionWarnings records a Warning event for each of types that is true
// in st and was not, or said something else, in the pool's current status:
// once per change, not once per pass.
func (r *Reconciler) conditionWarnings(pool *v1.EgressPool, st v1.EgressPoolStatus, types ...string) {
	for _, t := range types {
		c := meta.FindStatusCondition(st.Conditions, t)
		if c == nil || c.Status != metav1.ConditionTrue {
			continue
		}
		if old := meta.FindStatusCondition(pool.Status.Conditions, t); old != nil && old.Status == c.Status && old.Message == c.Message {
			continue
		}
		r.Recorder.Eventf(pool, nil, corev1.EventTypeWarning, c.Reason, "Reconcile", "%s", c.Message)
	}
}

// untaggedTransition warns when route tables that send traffic to the
// pool's slots lose this cluster's routes tag, or the set of them changes:
// failover for those routes has stopped, which is otherwise silent.
func (r *Reconciler) untaggedTransition(pool *v1.EgressPool, st v1.EgressPoolStatus) {
	now := meta.FindStatusCondition(st.Conditions, v1.ConditionRouteTablesUntagged)
	if now == nil || now.Status != metav1.ConditionTrue {
		return
	}
	if was := meta.FindStatusCondition(pool.Status.Conditions, v1.ConditionRouteTablesUntagged); was != nil && was.Status == metav1.ConditionTrue && was.Message == now.Message {
		return
	}
	r.Recorder.Eventf(pool, nil, corev1.EventTypeWarning, v1.ConditionRouteTablesUntagged, "Discover", "%s", capNote(now.Message))
}

// noteLimit is the most an event's note may hold (events.k8s.io/v1); the
// condition keeps the whole message.
const noteLimit = 1024

// capNote shortens s to fit an event's note.
func capNote(s string) string {
	const more = "; see the pool's RouteTablesUntagged condition for the rest"
	if len(s) <= noteLimit {
		return s
	}
	return s[:noteLimit-len(more)] + more
}

func (r *Reconciler) event(pools map[string]*v1.EgressPool, plan Plan, slot, kind, reason, action, format string, args ...any) {
	if p := pools[poolOf(plan, slot)]; p != nil {
		r.Recorder.Eventf(p, nil, kind, reason, action, format, args...)
	}
}

func poolOf(plan Plan, slot string) string {
	for _, name := range slices.Sorted(maps.Keys(plan.Pools)) {
		for _, s := range plan.Pools[name] {
			if s.ID == slot {
				return name
			}
		}
	}
	return ""
}

// reportStrays warns, once per change, about slots no pool claims and slots
// tagged for another cluster, so a tagging mistake is visible.
func (r *Reconciler) reportStrays(pools map[string]*v1.EgressPool, unmatched []string, strays []cloud.Stray) {
	var parts []string
	if len(unmatched) > 0 {
		parts = append(parts, fmt.Sprintf("slots of this cluster that no EgressPool claims: %s", strings.Join(unmatched, ", ")))
	}
	if len(strays) > 0 {
		var s []string
		for _, st := range strays {
			c := st.Cluster
			if c == "" {
				c = "no cluster tag"
			} else {
				c = "cluster tag " + c
			}
			s = append(s, fmt.Sprintf("%s (%s, %s)", st.ID, st.Zone, c))
		}
		parts = append(parts, fmt.Sprintf("egress-tagged slots for other clusters, ignored (this cluster is %q): %s", r.ClusterName, strings.Join(s, ", ")))
	}
	msg := strings.Join(parts, "; ")
	r.mu.Lock()
	same := msg == r.strays
	r.strays = msg
	r.mu.Unlock()
	if same || msg == "" {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(pools)) {
		r.Recorder.Eventf(pools[name], nil, corev1.EventTypeWarning, "UnclaimedSlots", "Discover", "%s", msg)
	}
}

func (r *Reconciler) avoided(now time.Time) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]string{}
	for n, a := range r.avoid {
		if now.Before(a.until) {
			out[n] = a.reason
		} else {
			delete(r.avoid, n)
		}
	}
	return out
}

func (r *Reconciler) avoidNode(node, reason string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.avoid == nil {
		r.avoid = map[string]avoided{}
	}
	d := r.AvoidFor
	if d <= 0 {
		d = DefaultAvoidFor
	}
	r.avoid[node] = avoided{reason: reason, until: now.Add(d)}
}

// cloudError adds the identity in use, because most cloud failures at
// install time are a workload identity trust policy that names a different
// ServiceAccount.
func (r *Reconciler) cloudError(op string, err error) error {
	cloudErrors.WithLabelValues(strings.Fields(op)[0]).Inc()
	err = fmt.Errorf("%s: %w (the controller authenticates as system:serviceaccount:%s:%s; the cloud role must trust that subject and carry the Natterjack policy)",
		op, err, r.Namespace, r.ServiceAccount)
	if r.IdentityHint != "" {
		err = fmt.Errorf("%w (%s)", err, r.IdentityHint)
	}
	return err
}

// Health reports the last cloud error to the readiness probe.
type Health struct {
	mu  sync.Mutex
	err error
}

// Set records the latest cloud result.
func (h *Health) Set(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.err = err
}

// Check is a healthz.Checker: not ready while the cloud API fails.
func (h *Health) Check(*http.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}
