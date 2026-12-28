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

// Package daemon runs the agent on one node: it reads the cluster, applies
// the data path, probes gateways and, on a gateway node, answers probes,
// tests the slot and reports the gateway ready.
package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/retry"
)

// Dataplane is the node's kernel state.
type Dataplane interface {
	Apply(want *agent.Desired) (dataplane.Status, error)
	DialGateway(ctx context.Context, network, addr string) (net.Conn, error)
	// WireGuardKey is the node's WireGuard public key.
	WireGuardKey() string
	// ListenPorts are the tunnel ports the node receives on now: GENEVE,
	// and WireGuard on a gateway of an encrypted pool.
	ListenPorts() []uint16
	// NodeIPv4 finds the node's IPv4 address on the host, given its
	// InternalIP.
	NodeIPv4(internal netip.Addr) (netip.Addr, error)
	// SetHealthy sets what a Gateway Load Balancer's health check of this
	// gateway answers.
	SetHealthy(healthy bool)
	// MarksInUse reports which of marks a conntrack entry on the node
	// still carries; one it could not read counts as in use.
	MarksInUse(marks []uint32) (map[uint32]bool, error)
}

// SelfTester checks that traffic dialed through dial leaves from want.
type SelfTester func(ctx context.Context, dial agent.Dialer, url string, want netip.Addr) error

// StandbyTester tests a slot that holds no egress address: it connects to
// addr, in the VPC, through dial.
type StandbyTester func(ctx context.Context, dial agent.Dialer, addr string) error

// Defaults when an EgressPool leaves probing unset.
const (
	defaultProbeInterval  = 100 * time.Millisecond
	defaultProbeThreshold = 3
	// selfTestFailures is how many consecutive self-test failures take a
	// serving gateway out of service. One failure is often the test service.
	selfTestFailures = 3
	selfTestTimeout  = 10 * time.Second
	// selfTestSettle is how many self-tests in a row, selfTestSettleEvery
	// apart, a slot must pass before its gateway takes new flows. A freshly
	// attached interface can pass once while the cloud is still settling
	// its attachment and then drop the next flow.
	selfTestSettle      = 3
	selfTestSettleEvery = time.Second
	// selfTestSettled is how long a slot must have been in the gateway
	// namespace for its attachment to count as settled. A slot already that
	// old when its self-tests start, as when a standby takes a dead
	// gateway's addresses over, serves after one pass, tested every
	// selfTestQuickEvery, each attempt within selfTestQuickTimeout, because
	// EC2 takes seconds to deliver a moved address's traffic.
	selfTestSettled      = selfTestSettle * selfTestSettleEvery
	selfTestQuickEvery   = 200 * time.Millisecond
	selfTestQuickTimeout = 2 * time.Second
	// gatewayHold is how long a gateway stays in use while its agent
	// restarts; longer than the controller's grace for the same restart.
	gatewayHold = 90 * time.Second
)

// Agent reconciles one node. Every change, whatever its source, leads to the
// same full computation, so there is one work item.
type Agent struct {
	// Client reads this node's pods, all nodes, namespaces, policies and
	// pools from the cache.
	Client client.Client
	// Agents reads the agent pods: gateways, and every node's WireGuard key.
	Agents client.Reader
	// AgentSelector selects agent pods; only they can be gateways.
	AgentSelector labels.Selector
	Dataplane     Dataplane
	Marks         *agent.Marks
	Prober        *agent.Prober
	// Node, Namespace and Pod identify this agent.
	Node, Namespace, Pod string
	// Excluded destinations are never steered.
	Excluded []netip.Prefix
	// SelfTestURL answers with the caller's public IPv4 address.
	SelfTestURL      string
	SelfTestInterval time.Duration
	SelfTest         SelfTester
	// StandbyTestAddr is a TCP address in the VPC a gateway that holds no
	// egress address connects to through its slot (the standby test), and
	// StandbyTest that test.
	StandbyTestAddr string
	StandbyTest     StandbyTester
	// Resync re-asserts the kernel state when nothing changes.
	Resync time.Duration
	Log    logr.Logger
	// StateDir keeps the gateway assignment being served across restarts;
	// empty keeps nothing.
	StateDir string
	// Inherited is the assignment the previous agent on this node served.
	// This agent serves it until the controller writes an assignment on
	// this pod, or until InheritUntil, so a restart does not move the slot.
	Inherited    string
	InheritUntil time.Time
	// StateSync syncs connection state with the other gateways of the pool
	// when the pool asks for it (spec.stateSync); nil turns it off on this
	// node.
	StateSync *Syncer
	// SynRetry re-ports a gateway's connections whose SYN goes unanswered,
	// so a retry leaves on a new port; nil turns it off on this node.
	SynRetry *SynRetrier
	// Recorder records events on the agent's pod, such as a takeover's
	// result; nil records none.
	Recorder events.EventRecorder
	// Follows is what the previous agent on this node remembered of state
	// sync gateways (agent.Follow), read from StateDir at start; the agent
	// keeps it current and saves it there.
	Follows map[netip.Addr]agent.Follow
	// FollowWait bounds how long the steered flows of a state sync gateway
	// lost without warning wait for a gateway to hold its egress address;
	// 0 is agent.DefaultFollowWait.
	FollowWait time.Duration
	// GhostMax and GhostMaxAge bound the lost gateways whose marks a node
	// keeps for their flows once their pods are gone; 0 is
	// agent.DefaultGhostMax, agent.DefaultGhostMaxAge.
	GhostMax    int
	GhostMaxAge time.Duration

	wake  chan event.GenericEvent
	ready atomic.Bool
	mu    sync.Mutex
	test  selfTest
	// servingSlot is the slot in the gateway namespace, since servingSince.
	servingSlot  string
	servingSince time.Time
	problems     string
	// heldWithdrawn is whether this start's ConditionSlotHeld False was
	// published (Reconcile).
	heldWithdrawn bool
	// down and crossZone are what reportPaths last logged.
	down      map[netip.Addr]bool
	crossZone []string
	// rings is, by pool, the gateways new flows are spread over, as logged.
	rings     map[string]string
	savedRole string
	roleSaved bool
	hold      agent.Hold
	// lastDown is when each gateway was last seen down, for publishing.
	lastDown map[netip.Addr]time.Time
	// remembered keeps the IPv4 address each node's agent last published,
	// and when, so a node keeps its place while its agent pod is replaced.
	remembered map[string]remembered[netip.Addr]
	// rememberedKeys does the same for the WireGuard keys agents publish.
	rememberedKeys map[string]remembered[string]
	// rememberedPorts does the same for the tunnel ports agents publish.
	rememberedPorts map[string]remembered[[]uint16]
	// logged is what logOnce last logged, by key.
	logged map[string]string
	// followsSaved is the Follows last written to StateDir, encoded.
	followsSaved string
	// idle are ghost gateways whose marks no flow on the node carries, for
	// the next pass; ghostsChecked is when that was last asked.
	idle          map[netip.Addr]bool
	ghostsChecked time.Time
}

// ghostCheckEvery is how often the agent asks the kernel whether a ghost
// mark (agent.Follow) still carries flows.
const ghostCheckEvery = 30 * time.Second

// selfTest is the self-test of the slot being served.
type selfTest struct {
	key      string // slot and public IP under test; empty when idle
	cancel   context.CancelFunc
	done     chan struct{}
	passed   bool // has passed need times in a row since the key was set
	need     int  // passes in a row that make the slot serve
	quick    bool // the attachment had settled when testing started
	passes   int  // consecutive passes
	failures int  // consecutive failures
	err      error
}

// Ready reports whether the data path has been applied once; until then the
// pod is not ready.
func (a *Agent) Ready(*http.Request) error {
	if !a.ready.Load() {
		return fmt.Errorf("data path not applied yet")
	}
	return nil
}

// SetupWithManager watches everything the computation reads. agents is the
// cache behind a.Agents.
func (a *Agent) SetupWithManager(mgr ctrl.Manager, agents cache.Cache) error {
	a.wake = make(chan event.GenericEvent, 1)
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: a.Node}}}
	})
	probes := make(chan event.GenericEvent, 1)
	go func() {
		for range a.Prober.Changed() {
			select {
			case probes <- event.GenericEvent{Object: &corev1.Node{}}:
			default:
			}
		}
	}()
	err := ctrl.NewControllerManagedBy(mgr).
		Named("agent").
		Watches(&corev1.Node{}, all).
		Watches(&corev1.Pod{}, all).
		Watches(&corev1.Namespace{}, all).
		Watches(&v1.EgressPolicy{}, all).
		Watches(&v1.ClusterEgressPolicy{}, all).
		Watches(&v1.EgressPool{}, all).
		WatchesRawSource(source.Kind[client.Object](agents, &corev1.Pod{}, all)).
		WatchesRawSource(source.Channel(probes, all)).
		WatchesRawSource(source.Channel(a.wake, all)).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1, RateLimiter: retry.Limiter(a.Resync)}).
		Complete(a)
	if err != nil {
		return fmt.Errorf("set up agent: %w", err)
	}
	return nil
}

// Reconcile computes and applies the node's data path.
func (a *Agent) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	s, pools, err := a.snapshot(ctx)
	if err != nil {
		return reconcile.Result{}, err
	}
	// Before anything else, once per start: this agent holds no slot yet.
	// A True left from before (a node that rebooted, whose host namespace
	// may hold the interface now) must not keep the slot's untracked
	// security group on; the controller also ignores a claim older than
	// this container (v1.SlotHeld).
	if !a.heldWithdrawn && s.Self != nil {
		if !a.setCondition(ctx, s.Self, v1.ConditionSlotHeld, false, corev1.ConditionFalse, "AgentStarted", "") {
			return reconcile.Result{}, fmt.Errorf("withdraw the %s condition at start", v1.ConditionSlotHeld)
		}
		a.heldWithdrawn = true
	}
	// Publish the key first: gateways of an encrypted pool accept this
	// node's traffic only once they know it.
	a.setCondition(ctx, s.Self, v1.ConditionWireGuardKey, true, corev1.ConditionTrue, "Published", a.Dataplane.WireGuardKey())
	// The ports the node really receives on, so a peer never sends to one
	// whose device could not be opened.
	if ports := a.Dataplane.ListenPorts(); len(ports) > 0 {
		a.setCondition(ctx, s.Self, v1.ConditionTunnelPorts, true, corev1.ConditionTrue, "Published", v1.FormatTunnelPorts(ports))
	}
	// What this node's probes see, for the controller to move route-table
	// traffic off a gateway once nodes agree it is down. Published before
	// the inherited assignment is applied to s.Self: a status patch writes
	// the server's copy of the pod back into it.
	down, upIn := a.publishedDown(s.Down, time.Now())
	reason, msg := v1.FormatGatewaysDown(down, a.Prober.Probed())
	a.setCondition(ctx, s.Self, v1.ConditionGatewaysDown, true, corev1.ConditionTrue, reason, msg)
	// Other agents know a node whose InternalIP is IPv6 by the IPv4 address
	// its own agent publishes.
	s.NodeIPv4 = a.nodeIPv4(ctx, s)
	s.Self = a.inherit(s.Self)
	a.hold.For = gatewayHold
	requeue := a.Resync
	if left := a.hold.Apply(s, time.Now()); left > 0 && (requeue == 0 || left < requeue) {
		requeue = left
	}
	if upIn > 0 && (requeue == 0 || upIn < requeue) {
		requeue = upIn
	}
	now := time.Now()
	s.Now, s.FollowWait, s.GhostMax, s.GhostMaxAge = now, a.FollowWait, a.GhostMax, a.GhostMaxAge
	a.mu.Lock()
	s.Follows, s.Idle = agent.CloneFollows(a.Follows), a.idle
	a.idle = nil
	a.mu.Unlock()
	d, problems := agent.Compute(s, a.Marks)
	if d.FollowNext > 0 && (requeue == 0 || d.FollowNext < requeue) {
		requeue = d.FollowNext
	}
	// Nothing else wakes the agent when a down gateway's flush delay ends.
	if d.FlushNext > 0 && (requeue == 0 || d.FlushNext < requeue) {
		requeue = d.FlushNext
	}
	a.report(problems)
	problemCount.Set(float64(len(problems)))
	gatewaysDown.Set(float64(len(s.Down)))
	a.reportPaths(s.Down, d.CrossZone)

	// A takeover commits the dead peer's flows before the data path takes
	// its egress address, so the first packet of each finds its
	// translation.
	a.syncCredentials(s.Self, &d)
	if a.StateSync != nil {
		a.recordTakeovers(ctx, s.Self, a.StateSync.Takeover(&d))
	}
	a.stopSyncBeforeTeardown(&d)
	st, err := a.Dataplane.Apply(&d)
	if err != nil {
		applyFailures.Inc()
		a.Dataplane.SetHealthy(false)
		a.setCondition(ctx, s.Self, v1.ConditionDataplaneReady, true, corev1.ConditionFalse, "ApplyFailed", err.Error())
		a.setCondition(ctx, s.Self, v1.ConditionGatewayReady, d.Gateway != nil, corev1.ConditionFalse, "ApplyFailed", err.Error())
		return reconcile.Result{}, fmt.Errorf("apply data path: %w", err)
	}
	// Once applied: until then, new flows still follow the last rings.
	a.reportRings(&d)
	// What Compute decided of lost gateways is kept, and saved, only once
	// applied: an expiry's flush (Failed) runs late in the apply, and a
	// failed apply or a crash before it would otherwise lose it, the next
	// pass starting from memory that no longer names the gateway. From
	// the memory before, the next pass decides the same again.
	a.follow(&d)
	if next := a.checkGhosts(&d, now); next > 0 && (requeue == 0 || next < requeue) {
		requeue = next
	}
	// Again, now that the apply has opened the tunnel devices: on a fresh
	// node they did not exist above, and the ports must be out before the
	// agent is ready, when its peers stop using what they remembered.
	if ports := a.Dataplane.ListenPorts(); len(ports) > 0 {
		a.setCondition(ctx, s.Self, v1.ConditionTunnelPorts, true, corev1.ConditionTrue, "Published", v1.FormatTunnelPorts(ports))
	}
	a.ready.Store(true)
	a.saveRole(s.Self, &d)
	for _, m := range []dataplane.Mode{dataplane.ModeNFTables, dataplane.ModeEBPF} {
		v := 0.0
		if st.Mode == m {
			v = 1
		}
		steeringMode.WithLabelValues(string(m)).Set(v)
	}
	divertedPackets.Store(st.Diverted)
	storeNAT64(st.NAT64)
	storeGWLB(st.GWLB)
	if st.NAT64Error != "" {
		// IPv4 egress works; NAT64, which a pool asks for, does not.
		a.setCondition(ctx, s.Self, v1.ConditionDataplaneReady, true, corev1.ConditionFalse, "NAT64Unavailable", "applied without NAT64: "+st.NAT64Error)
	} else {
		a.setCondition(ctx, s.Self, v1.ConditionDataplaneReady, true, corev1.ConditionTrue, "Applied", "the node's data path is applied")
	}
	a.Prober.Update(a.targets(s, &d, pools))
	a.serve(d.Gateway, st)
	a.syncState(ctx, s.Self, &d, st)
	a.retrySyns(ctx, &d, st)
	// The egress addresses the data path holds now, each taken over only
	// after its flows were committed (above, before the apply): the
	// controller moves routes and target addresses to this gateway only
	// once it says so.
	if g := d.Gateway; g != nil && (g.Egress.IsValid() || len(g.Held) > 0) && st.Serving {
		held := make([]string, len(g.Held))
		for i, h := range g.Held {
			held[i] = h.String()
		}
		raw := ""
		if s.Self != nil {
			raw = s.Self.Annotations[v1.AnnotationGateway]
		}
		a.setCondition(ctx, s.Self, v1.ConditionEgressHeld, true, corev1.ConditionTrue, v1.EgressHeldReason(raw), strings.Join(held, ","))
	}

	// Whether the gateway namespace holds the slot interface: the
	// controller gives a state sync slot its untracked security group only
	// while it does.
	if d.Gateway != nil && st.Serving {
		a.setCondition(ctx, s.Self, v1.ConditionSlotHeld, true, corev1.ConditionTrue, "InGatewayNamespace", d.Gateway.SlotID)
	} else {
		a.setCondition(ctx, s.Self, v1.ConditionSlotHeld, false, corev1.ConditionFalse, "NotHeld", "")
	}
	status, reason, msg := a.gatewayCondition(d.Gateway, st)
	if reason == v1.ReasonStateSyncPending && (requeue == 0 || requeue > time.Second) {
		// Nothing else wakes the agent when the peer's resync ends.
		requeue = time.Second
	}
	// A Gateway Load Balancer sends new flows to this gateway while it says
	// it is ready, and to others otherwise: serving, its self-test passing,
	// not draining.
	a.Dataplane.SetHealthy(status == corev1.ConditionTrue)
	a.setCondition(ctx, s.Self, v1.ConditionGatewayReady, d.Gateway != nil, status, reason, msg)
	return reconcile.Result{RequeueAfter: requeue}, nil
}

// follow keeps what Compute decided of state sync gateways (agent.Follow):
// it saves it, so a restart keeps the waits and redirects, logs each
// change, and counts the waits that ended.
func (a *Agent) follow(d *agent.Desired) {
	a.mu.Lock()
	was := a.Follows
	a.Follows = d.Follows
	a.mu.Unlock()
	for _, ip := range d.Expired {
		if why, ok := d.Evicted[ip]; ok {
			steeredGhostsEvicted.WithLabelValues(why).Inc()
			a.Log.Info("let a lost gateway's mark go before its steered flows ended; they are flushed and end", "gateway", ip, "egress", was[ip].Egress, "reason", why)
			continue
		}
		steeredWaitsExpired.Inc()
		a.Log.Info("no gateway took over a lost gateway's egress address within the steered takeover wait; its steered flows are flushed and end", "gateway", ip, "egress", was[ip].Egress)
	}
	for ip, f := range d.Follows {
		old := was[ip]
		switch {
		case f.Armed && !old.Armed:
			a.Log.Info("steered flows of a lost gateway wait for its egress address", "gateway", ip, "egress", f.Egress)
		case f.Armed && f.Holder.IsValid() && f.Holder != old.Holder:
			a.Log.Info("steered flows of a lost gateway follow its egress address", "gateway", ip, "egress", f.Egress, "to", f.Holder)
		case f.Armed && !f.Holder.IsValid() && old.Holder.IsValid():
			a.Log.Info("steered flows of a lost gateway wait: no gateway holds its egress address now", "gateway", ip, "egress", f.Egress, "was", old.Holder)
		case !f.Armed && old.Armed:
			a.Log.Info("a lost gateway holds its egress address again; its steered flows go to it", "gateway", ip, "egress", f.Egress)
		}
	}
	for ip, f := range was {
		if _, ok := d.Follows[ip]; !ok && f.Armed && !slices.Contains(d.Expired, ip) {
			a.Log.Info("a lost gateway's steered flows are all gone; its mark is free", "gateway", ip, "egress", f.Egress)
		}
	}
	ghost := map[netip.Addr]bool{}
	for _, m := range d.Ghosts {
		ghost[d.Gateways[m]] = true
	}
	steeredFollowing.Reset()
	for ip, f := range d.Follows {
		if !f.Armed {
			continue
		}
		state := "waiting"
		if f.Holder.IsValid() {
			state = "following"
		}
		steeredFollowing.WithLabelValues(state, strconv.FormatBool(ghost[ip])).Inc()
	}
	if a.StateDir == "" {
		return
	}
	b, err := json.Marshal(d.Follows)
	if err != nil || string(b) == a.followsSaved {
		return
	}
	if err := dataplane.SaveFollows(a.StateDir, d.Follows); err != nil {
		a.Log.Error(err, "save the remembered state sync gateways; a restart would flush the steered flows of a lost gateway")
		return
	}
	a.followsSaved = string(b)
}

// checkGhosts asks the kernel, at most every ghostCheckEvery, which ghost
// marks still carry flows; the next pass lets the others go. It returns
// when to look again, or 0 when there is no ghost.
func (a *Agent) checkGhosts(d *agent.Desired, now time.Time) time.Duration {
	if len(d.Ghosts) == 0 {
		return 0
	}
	if left := a.ghostsChecked.Add(ghostCheckEvery).Sub(now); left > 0 {
		return left
	}
	a.ghostsChecked = now
	used, err := a.Dataplane.MarksInUse(d.Ghosts)
	if err != nil {
		a.Log.Error(err, "read whether lost gateways' marks still carry flows; keeping them")
		return ghostCheckEvery
	}
	idle := map[netip.Addr]bool{}
	for _, m := range d.Ghosts {
		if !used[m] {
			idle[d.Gateways[m]] = true
		}
	}
	if len(idle) == 0 {
		return ghostCheckEvery
	}
	a.mu.Lock()
	a.idle = idle
	a.mu.Unlock()
	return time.Millisecond
}

// nodeIPv4 finds the node's IPv4 address and publishes it.
func (a *Agent) nodeIPv4(ctx context.Context, s *agent.Snapshot) netip.Addr {
	var internal netip.Addr
	for _, addr := range s.Node.Status.Addresses {
		ip, err := netip.ParseAddr(addr.Address)
		if addr.Type != corev1.NodeInternalIP || err != nil {
			continue
		}
		if ip.Is4() {
			internal = ip
			break
		}
		if !internal.IsValid() {
			internal = ip
		}
	}
	if !internal.IsValid() {
		a.setCondition(ctx, s.Self, v1.ConditionNodeIPv4, true, corev1.ConditionFalse, "NoInternalIP", "the node has no InternalIP")
		return netip.Addr{}
	}
	ip, err := a.Dataplane.NodeIPv4(internal)
	if err != nil {
		a.setCondition(ctx, s.Self, v1.ConditionNodeIPv4, true, corev1.ConditionFalse, "NotFound", err.Error())
		return netip.Addr{}
	}
	a.setCondition(ctx, s.Self, v1.ConditionNodeIPv4, true, corev1.ConditionTrue, "Published", ip.String())
	return ip
}

// inherit returns self carrying the inherited assignment while this pod has
// none of its own. The controller keeps the slot on this node while the
// agent restarts and writes the assignment on the new pod once it is up.
func (a *Agent) inherit(self *corev1.Pod) *corev1.Pod {
	if a.Inherited == "" || self == nil {
		return self
	}
	if self.Annotations[v1.AnnotationGateway] != "" || self.Annotations[v1.AnnotationDrainStarted] != "" || !time.Now().Before(a.InheritUntil) {
		a.Inherited = ""
		return self
	}
	var g v1.Gateway
	if err := json.Unmarshal([]byte(a.Inherited), &g); err != nil {
		a.Log.Error(err, "ignoring the saved gateway assignment")
		a.Inherited = ""
		return self
	}
	p := self.DeepCopy()
	if p.Labels == nil {
		p.Labels = map[string]string{}
	}
	if p.Annotations == nil {
		p.Annotations = map[string]string{}
	}
	p.Labels[v1.LabelGateway] = "true"
	p.Labels[v1.LabelPool] = g.Pool
	p.Annotations[v1.AnnotationGateway] = a.Inherited
	return p
}

// saveRole records the assignment just applied, for the next agent.
func (a *Agent) saveRole(self *corev1.Pod, d *agent.Desired) {
	role := ""
	if d.Gateway != nil && self != nil {
		role = self.Annotations[v1.AnnotationGateway]
	}
	if a.StateDir == "" || (a.roleSaved && role == a.savedRole) {
		return
	}
	if err := dataplane.SaveRole(a.StateDir, role); err != nil {
		a.Log.Error(err, "the next agent on this node may not keep serving the slot")
		return
	}
	a.savedRole, a.roleSaved = role, true
}

// Close stops probing, self-testing, state sync and the re-port of
// unanswered SYNs. The kernel state stays, the probe responder with it:
// traffic keeps flowing while the agent restarts.
func (a *Agent) Close() {
	a.Prober.Stop()
	if a.StateSync != nil {
		a.StateSync.Stop()
	}
	if a.SynRetry != nil {
		a.SynRetry.Stop()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopSelfTest()
}

func (a *Agent) snapshot(ctx context.Context) (*agent.Snapshot, []v1.EgressPool, error) {
	// One read of the prober, so every gateway down has its time down.
	since := a.Prober.DownSince()
	down := make(map[netip.Addr]bool, len(since))
	for ip := range since {
		down[ip] = true
	}
	s := &agent.Snapshot{Excluded: a.Excluded, Down: down, DownSince: since, Node: &corev1.Node{}}
	if err := a.Client.Get(ctx, client.ObjectKey{Name: a.Node}, s.Node); err != nil {
		return nil, nil, fmt.Errorf("read node %s: %w", a.Node, err)
	}
	self := &corev1.Pod{}
	switch err := a.Client.Get(ctx, client.ObjectKey{Namespace: a.Namespace, Name: a.Pod}, self); {
	case err == nil:
		s.Self = self
	case !apierrors.IsNotFound(err):
		return nil, nil, fmt.Errorf("read own pod: %w", err)
	}

	var (
		nodes  corev1.NodeList
		pods   corev1.PodList
		nss    corev1.NamespaceList
		pols   v1.EgressPolicyList
		cpols  v1.ClusterEgressPolicyList
		pools  v1.EgressPoolList
		agents corev1.PodList
	)
	for _, l := range []struct {
		list client.ObjectList
		what string
	}{{&nodes, "nodes"}, {&pods, "pods"}, {&nss, "namespaces"}, {&pols, "egress policies"}, {&cpols, "cluster egress policies"}, {&pools, "egress pools"}} {
		if err := a.Client.List(ctx, l.list); err != nil {
			return nil, nil, fmt.Errorf("list %s: %w", l.what, err)
		}
	}
	if err := a.Agents.List(ctx, &agents, client.InNamespace(a.Namespace), client.MatchingLabelsSelector{Selector: a.AgentSelector}); err != nil {
		return nil, nil, fmt.Errorf("list agent pods: %w", err)
	}
	s.Nodes = nodes.Items
	for i := range pods.Items {
		if pods.Items[i].Spec.NodeName == a.Node {
			s.Pods = append(s.Pods, pods.Items[i])
		}
	}
	for i := range agents.Items {
		p := &agents.Items[i]
		if !a.AgentSelector.Matches(labels.Set(p.Labels)) {
			continue
		}
		s.Agents = append(s.Agents, *p)
		if p.Labels[v1.LabelGateway] == "true" {
			s.Gateways = append(s.Gateways, *p)
		}
	}
	if s.Self != nil && !a.AgentSelector.Matches(labels.Set(s.Self.Labels)) {
		return nil, nil, fmt.Errorf("own pod %s/%s does not match the agent selector %s", a.Namespace, a.Pod, a.AgentSelector)
	}
	now := time.Now()
	s.RememberedIPv4 = a.rememberIPv4(s.Nodes, agents.Items, now)
	s.RememberedKeys = a.rememberKeys(s.Nodes, agents.Items, now)
	s.RememberedPorts = a.rememberPorts(s.Nodes, agents.Items, now)
	s.Namespaces = nss.Items
	s.Policies = pols.Items
	s.ClusterPolicies = cpols.Items
	s.Pools = pools.Items
	return s, pools.Items, nil
}

// remembered is what a node's agent published, and when it was last seen.
type remembered[T any] struct {
	v    T
	seen time.Time
}

// rememberIPv4 records the addresses agent pods publish, terminating ones
// included, and returns those seen within gatewayHold for nodes that still
// exist. A node whose agent restarts keeps its address in every other
// node's data path meanwhile; without it, gateways would drop the node's
// tunnel traffic until the new agent publishes again.
func (a *Agent) rememberIPv4(nodes []corev1.Node, agents []corev1.Pod, now time.Time) map[string]netip.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.remembered == nil {
		a.remembered = map[string]remembered[netip.Addr]{}
	}
	return remember(a.remembered, a.AgentSelector, nodes, agents, now, agent.PublishedIPv4)
}

// rememberKeys is rememberIPv4 for the WireGuard keys agents publish: a
// gateway of an encrypted pool keeps a restarting node as a peer, and the
// node's flows through it, while the new agent comes up. The key itself
// outlives the agent, in the node's state directory.
func (a *Agent) rememberKeys(nodes []corev1.Node, agents []corev1.Pod, now time.Time) map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rememberedKeys == nil {
		a.rememberedKeys = map[string]remembered[string]{}
	}
	return remember(a.rememberedKeys, a.AgentSelector, nodes, agents, now, func(p *corev1.Pod) (string, bool) {
		k := v1.WireGuardKey(p)
		return k, agent.ValidWireGuardKey(k)
	})
}

// rememberPorts is rememberIPv4 for the tunnel ports agents publish: a
// node's peers keep sending on its next tunnel port while its agent is
// replaced, rather than switching to the first port and back. A finished
// pod's ports are not recorded.
func (a *Agent) rememberPorts(nodes []corev1.Node, agents []corev1.Pod, now time.Time) map[string][]uint16 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rememberedPorts == nil {
		a.rememberedPorts = map[string]remembered[[]uint16]{}
	}
	return remember(a.rememberedPorts, a.AgentSelector, nodes, agents, now, func(p *corev1.Pod) ([]uint16, bool) {
		ports := v1.TunnelPorts(p)
		return ports, len(ports) > 0 && !agent.Finished(p)
	})
}

// remember records what get finds on each agent pod in m, and returns what
// was seen within gatewayHold for nodes that still exist. Called with a.mu
// held.
func remember[T any](m map[string]remembered[T], sel labels.Selector, nodes []corev1.Node, agents []corev1.Pod, now time.Time, get func(*corev1.Pod) (T, bool)) map[string]T {
	for i := range agents {
		p := &agents[i]
		if !sel.Matches(labels.Set(p.Labels)) || p.Spec.NodeName == "" {
			continue
		}
		if v, ok := get(p); ok {
			m[p.Spec.NodeName] = remembered[T]{v: v, seen: now}
		}
	}
	exists := map[string]bool{}
	for i := range nodes {
		exists[nodes[i].Name] = true
	}
	out := map[string]T{}
	for name, r := range m {
		if !exists[name] || now.Sub(r.seen) > gatewayHold {
			delete(m, name)
			continue
		}
		out[name] = r.v
	}
	return out
}

// targets probes every gateway with a mark, draining ones too: their
// established flows are flushed if they fail.
func (a *Agent) targets(s *agent.Snapshot, d *agent.Desired, pools []v1.EgressPool) map[netip.Addr]agent.ProbeTarget {
	byName := map[string]*v1.EgressPool{}
	for i := range pools {
		byName[pools[i].Name] = &pools[i]
	}
	zoneOf := map[string]string{}
	for i := range s.Nodes {
		zoneOf[s.Nodes[i].Name] = s.Nodes[i].Labels[corev1.LabelTopologyZone]
	}
	home := ""
	if s.Node != nil {
		home = s.Node.Labels[corev1.LabelTopologyZone]
	}
	ipOf := agent.NodeAddrs(s.Nodes, s.Agents, s.RememberedIPv4)
	poolOf := map[netip.Addr]string{}
	zoneOfIP := map[netip.Addr]string{}
	for i := range s.Gateways {
		g := &s.Gateways[i]
		if ip, ok := ipOf[g.Spec.NodeName]; ok {
			poolOf[ip] = g.Labels[v1.LabelPool]
			zoneOfIP[ip] = zoneOf[g.Spec.NodeName]
		}
	}
	out := map[netip.Addr]agent.ProbeTarget{}
	for mark, ip := range d.Gateways {
		if slices.Contains(d.Ghosts, mark) {
			// Gone: nothing to probe, and nothing to report down.
			continue
		}
		t := agent.ProbeTarget{Mark: mark, Interval: defaultProbeInterval, Threshold: defaultProbeThreshold}
		pool := poolOf[ip]
		if p := byName[pool]; p != nil {
			if p.Spec.Probe.IntervalMilliseconds > 0 {
				t.Interval = time.Duration(p.Spec.Probe.IntervalMilliseconds) * time.Millisecond
			}
			if p.Spec.Probe.FailureThreshold > 0 {
				t.Threshold = int(p.Spec.Probe.FailureThreshold)
			}
		}
		// A gateway in another zone carries this node's flows only when the
		// pool's ring leaves the zone (d.CrossZone: no gateway here serves).
		// Until then it is probed at most once a second, since probes
		// between zones are charged both ways; two misses then call it down,
		// so that this node's view, which route-table failover needs from a
		// second zone, still comes within about two seconds.
		// A pool that already probes once a second or slower keeps its own
		// interval and threshold.
		if z := zoneOfIP[ip]; home != "" && z != "" && z != home && !slices.Contains(d.CrossZone, pool) && t.Interval < remoteProbeInterval {
			t.Interval = remoteProbeInterval
			t.Threshold = min(t.Threshold, remoteProbeThreshold)
		}
		out[ip] = t
	}
	return out
}

// A gateway in another zone, while the node's flows stay in its own zone,
// is probed no more often than remoteProbeInterval, and called down after
// remoteProbeThreshold misses.
const (
	remoteProbeInterval  = time.Second
	remoteProbeThreshold = 2
)

// serve answers probes while the slot carries traffic, and self-tests it.
func (a *Agent) serve(role *agent.GatewayRole, st dataplane.Status) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if role == nil {
		a.servingSlot = ""
		a.stopSelfTest()
		return
	}
	switch {
	case !st.Serving:
		a.servingSlot = ""
	case a.servingSlot != role.SlotID:
		a.servingSlot, a.servingSince = role.SlotID, time.Now()
	}
	// A slot that holds no egress address has no public address to test:
	// its gateway stands by once the standby test reaches the VPC.
	if st.Serving {
		a.startSelfTest(role)
	} else {
		a.stopSelfTest()
	}
	if st.Serving {
		gatewayServing.Set(1)
	} else {
		gatewayServing.Set(0)
	}
}

func selfTestPendingMessage(need int) string {
	if need == 1 {
		return "waiting for a self-test through the slot"
	}
	if need == 0 {
		need = selfTestSettle
	}
	return fmt.Sprintf("waiting for %d self-tests in a row through the slot", need)
}

// gatewayCondition is the readiness the agent reports for its slot.
func (a *Agent) gatewayCondition(role *agent.GatewayRole, st dataplane.Status) (corev1.ConditionStatus, string, string) {
	if role == nil {
		return corev1.ConditionFalse, "NotAssigned", "this node serves no slot"
	}
	if !st.Serving {
		return corev1.ConditionFalse, "NotServing", st.Reason
	}
	if role.Standby() && a.StateSync != nil && role.StateSync != nil && !a.StateSync.ReadyFor(role.Egress) {
		// The data path is up; it stands by once it has the flows of its
		// own address from the gateway holding it.
		return corev1.ConditionFalse, v1.ReasonStateSyncPending, "waiting for the flows of egress address " + role.Egress.String() + " from the gateway holding it"
	}
	a.mu.Lock()
	passed, failures, err, need := a.test.passed, a.test.failures, a.test.err, a.test.need
	a.mu.Unlock()
	switch {
	case role.Standby() && (failures >= selfTestFailures || (!passed && err != nil)):
		return corev1.ConditionFalse, "StandbyTestFailed", err.Error()
	case role.Standby() && !passed:
		return corev1.ConditionFalse, "StandbyTestPending", "waiting for the slot to reach " + a.StandbyTestAddr
	case role.Standby():
		return corev1.ConditionFalse, v1.ReasonStandby, v1.StandbyMessage(role.SlotID)
	case failures >= selfTestFailures || (!passed && err != nil):
		return corev1.ConditionFalse, "SelfTestFailed", err.Error()
	case !passed:
		return corev1.ConditionFalse, v1.ReasonSelfTestPending, selfTestPendingMessage(need)
	case role.Draining:
		return corev1.ConditionFalse, "Draining", "established flows continue; new flows go to other gateways"
	}
	return corev1.ConditionTrue, "Serving", v1.GatewayReadyMessage(role.SlotID)
}

// setCondition patches one of the agent's pod conditions when it changes.
// Unless create is set, a condition the pod does not carry is left out, so
// agents that never served a slot have no gateway condition.
func (a *Agent) setCondition(ctx context.Context, self *corev1.Pod, typ corev1.PodConditionType, create bool, status corev1.ConditionStatus, reason, msg string) bool {
	if self == nil {
		return false
	}
	var cur *corev1.PodCondition
	for i := range self.Status.Conditions {
		if self.Status.Conditions[i].Type == typ {
			cur = &self.Status.Conditions[i]
		}
	}
	if cur == nil && !create {
		return true
	}
	if cur != nil && cur.Status == status && cur.Reason == reason && cur.Message == msg {
		return true
	}
	want := corev1.PodCondition{Type: typ, Status: status, Reason: reason, Message: msg, LastTransitionTime: metav1.Now()}
	if cur != nil && cur.Status == status {
		want.LastTransitionTime = cur.LastTransitionTime
	}
	// Every field, empty or not: PodCondition omits an empty reason or
	// message from its JSON, and the merge keeps what a patch omits, so an
	// emptied message (no gateway down any more) would never reach the pod.
	cond := map[string]any{
		"type": want.Type, "status": want.Status, "reason": want.Reason, "message": want.Message,
		"lastTransitionTime": want.LastTransitionTime,
	}
	raw, err := json.Marshal(map[string]any{"status": map[string]any{"conditions": []map[string]any{cond}}})
	if err != nil {
		a.Log.Error(err, "encode condition", "condition", typ)
		return false
	}
	if err := a.Client.Status().Patch(ctx, self, client.RawPatch(types.StrategicMergePatchType, raw)); err != nil {
		a.Log.Error(err, "report condition", "condition", typ, "status", status, "reason", reason)
		return false
	}
	a.Log.Info("condition", "condition", typ, "status", status, "reason", reason, "message", msg)
	return true
}

// startSelfTest tests the slot now and every interval, until the slot or
// its public IP changes. Called with a.mu held.
func (a *Agent) startSelfTest(role *agent.GatewayRole) {
	key := role.SlotID + "/" + role.Public.String() + "/" + role.NAT64.String() + "/" + role.SNATTo().String()
	standby := role.Standby()
	if standby {
		key = role.SlotID + "/standby/" + a.StandbyTestAddr
	}
	if a.test.key == key {
		return
	}
	a.stopSelfTest()
	ctx, cancel := context.WithCancel(context.Background())
	quick := a.servingSlot == role.SlotID && time.Since(a.servingSince) >= selfTestSettled
	need := selfTestSettle
	if quick {
		need = 1
	}
	a.test = selfTest{key: key, cancel: cancel, done: make(chan struct{}), need: need, quick: quick}
	public, nat64 := role.Public, role.NAT64
	test := func(ctx context.Context, timeout time.Duration) error {
		tctx, cancel := context.WithTimeout(ctx, timeout)
		err := a.SelfTest(tctx, a.Dataplane.DialGateway, a.SelfTestURL, public)
		cancel()
		if err == nil && nat64.IsValid() {
			// A gateway of a translating pool serves only when NAT64 works
			// too: the same check, over IPv6 through the translator, with a
			// deadline of its own.
			tctx, cancel = context.WithTimeout(ctx, timeout)
			if err = a.SelfTest(tctx, agent.NAT64Dialer(a.Dataplane.DialGateway, nat64), a.SelfTestURL, public); err != nil {
				err = fmt.Errorf("NAT64: %w", err)
			}
			cancel()
		}
		return err
	}
	if standby {
		addr := a.StandbyTestAddr
		test = func(ctx context.Context, timeout time.Duration) error {
			tctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return a.StandbyTest(tctx, a.Dataplane.DialGateway, addr)
		}
	}
	go a.selfTestLoop(ctx, key, test, a.test.done)
}

// stopSelfTest is called with a.mu held.
func (a *Agent) stopSelfTest() {
	if a.test.cancel == nil {
		return
	}
	a.test.cancel()
	done := a.test.done
	a.test = selfTest{}
	a.mu.Unlock()
	<-done
	a.mu.Lock()
}

func (a *Agent) selfTestLoop(ctx context.Context, key string, test func(context.Context, time.Duration) error, done chan struct{}) {
	defer close(done)
	a.mu.Lock()
	quick := a.test.key == key && a.test.quick
	a.mu.Unlock()
	for {
		timeout := selfTestTimeout
		if quick {
			timeout = selfTestQuickTimeout
		}
		err := test(ctx, timeout)
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		if a.test.key != key {
			a.mu.Unlock()
			return
		}
		before := a.test.passed && a.test.failures < selfTestFailures
		if err == nil {
			a.test.passes++
			a.test.failures, a.test.err = 0, nil
			if a.test.passes >= a.test.need {
				a.test.passed = true
			}
		} else {
			selfTestFailuresTotal.Inc()
			a.test.passes = 0
			a.test.failures++
			a.test.err = err
			a.Log.Error(err, "self-test through the slot failed", "consecutive", a.test.failures)
		}
		after := a.test.passed && a.test.failures < selfTestFailures
		first := a.test.failures == 1 && !a.test.passed
		every := a.SelfTestInterval
		if !a.test.passed && every > selfTestSettleEvery {
			every = selfTestSettleEvery
		}
		if a.test.passed {
			quick = false // tested at the usual interval, within the usual time
		} else if quick {
			every = selfTestQuickEvery
		}
		a.mu.Unlock()
		if before != after || first {
			select {
			case a.wake <- event.GenericEvent{Object: &corev1.Node{}}:
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// report logs the problems when they change.
// reportPaths logs when this node starts or stops seeing a gateway as down,
// and when a pool's new flows start or stop leaving through other zones.
func (a *Agent) reportPaths(down map[netip.Addr]bool, crossZone []string) {
	a.mu.Lock()
	was, wasCross := a.down, a.crossZone
	a.down, a.crossZone = maps.Clone(down), slices.Clone(crossZone)
	a.mu.Unlock()
	for _, ip := range slices.SortedFunc(maps.Keys(down), netip.Addr.Compare) {
		if !was[ip] {
			a.Log.Info("gateway unreachable from this node; new flows avoid it", "gateway", ip.String())
		}
	}
	for _, pool := range crossZone {
		if !slices.Contains(wasCross, pool) {
			a.Log.Info("no live gateway in this node's zone; new flows use other zones", "pool", pool)
		}
	}
	for _, ip := range slices.SortedFunc(maps.Keys(was), netip.Addr.Compare) {
		if !down[ip] {
			a.Log.Info("gateway reachable again", "gateway", ip.String())
		}
	}
	for _, pool := range wasCross {
		if !slices.Contains(crossZone, pool) {
			a.Log.Info("a gateway in this node's zone is live again; new flows stay in the zone", "pool", pool)
		}
	}
}

// reportRings logs, when it changes, which gateways each pool spreads this
// node's new flows over. A change while every gateway is up means the
// cluster's view of them changed, as when a gateway's agent restarts.
func (a *Agent) reportRings(d *agent.Desired) {
	now := map[string]string{}
	for pool, ring := range d.Rings {
		ips := map[netip.Addr]bool{}
		for _, mark := range ring {
			if ip, ok := d.Gateways[mark]; ok {
				ips[ip] = true
			}
		}
		var names []string
		for _, ip := range slices.SortedFunc(maps.Keys(ips), netip.Addr.Compare) {
			names = append(names, ip.String())
		}
		now[pool] = strings.Join(names, ",")
	}
	a.mu.Lock()
	was := a.rings
	a.rings = now
	a.mu.Unlock()
	for _, pool := range slices.Sorted(maps.Keys(now)) {
		if was[pool] != now[pool] {
			a.Log.Info("new flows spread over gateways", "pool", pool, "gateways", now[pool])
		}
	}
	for _, pool := range slices.Sorted(maps.Keys(was)) {
		if _, ok := now[pool]; !ok {
			a.Log.Info("no gateway for new flows; they use the node's own routes", "pool", pool)
		}
	}
}

func (a *Agent) report(problems []string) {
	slices.Sort(problems)
	joined := strings.Join(problems, "\n")
	a.mu.Lock()
	changed := joined != a.problems
	a.problems = joined
	a.mu.Unlock()
	if changed {
		for _, p := range problems {
			a.Log.Info("problem", "detail", p)
		}
	}
}

// downHold is how long a gateway stays published as down after this node's
// probes see it back up. A gateway is published down at once, so routes
// move fast; recovering is published late, so a gateway flapping at the
// probes' threshold costs at most one status write per hold per agent, not
// one per flap, and as few controller reconciles.
const downHold = 10 * time.Second

// publishedDown is what to publish: the gateways down now and those seen
// down within downHold, sorted, and how long until the next of them may be
// published up again (zero when none waits).
func (a *Agent) publishedDown(down map[netip.Addr]bool, now time.Time) ([]netip.Addr, time.Duration) {
	if a.lastDown == nil {
		a.lastDown = map[netip.Addr]time.Time{}
	}
	for ip := range down {
		a.lastDown[ip] = now
	}
	var out []netip.Addr
	var next time.Duration
	for ip, at := range a.lastDown {
		left := at.Add(downHold).Sub(now)
		switch {
		case down[ip]:
			out = append(out, ip)
		case left > 0:
			out = append(out, ip)
			if next == 0 || left < next {
				next = left
			}
		default:
			delete(a.lastDown, ip)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, next
}
