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

package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// DefaultExcluded are destinations never steered: private, shared, loopback,
// link-local (instance metadata, pod identity), multicast and reserved
// ranges. Cluster and VPC addresses fall inside them on every supported
// cloud; a VPC that uses public ranges adds them with --excluded-cidrs.
var DefaultExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Snapshot is what the agent knows about the cluster.
type Snapshot struct {
	// Node is this node.
	Node *corev1.Node
	// Self is this agent's pod.
	Self *corev1.Pod
	// Nodes are all nodes.
	Nodes []corev1.Node
	// Pods are the pods on this node.
	Pods []corev1.Pod
	// Namespaces with their labels, for ClusterEgressPolicy.
	Namespaces []corev1.Namespace
	// Gateways are the agent pods labeled as gateways.
	Gateways []corev1.Pod
	// Agents are every agent pod, for the WireGuard keys of their nodes.
	Agents          []corev1.Pod
	Policies        []v1.EgressPolicy
	ClusterPolicies []v1.ClusterEgressPolicy
	// Excluded destinations for every policy.
	Excluded []netip.Prefix
	// Down are gateways this node's probes see as down.
	Down map[netip.Addr]bool
	// DownSince is when each gateway in Down went down. The flows of one
	// whose time is unknown are flushed at once.
	DownSince map[netip.Addr]time.Time
	// Pools, for the controller's view of each slot and their NAT64
	// settings.
	Pools []v1.EgressPool
	// NodeIPv4 is this node's IPv4 address as the agent found it on the
	// host, for a node whose InternalIP is IPv6.
	NodeIPv4 netip.Addr
	// RememberedIPv4 are the IPv4 addresses nodes' agents published lately,
	// by node: a node keeps its address while its agent pod is replaced and
	// the new one has not published yet.
	RememberedIPv4 map[string]netip.Addr
	// RememberedKeys are the WireGuard keys nodes' agents published lately,
	// by node: a gateway keeps a node as a peer while its agent pod is
	// replaced and the new one has not published yet.
	RememberedKeys map[string]string
	// RememberedPorts are the tunnel ports nodes' agents published lately,
	// by node: a node's peers keep sending on its next port while its agent
	// pod is replaced and the new one has not published yet.
	RememberedPorts map[string][]uint16
	// Follows is what this node remembered of state sync gateways after
	// its last pass (Desired.Follows).
	Follows map[netip.Addr]Follow
	// Idle are the gateways whose ghost marks no flow on this node carries
	// any more.
	Idle map[netip.Addr]bool
	// Now is the time of the pass; zero is the clock's.
	Now time.Time
	// FollowWait bounds how long an armed mark waits with no holder of
	// its egress address; 0 is DefaultFollowWait.
	FollowWait time.Duration
	// GhostMax and GhostMaxAge bound the ghosts kept; 0 is
	// DefaultGhostMax, DefaultGhostMaxAge.
	GhostMax    int
	GhostMaxAge time.Duration
}

// Compute derives the node's data path. Problems are reported, not fatal:
// the rest of the data path is still built.
func Compute(s *Snapshot, marks *Marks) (Desired, []string) {
	var problems []string
	d := Desired{Excluded: s.Excluded, Rings: map[string][Buckets]uint32{}, SlotMACs: slotMACs(s.Pools)}

	ipOf := NodeAddrs(s.Nodes, s.Agents, s.RememberedIPv4)
	if ip, ok := NodeIP(s.Node); ok {
		d.NodeIP = ip
	} else if other := ipv4Claimant(s, ipOf); other != "" {
		// Every other node refuses this node's tunnel traffic while two
		// nodes claim one address: steering into the tunnel would drop it.
		problems = append(problems, fmt.Sprintf("node %s's IPv4 address %s is also claimed by node %s; until one of them changes, neither steers traffic or serves as a gateway", s.Node.Name, s.NodeIPv4, other))
	} else if s.NodeIPv4.Is4() {
		d.NodeIP = s.NodeIPv4
		ipOf[s.Node.Name] = s.NodeIPv4
	} else {
		problems = append(problems, fmt.Sprintf("node %s has no IPv4 address (no IPv4 InternalIP, and none found on the host); it cannot steer traffic or serve as a gateway", s.Node.Name))
	}
	zoneOf := map[string]string{}
	stopping := map[string]bool{}
	for i := range s.Nodes {
		n := &s.Nodes[i]
		if ip, ok := ipOf[n.Name]; ok {
			d.Nodes = append(d.Nodes, ip)
		}
		zoneOf[n.Name] = n.Labels[corev1.LabelTopologyZone]
		stopping[n.Name] = ShuttingDown(n)
	}
	slices.SortFunc(d.Nodes, func(a, b netip.Addr) int { return a.Compare(b) })
	d.Nodes = slices.Compact(d.Nodes)
	d.NAT64, problems = nat64Prefixes(s.Pools, problems)

	keyOf := map[netip.Addr]string{}
	// Nodes whose agent is live and ready: it publishes its ports before it
	// reports ready, so whatever it publishes, nothing included, is the
	// truth. (Should that publish fail, peers send on the first port, which
	// every node receives on.)
	readyAgent := map[netip.Addr]bool{}
	for i := range s.Agents {
		p := &s.Agents[i]
		ip, ok := ipOf[p.Spec.NodeName]
		if ok && p.DeletionTimestamp == nil && !Finished(p) && podReady(p) {
			readyAgent[ip] = true
		}
		if ports := v1.TunnelPorts(p); ok && len(ports) > 0 && p.DeletionTimestamp == nil && !Finished(p) {
			if d.TunnelPorts == nil {
				d.TunnelPorts = map[netip.Addr][]uint16{}
			}
			d.TunnelPorts[ip] = ports
		}
		key := v1.WireGuardKey(p)
		if !ok || key == "" || p.DeletionTimestamp != nil {
			continue
		}
		if !ValidWireGuardKey(key) {
			problems = append(problems, fmt.Sprintf("agent pod %s publishes an invalid WireGuard key", p.Name))
			continue
		}
		keyOf[ip] = key
	}
	// A node whose agent is being replaced keeps its last ports meanwhile,
	// until a new agent is ready there: then what it publishes, nothing
	// included (a release before the next port), wins.
	for name, ports := range s.RememberedPorts {
		if ip, ok := ipOf[name]; ok && len(ports) > 0 && d.TunnelPorts[ip] == nil && !readyAgent[ip] {
			if d.TunnelPorts == nil {
				d.TunnelPorts = map[netip.Addr][]uint16{}
			}
			d.TunnelPorts[ip] = ports
		}
	}
	// A node whose agent is being replaced keeps its last key meanwhile; a
	// key a live agent publishes wins.
	for name, key := range s.RememberedKeys {
		if ip, ok := ipOf[name]; ok && keyOf[ip] == "" && ValidWireGuardKey(key) {
			keyOf[ip] = key
		}
	}

	if s.Self != nil {
		role, err := gatewayRole(s.Self)
		if err != nil {
			problems = append(problems, err.Error())
		}
		if role != nil {
			role.NAT64 = d.NAT64[role.Pool]
		}
		if role != nil && role.WireGuard {
			role.Peers = map[netip.Addr]string{}
			for ip, k := range keyOf {
				if ip != d.NodeIP {
					role.Peers[ip] = k
				}
			}
		}
		d.Gateway = role
	}

	// Gateways: every one gets a mark while it exists; live ones, preferring
	// this node's zone, fill the pool's ring.
	type gw struct {
		ip    netip.Addr
		zone  string
		ready bool
	}
	byPool := map[string][]gw{}
	var all []netip.Addr
	// WireGuard gateways, with their keys; "" until a gateway publishes one.
	wg := map[netip.Addr]string{}
	for i := range s.Gateways {
		p := &s.Gateways[i]
		ip, ok := ipOf[p.Spec.NodeName]
		pool := p.Labels[v1.LabelPool]
		if !ok || pool == "" || p.DeletionTimestamp != nil {
			continue
		}
		all = append(all, ip)
		// A gateway takes new flows once its agent says its slot carries
		// traffic, until it drains, its node starts shutting down, or this
		// node's probes lose it.
		var g v1.Gateway
		ready := json.Unmarshal([]byte(p.Annotations[v1.AnnotationGateway]), &g) == nil &&
			v1.GatewayReady(p, g.SlotID) && p.Annotations[v1.AnnotationDrainStarted] == "" &&
			!stopping[p.Spec.NodeName] && !s.Down[ip]
		if g.Tunnel == v1.TunnelWireGuard {
			// Without the gateway's key there is no tunnel to it.
			wg[ip] = keyOf[ip]
			ready = ready && keyOf[ip] != ""
		}
		byPool[pool] = append(byPool[pool], gw{ip: ip, zone: zoneOf[p.Spec.NodeName], ready: ready})
	}
	// State sync gateways lost without warning keep their marks, and
	// their flows wait for and then follow their egress address.
	now, wait := s.Now, s.FollowWait
	if now.IsZero() {
		now = time.Now()
	}
	if wait <= 0 {
		wait = DefaultFollowWait
	}
	stoppingIP := map[netip.Addr]bool{}
	for name, ip := range ipOf {
		stoppingIP[ip] = stopping[name]
	}
	ghostMax, ghostAge := s.GhostMax, s.GhostMaxAge
	if ghostMax <= 0 {
		ghostMax = DefaultGhostMax
	}
	if ghostAge <= 0 {
		ghostAge = DefaultGhostMaxAge
	}
	fo := follow(followIn{
		s: s, now: now, wait: wait, sync: syncPools(s.Pools), gateways: followGateways(s.Gateways, ipOf), stopping: stoppingIP,
		usable:   func(ip netip.Addr) bool { k, encrypted := wg[ip]; return !encrypted || k != "" },
		ghostMax: ghostMax, ghostMaxAge: ghostAge,
	})
	d.Follows, d.Expired, d.FollowNext, d.Evicted = fo.follows, fo.expired, fo.next, fo.evicted
	live := len(all)
	all = append(all, fo.ghosts...)
	// An armed mark carries a lost gateway's flows: never new ones, even
	// while a gateway at that node address is ready again but does not
	// hold the address yet.
	for pool, gws := range byPool {
		for i := range gws {
			if fo.follows[gws[i].ip].Armed {
				byPool[pool][i].ready = false
			}
		}
	}
	poolOf := map[netip.Addr]string{}
	for pool, gws := range byPool {
		for _, g := range gws {
			poolOf[g.ip] = pool
		}
	}
	gateways, full := marks.Assign(all)
	// Live gateways, holders among them, always win over ghosts: while one
	// has no mark and ghosts hold marks, the oldest ghost is let go (its
	// flows flushed, its mark freed). A full mask must not leave a pool
	// with no marked gateway, whose traffic would then leave unsteered
	// from the node's own address. A ghost that lost its mark goes too.
	for {
		ghostFull := slices.IndexFunc(full, func(ip netip.Addr) bool { return slices.Contains(all[live:], ip) })
		liveFull := slices.ContainsFunc(full, func(ip netip.Addr) bool { return slices.Contains(all[:live], ip) })
		var evict netip.Addr
		switch {
		case ghostFull >= 0:
			evict = full[ghostFull]
		case liveFull && len(all) > live:
			evict = all[live] // ghosts are oldest first
		default:
		}
		if !evict.IsValid() {
			break
		}
		all = slices.DeleteFunc(all, func(ip netip.Addr) bool { return ip == evict })
		fo.ghosts = slices.DeleteFunc(fo.ghosts, func(ip netip.Addr) bool { return ip == evict })
		delete(d.Follows, evict)
		d.Expired = append(d.Expired, evict)
		if d.Evicted == nil {
			d.Evicted = map[netip.Addr]string{}
		}
		d.Evicted[evict] = EvictedMaskFull
		gateways, full = marks.Assign(all)
	}
	for _, ip := range full {
		problems = append(problems, fmt.Sprintf("gateway %s has no free packet mark; widen --mark-mask", ip))
	}
	d.Gateways = gateways
	markOf := map[netip.Addr]uint32{}
	for m, ip := range gateways {
		markOf[ip] = m
		if k, ok := wg[ip]; ok {
			if d.WireGuard == nil {
				d.WireGuard = map[uint32]string{}
			}
			d.WireGuard[m] = k
		}
		// Flushed: a gateway down for its pool's flush delay whose flows do
		// not wait, and one whose wait ended this pass.
		f := fo.follows[ip]
		switch {
		case f.Armed:
		case slices.Contains(fo.expired, ip):
			d.Failed = append(d.Failed, m)
		case s.Down[ip]:
			left := flushLeft(s, poolOf[ip], ip, now)
			if left <= 0 {
				d.Failed = append(d.Failed, m)
			} else if d.FlushNext == 0 || left < d.FlushNext {
				d.FlushNext = left
			}
		}
	}
	slices.Sort(d.Failed)
	for ip, f := range fo.follows {
		m, ok := markOf[ip]
		if !f.Armed || !ok {
			continue
		}
		h, ok := markOf[f.Holder]
		switch {
		case ok && f.Holder.IsValid() && f.Holder != ip:
			if d.Redirects == nil {
				d.Redirects = map[uint32]uint32{}
			}
			d.Redirects[m] = h
		case f.Holder.IsValid():
			// A holder this node has no mark for (the mask is full) is no
			// holder: the wait goes on from when it began (follow found
			// the holder again, and restarted it), and ends at the next
			// pass, the mark still a blackhole meanwhile: let go now, it
			// would route as an unarmed mark for this pass.
			f.Holder, f.Since = netip.Addr{}, now
			if prev := s.Follows[ip]; prev.Armed && !prev.Holder.IsValid() && !prev.Since.IsZero() {
				f.Since = prev.Since
			}
			left := f.Since.Add(wait).Sub(now)
			if left <= 0 {
				f.Expire, left = true, time.Millisecond
			}
			d.Follows[ip] = f
			if d.FollowNext == 0 || left < d.FollowNext {
				d.FollowNext = left
			}
		}
		d.Armed = append(d.Armed, m)
		if slices.Contains(fo.ghosts, ip) {
			d.Ghosts = append(d.Ghosts, m)
		}
	}
	slices.Sort(d.Failed)
	slices.SortFunc(d.Expired, netip.Addr.Compare)
	slices.Sort(d.Armed)
	slices.Sort(d.Ghosts)
	myZone := zoneOf[s.Node.Name]
	for pool, gws := range byPool {
		local, anyZone := map[netip.Addr]uint32{}, map[netip.Addr]uint32{}
		for _, g := range gws {
			m, ok := markOf[g.ip]
			if !g.ready || !ok {
				continue
			}
			anyZone[g.ip] = m
			if g.zone == myZone {
				local[g.ip] = m
			}
		}
		switch {
		case len(local) > 0:
			d.Rings[pool] = Ring(local, d.NodeIP)
		case len(anyZone) > 0:
			d.Rings[pool] = Ring(anyZone, d.NodeIP)
			d.CrossZone = append(d.CrossZone, pool)
		}
	}
	slices.Sort(d.CrossZone)

	d.Steers, problems = steers(s, problems)
	return d, problems
}

// flushLeft is how long until the flows of gateway ip, of pool, which this
// node's probes see as down, are flushed: its pool's flush delay
// (v1.Probe.FlushAfter) from when it went down. Until then they keep their
// route to it, so a short pause ends none of them, while new flows already
// leave it. The flows of a gateway whose time down is unknown go at once.
func flushLeft(s *Snapshot, pool string, ip netip.Addr, now time.Time) time.Duration {
	since, ok := s.DownSince[ip]
	if !ok || since.IsZero() {
		return 0
	}
	after := v1.DefaultFlushAfter
	for i := range s.Pools {
		if s.Pools[i].Name == pool {
			after = s.Pools[i].Spec.Probe.FlushAfter()
		}
	}
	return since.Add(after).Sub(now)
}

func steers(s *Snapshot, problems []string) ([]Steer, []string) {
	nsLabels := map[string]labels.Set{}
	for i := range s.Namespaces {
		nsLabels[s.Namespaces[i].Name] = s.Namespaces[i].Labels
	}
	var pods []*corev1.Pod
	for i := range s.Pods {
		p := &s.Pods[i]
		if p.Spec.HostNetwork || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		pods = append(pods, p)
	}

	pools := map[string]*v1.EgressPool{}
	for i := range s.Pools {
		pools[s.Pools[i].Name] = &s.Pools[i]
	}

	var out []Steer
	for i := range s.Policies {
		pol := &s.Policies[i]
		// A pool may name the namespaces whose policies it takes: one from
		// any other steers nothing, and its pods leave by the default
		// route, as the controller's Accepted condition says. A pool not
		// here (deleted, or not yet seen) has no gateways to steer to.
		if pool, ok := pools[pol.Spec.PoolName]; ok {
			allowed, err := pool.Spec.AllowsNamespace(nsLabels[pol.Namespace])
			if err != nil {
				problems = append(problems, fmt.Sprintf("EgressPool %s: %v", pool.Name, err))
			}
			if !allowed {
				continue
			}
		}
		sel, err := selector(pol.Spec.PodSelector, true)
		if err != nil {
			problems = append(problems, fmt.Sprintf("EgressPolicy %s/%s: %v", pol.Namespace, pol.Name, err))
			continue
		}
		st := Steer{Name: "ns/" + pol.Namespace + "/" + pol.Name, Pool: pol.Spec.PoolName, Excluded: prefixes(pol.Spec.ExcludedCIDRs)}
		for _, p := range pods {
			if p.Namespace != pol.Namespace || !sel.Matches(labels.Set(p.Labels)) {
				continue
			}
			if len(pol.Spec.ServiceAccountNames) > 0 && !slices.Contains(pol.Spec.ServiceAccountNames, p.Spec.ServiceAccountName) {
				continue
			}
			st.addPod(p)
		}
		out = append(out, st)
	}
	for i := range s.ClusterPolicies {
		pol := &s.ClusterPolicies[i]
		st := Steer{Name: "cluster/" + pol.Name, Pool: pol.Spec.PoolName, Node: pol.Spec.NodeTraffic, Excluded: prefixes(pol.Spec.ExcludedCIDRs)}
		if pol.Spec.NamespaceSelector != nil {
			nsSel, err := selector(pol.Spec.NamespaceSelector, true)
			if err == nil {
				var podSel labels.Selector
				podSel, err = selector(pol.Spec.PodSelector, true)
				for _, p := range pods {
					if err == nil && nsSel.Matches(nsLabels[p.Namespace]) && podSel.Matches(labels.Set(p.Labels)) {
						st.addPod(p)
					}
				}
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("ClusterEgressPolicy %s: %v", pol.Name, err))
				continue
			}
		}
		out = append(out, st)
	}
	for i := range out {
		for _, src := range []*[]netip.Addr{&out[i].Sources, &out[i].Sources6} {
			slices.SortFunc(*src, func(a, b netip.Addr) int { return a.Compare(b) })
			*src = slices.Compact(*src)
		}
	}
	slices.SortFunc(out, func(a, b Steer) int { return strings.Compare(a.Name, b.Name) })
	return out, problems
}

// selector converts a label selector; nil selects everything when
// nilMatchesAll is set.
func selector(ls *metav1.LabelSelector, nilMatchesAll bool) (labels.Selector, error) {
	if ls == nil {
		if nilMatchesAll {
			return labels.Everything(), nil
		}
		return labels.Nothing(), nil
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return nil, fmt.Errorf("invalid selector: %w", err)
	}
	return sel, nil
}

func gatewayRole(p *corev1.Pod) (*GatewayRole, error) {
	raw := p.Annotations[v1.AnnotationGateway]
	if raw == "" || p.Labels[v1.LabelGateway] != "true" {
		return nil, nil
	}
	var g v1.Gateway
	if err := json.Unmarshal([]byte(raw), &g); err != nil {
		return nil, fmt.Errorf("gateway annotation is not valid JSON: %w", err)
	}
	priv, err1 := netip.ParseAddr(g.PrivateIP)
	subnet, err2 := netip.ParsePrefix(g.SubnetCIDR)
	pub, err3 := netip.ParseAddr(g.PublicIP)
	if err1 != nil || err2 != nil || err3 != nil || !priv.Is4() || !subnet.Contains(priv) || subnet.Bits() > 30 {
		return nil, fmt.Errorf("gateway assignment for %s is incomplete or inconsistent: private %q, subnet %q, public %q", g.SlotID, g.PrivateIP, g.SubnetCIDR, g.PublicIP)
	}
	var routed []netip.Prefix
	for i, list := range [][]string{g.RoutedSources, g.RoutedSources6} {
		for _, s := range list {
			r, err := netip.ParsePrefix(s)
			if err != nil || r.Addr().Is6() != (i == 1) || r.Addr().Zone() != "" || r.Addr().Is4In6() {
				return nil, fmt.Errorf("gateway assignment for %s has an invalid routed source %q", g.SlotID, s)
			}
			routed = append(routed, r.Masked())
		}
	}
	var router6 netip.Addr
	if g.Router6 != "" {
		r, err := netip.ParseAddr(g.Router6)
		if err != nil || !r.Is6() || r.Is4In6() || r.Zone() != "" || (!r.IsLinkLocalUnicast() && !r.IsGlobalUnicast()) {
			return nil, fmt.Errorf("gateway assignment for %s has an invalid IPv6 router %q", g.SlotID, g.Router6)
		}
		router6 = r
	}
	lb, err := loadBalancer(g, priv, subnet)
	if err != nil {
		return nil, err
	}
	egress, held, err := egressAddrs(g, priv, subnet)
	if err != nil {
		return nil, err
	}
	if lb != nil {
		for _, t := range lb.Targets {
			if t == egress || slices.Contains(held, t) {
				return nil, fmt.Errorf("gateway assignment for %s has %s as both a load balancer target and an egress address", g.SlotID, t)
			}
		}
	}
	sync, err := stateSync(g, subnet)
	if err != nil {
		return nil, err
	}
	// Every supported cloud puts the subnet router at the first host
	// address.
	router := subnet.Masked().Addr().Next()
	return &GatewayRole{
		Pool: g.Pool, SlotID: g.SlotID, MAC: strings.ToLower(g.MAC), Address: netip.PrefixFrom(priv, subnet.Bits()),
		Router: router, Router6: router6, Public: pub, Routed: routed, Draining: p.Annotations[v1.AnnotationDrainStarted] != "",
		WireGuard: g.Tunnel == v1.TunnelWireGuard, LoadBalancer: lb, Egress: egress, Held: held, StateSync: sync,
	}, nil
}

// stateSync reads the assignment's state sync peers. A peer's egress
// addresses are of the same subnet, as every gateway of a zone's pool
// shares the slot subnet: one outside it is refused with the role, since a
// peer could otherwise be trusted with an address it can never hold.
func stateSync(g v1.Gateway, subnet netip.Prefix) (*StateSync, error) {
	in := g.StateSync
	if in == nil {
		return nil, nil
	}
	out := &StateSync{Peers: map[string]SyncPeer{}}
	for _, p := range in.Peers {
		addr, err := netip.ParseAddr(p.Address)
		if err != nil || !addr.Is4() || p.Node == "" {
			return nil, fmt.Errorf("gateway assignment for %s has an invalid state sync peer %q at %q", g.SlotID, p.Node, p.Address)
		}
		if _, dup := out.Peers[p.Node]; dup {
			return nil, fmt.Errorf("gateway assignment for %s names state sync peer %q twice", g.SlotID, p.Node)
		}
		peer := SyncPeer{Addr: addr}
		for _, s := range p.EgressIPs {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() || !subnet.Contains(a) {
				return nil, fmt.Errorf("gateway assignment for %s gives state sync peer %q an invalid egress address %q", g.SlotID, p.Node, s)
			}
			if !slices.Contains(peer.Egress, a) {
				peer.Egress = append(peer.Egress, a)
			}
		}
		slices.SortFunc(peer.Egress, netip.Addr.Compare)
		out.Peers[p.Node] = peer
	}
	return out, nil
}

// slotMACs are the hardware addresses of every slot the pools list, sorted
// and once each; one that does not parse is left out.
func slotMACs(pools []v1.EgressPool) []net.HardwareAddr {
	var out []net.HardwareAddr
	for i := range pools {
		for _, st := range pools[i].Status.Slots {
			mac, err := net.ParseMAC(st.MAC)
			if err != nil || len(mac) != 6 || slices.ContainsFunc(out, func(m net.HardwareAddr) bool { return bytes.Equal(m, mac) }) {
				continue
			}
			out = append(out, mac)
		}
	}
	slices.SortFunc(out, func(a, b net.HardwareAddr) int { return bytes.Compare(a, b) })
	return out
}

// egressAddrs reads the assignment's egress addresses: each must be another
// IPv4 address of the slot's subnet, as a secondary address of its
// interface is.
func egressAddrs(g v1.Gateway, priv netip.Addr, subnet netip.Prefix) (netip.Addr, []netip.Addr, error) {
	parse := func(s string) (netip.Addr, error) {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !subnet.Contains(a) || a == priv || a == subnet.Masked().Addr() || a == subnet.Masked().Addr().Next() {
			return netip.Addr{}, fmt.Errorf("gateway assignment for %s has an invalid egress address %q: it must be another IPv4 address in the slot's subnet %s", g.SlotID, s, subnet)
		}
		return a, nil
	}
	var own netip.Addr
	if g.EgressIP != "" {
		a, err := parse(g.EgressIP)
		if err != nil {
			return netip.Addr{}, nil, err
		}
		own = a
	}
	var held []netip.Addr
	for _, s := range g.EgressIPs {
		a, err := parse(s)
		if err != nil {
			return netip.Addr{}, nil, err
		}
		if !slices.Contains(held, a) {
			held = append(held, a)
		}
	}
	slices.SortFunc(held, netip.Addr.Compare)
	return own, held, nil
}

// minSourceBits is the widest load balancer source prefix taken: the widest
// an AWS VPC's own block can be. It stops only a prefix wider than any VPC;
// keeping GENEVE to the load balancer's addresses rests on the controller
// sending its subnets.
const minSourceBits = 16

// loadBalancer reads the assignment's Gateway Load Balancer settings. A
// target outside the slot's subnet could not be an address of the slot
// interface, and a source the agent cannot read would be dropped from the
// allowed set silently: either refuses the role, like a bad routed source.
func loadBalancer(g v1.Gateway, priv netip.Addr, subnet netip.Prefix) (*LoadBalancer, error) {
	in := g.LoadBalancer
	if in == nil {
		return nil, nil
	}
	lb := &LoadBalancer{HealthPort: DefaultHealthCheckPort}
	if in.HealthCheckPort != 0 {
		if in.HealthCheckPort < 1 || in.HealthCheckPort > 65535 {
			return nil, fmt.Errorf("gateway assignment for %s has an invalid health check port %d", g.SlotID, in.HealthCheckPort)
		}
		lb.HealthPort = uint16(in.HealthCheckPort)
	}
	for _, s := range in.TargetIPs {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !subnet.Contains(a) || a == priv || a == subnet.Masked().Addr().Next() {
			return nil, fmt.Errorf("gateway assignment for %s has an invalid load balancer target %q: it must be another IPv4 address in the slot's subnet %s", g.SlotID, s, subnet)
		}
		if !slices.Contains(lb.Targets, a) {
			lb.Targets = append(lb.Targets, a)
		}
	}
	slices.SortFunc(lb.Targets, netip.Addr.Compare)
	for _, s := range in.Sources {
		// A bare address is one host.
		p, err := netip.ParsePrefix(s)
		if a, aerr := netip.ParseAddr(s); aerr == nil {
			p, err = a.Prefix(a.BitLen())
		}
		// The load balancer's subnets: a prefix wider than any VPC's block
		// is not one of them.
		if err != nil || !p.Addr().Is4() || p.Bits() < minSourceBits {
			return nil, fmt.Errorf("gateway assignment for %s has an invalid load balancer source %q: it must be an IPv4 address or a prefix of /%d or longer", g.SlotID, s, minSourceBits)
		}
		lb.Sources = append(lb.Sources, p.Masked())
	}
	return lb, nil
}

// ValidWireGuardKey reports whether key is a base64 Curve25519 public key,
// as wg(8) prints it.
func ValidWireGuardKey(key string) bool {
	b, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(b) == 32
}

// shutdownMessage is what the kubelet's graceful node shutdown puts in the
// Ready condition as soon as the machine starts to shut down.
const shutdownMessage = "node is shutting down"

// ShuttingDown reports whether the kubelet says n is shutting down. When an
// instance is terminated, the cloud may stop its secondary interfaces at
// once while the machine still answers probes over its primary one for the
// rest of the shutdown, so a gateway there must take no new flows from the
// moment its kubelet notices, not from the moment its probes stop.
func ShuttingDown(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status != corev1.ConditionTrue && strings.Contains(c.Message, shutdownMessage)
		}
	}
	return false
}

// podReady reports p's Ready condition.
func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// Finished reports whether p's containers have all stopped for good (Failed
// or Succeeded): what such a pod publishes no longer describes its node, as
// for one left over from another release.
func Finished(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodFailed || p.Status.Phase == corev1.PodSucceeded
}

// NodeAddrs maps every node to its IPv4 address: its IPv4 InternalIP, or,
// on an IPv6 cluster, the address its agent publishes, or, while its agent
// pod is replaced, the one it published last (remembered), unless a live
// agent publishes that address for another node. A node with none
// is left out, so it takes part in nothing. So is a published address
// another node already has: an InternalIP wins over a published address,
// and two published addresses that collide are both left out, so one node
// can never take another's place in the tunnel.
func NodeAddrs(nodes []corev1.Node, agents []corev1.Pod, remembered map[string]netip.Addr) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	owner := map[netip.Addr]string{}
	for i := range nodes {
		if ip, ok := NodeIP(&nodes[i]); ok {
			out[nodes[i].Name] = ip
			owner[ip] = nodes[i].Name
		}
	}
	claims := map[netip.Addr][]string{}
	for i := range agents {
		p := &agents[i]
		if _, ok := out[p.Spec.NodeName]; ok || p.Spec.NodeName == "" || p.DeletionTimestamp != nil {
			continue
		}
		if ip, ok := PublishedIPv4(p); ok {
			claims[ip] = append(claims[ip], p.Spec.NodeName)
		}
	}
	claimed := map[string]bool{}
	for _, names := range claims {
		for _, n := range names {
			claimed[n] = true
		}
	}
	// A remembered address only fills a gap: one a live agent publishes
	// belongs to that agent's node, whose address it may be by now.
	live := map[netip.Addr]bool{}
	for ip := range claims {
		live[ip] = true
	}
	for name, ip := range remembered {
		if _, ok := out[name]; !ok && !claimed[name] && !live[ip] && ip.Is4() {
			claims[ip] = append(claims[ip], name)
		}
	}
	for ip, names := range claims {
		if _, taken := owner[ip]; taken || len(slices.Compact(slices.Sorted(slices.Values(names)))) > 1 {
			continue
		}
		out[names[0]] = ip
	}
	// Only nodes that exist count: an agent pod can outlive its node.
	exists := map[string]bool{}
	for i := range nodes {
		exists[nodes[i].Name] = true
	}
	for name := range out {
		if !exists[name] {
			delete(out, name)
		}
	}
	return out
}

// ipv4Claimant names another node that has or publishes this node's own
// IPv4 address, s.NodeIPv4, or returns "".
func ipv4Claimant(s *Snapshot, ipOf map[string]netip.Addr) string {
	if !s.NodeIPv4.Is4() {
		return ""
	}
	exists := map[string]bool{}
	for i := range s.Nodes {
		exists[s.Nodes[i].Name] = true
	}
	var others []string
	for name, ip := range ipOf {
		if ip == s.NodeIPv4 && name != s.Node.Name {
			others = append(others, name)
		}
	}
	for i := range s.Agents {
		p := &s.Agents[i]
		if p.Spec.NodeName == s.Node.Name || p.DeletionTimestamp != nil || !exists[p.Spec.NodeName] {
			continue
		}
		if ip, ok := PublishedIPv4(p); ok && ip == s.NodeIPv4 {
			others = append(others, p.Spec.NodeName)
		}
	}
	if len(others) == 0 {
		return ""
	}
	slices.Sort(others)
	return others[0]
}

// PublishedIPv4 is the node IPv4 address an agent pod publishes, if valid.
func PublishedIPv4(p *corev1.Pod) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(v1.NodeIPv4(p))
	return ip, err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

// nat64Prefixes reads the NAT64 prefix of every pool that translates.
func nat64Prefixes(pools []v1.EgressPool, problems []string) (map[string]netip.Prefix, []string) {
	var out map[string]netip.Prefix
	for i := range pools {
		raw := pools[i].Spec.NAT64Prefix()
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p.Masked() != p || !p.Addr().IsGlobalUnicast() {
			problems = append(problems, fmt.Sprintf("EgressPool %s: NAT64 prefix %q is not a global unicast IPv6 /96 network", pools[i].Name, raw))
			continue
		}
		if out == nil {
			out = map[string]netip.Prefix{}
		}
		out[pools[i].Name] = p
	}
	return out, problems
}

// NodeIP is the node's IPv4 InternalIP.
func NodeIP(n *corev1.Node) (netip.Addr, bool) {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		if ip, err := netip.ParseAddr(a.Address); err == nil && ip.Is4() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// addPod adds a selected pod's addresses, IPv4 and IPv6.
func (st *Steer) addPod(p *corev1.Pod) {
	for _, a := range p.Status.PodIPs {
		ip, err := netip.ParseAddr(a.IP)
		switch {
		case err != nil:
		case ip.Is4():
			st.Sources = append(st.Sources, ip)
		case ip.Is6() && !ip.Is4In6() && ip.Zone() == "":
			st.Sources6 = append(st.Sources6, ip)
		}
	}
}

func prefixes(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}
