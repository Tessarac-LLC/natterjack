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

package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"
	corev1 "k8s.io/api/core/v1"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

// DefaultStateSyncPort is the TCP port gateways sync connection state on.
const DefaultStateSyncPort = 6087

// FlowSource is what a gateway reads its own flows from: statesync.Source
// on Linux. A seam for tests.
type FlowSource interface {
	statesync.Snapshotter
	Run(ctx context.Context, sink statesync.Sink) error
	SetEgress(addrs []netip.Addr)
}

// FlowCommitter writes a taken-over address's cached flows to conntrack:
// statesync.Committer on Linux. A seam for tests.
type FlowCommitter interface {
	Commit(egress netip.Addr, policy statesync.Policy) (statesync.CommitResult, error)
}

// Syncer runs a gateway's connection-state sync (design 2026-12-12,
// section 2): it streams the gateway's flows to its peers, keeps theirs in
// a cache, and on a takeover commits a dead peer's flows before the
// gateway serves its egress address. It holds the node's sync key, whose
// certificate the controller signs.
type Syncer struct {
	// Port is the TCP port every gateway listens on for its peers.
	Port uint16
	// Config is the node's data path configuration: the gateway
	// namespace, the mark bits, NAT64 addresses and conntrack timeouts.
	Config dataplane.Config
	// Node is this node's name, the only name its certificate carries.
	Node string
	Log  logr.Logger
	// Listen, NewSource and NewCommitter default to the real ones; tests
	// replace them.
	Listen       func(ctx context.Context, addr string) (net.Listener, error)
	NewSource    func(ns netns.NsHandle, cfg statesync.SourceConfig) FlowSource
	NewCommitter func(ns netns.NsHandle, cache *statesync.Cache, log logr.Logger) FlowCommitter
	// Server tunes the receiving side (zero values take the defaults).
	Server statesync.ServerConfig
	// PeerAddr is where a peer listens: its address and Port by default.
	PeerAddr func(node string, peer agent.SyncPeer) string
	// Wait bounds how long a gateway waits for the peer holding its own
	// egress address to resync to it before saying it is ready for the
	// address anyway (ReadyFor): a holder whose sync is broken must not
	// keep the slot from coming home for ever. The flows the holder carries
	// for the address then end. Zero or less is DefaultStateSyncWait:
	// waiting for ever is not offered.
	Wait time.Duration

	key   *ecdsa.PrivateKey
	csr   string
	cert  atomic.Pointer[tls.Certificate]
	roots atomic.Pointer[x509.CertPool]
	// creds is the annotation pair last applied, so an unchanged one is not
	// parsed again.
	creds string

	mu  sync.Mutex
	run *syncRun
}

// NewSyncer makes the node's sync key and certificate request.
func NewSyncer(node string, port uint16, cfg dataplane.Config, log logr.Logger) (*Syncer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate the state sync key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: node}, DNSNames: []string{node}}, key)
	if err != nil {
		return nil, fmt.Errorf("make the state sync certificate request: %w", err)
	}
	return &Syncer{Port: port, Config: cfg, Node: node, Log: log, key: key, csr: base64.StdEncoding.EncodeToString(der)}, nil
}

// CSR is the certificate request this agent publishes, base64 DER.
func (s *Syncer) CSR() string { return s.csr }

// SetCredentials takes the certificate and CA bundle the controller wrote
// on the agent's pod. A certificate that is not for this node's key, names
// anything but this node, or does not chain to the bundle is refused, and
// the ones held before stay.
func (s *Syncer) SetCredentials(certB64, caPEM string) error {
	if certB64+"\x00"+caPEM == s.creds {
		return nil
	}
	if certB64 == "" || caPEM == "" {
		return errors.New("the controller has not signed this node's state sync certificate yet")
	}
	der, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return fmt.Errorf("state sync certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("state sync certificate: %w", err)
	}
	if !s.key.PublicKey.Equal(leaf.PublicKey) {
		return errors.New("the state sync certificate is not for this agent's key (an older request's)")
	}
	if node, err := statesync.PeerNode(leaf); err != nil || node != s.Node {
		return fmt.Errorf("the state sync certificate names %q, not this node %q", node, s.Node)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("the state sync CA bundle holds no certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}); err != nil {
		return fmt.Errorf("the state sync certificate does not chain to the CA bundle: %w", err)
	}
	s.cert.Store(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.key, Leaf: leaf})
	s.roots.Store(pool)
	s.creds = certB64 + "\x00" + caPEM
	return nil
}

func (s *Syncer) credentials() statesync.Credentials {
	return statesync.Credentials{
		Certificate: func() (*tls.Certificate, error) {
			if c := s.cert.Load(); c != nil {
				return c, nil
			}
			return nil, errors.New("no state sync certificate yet")
		},
		Roots: func() *x509.CertPool {
			if r := s.roots.Load(); r != nil {
				return r
			}
			return x509.NewCertPool()
		},
	}
}

// syncRun is the sync of one gateway assignment: its listener, cache,
// server, replicator and source.
type syncRun struct {
	key       string
	started   time.Time
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	cache     *statesync.Cache
	server    *statesync.Server
	repl      *statesync.Replicator
	source    FlowSource
	committer FlowCommitter
	ns        netns.NsHandle
	policy    atomic.Pointer[statesync.Policy]

	mu sync.Mutex
	// grants are the egress addresses each peer holds, as the controller
	// last said; addrs the peers' addresses.
	grants map[string][]netip.Addr
	addrs  map[netip.Addr]bool
	// committed are the held addresses whose cached flows were written to
	// conntrack; an address that leaves and comes back is committed again.
	committed map[netip.Addr]bool
	// holderSince is when each peer address got its current holder.
	holderSince map[netip.Addr]time.Time
	// gaveUp holds the addresses ReadyFor stopped waiting for, so it
	// counts and logs each once.
	gaveUp map[netip.Addr]bool
}

// runKey is what a run is built for: a change restarts it, its cache lost.
func runKey(d *agent.Desired, port uint16) string {
	return fmt.Sprintf("%s|%s|%d|%s", d.Gateway.SlotID, d.NodeIP, port, d.Gateway.NAT64)
}

// Ensure starts the sync for d's gateway when its pool syncs, and stops it
// when it no longer does. It needs the gateway namespace, so it runs after
// the data path is applied. It reports why the sync is not running.
func (s *Syncer) Ensure(ctx context.Context, d *agent.Desired) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.Gateway == nil || d.Gateway.StateSync == nil {
		s.stopLocked()
		return nil
	}
	if !d.NodeIP.Is4() {
		s.stopLocked()
		return errors.New("state sync needs the node's IPv4 address to listen on")
	}
	key := runKey(d, s.Port)
	if s.run != nil && s.run.key == key {
		return nil
	}
	s.stopLocked()
	r, err := s.start(ctx, d, key)
	if err != nil {
		return err
	}
	s.run = r
	return nil
}

// Running reports whether the sync runs.
func (s *Syncer) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.run != nil
}

// Stop ends the sync.
func (s *Syncer) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *Syncer) stopLocked() {
	if s.run == nil {
		return
	}
	s.run.cancel()
	s.run.wg.Wait()
	if s.run.ns.IsOpen() {
		_ = s.run.ns.Close()
	}
	s.run = nil
}

func (s *Syncer) start(ctx context.Context, d *agent.Desired, key string) (*syncRun, error) {
	cfg := s.Config
	var xlat6 netip.Addr
	if d.Gateway.NAT64.IsValid() {
		xlat6 = cfg.Xlat6
	}
	timeouts := statesync.Timeouts{TCPEstablished: cfg.Conntrack.TCPEstablished, UDPStream: cfg.Conntrack.UDPStream, ICMP: cfg.Conntrack.ICMP}
	ns := netns.None()
	if runtime.GOOS == "linux" && (s.NewSource == nil || s.NewCommitter == nil) {
		h, err := netns.GetFromPath(dataplane.GatewayNSPath(cfg.StateDir))
		if err != nil {
			return nil, fmt.Errorf("open the gateway namespace for state sync: %w", err)
		}
		ns = h
	}
	r := &syncRun{key: key, ns: ns, started: time.Now(), grants: map[string][]netip.Addr{}, addrs: map[netip.Addr]bool{}, committed: map[netip.Addr]bool{}, holderSince: map[netip.Addr]time.Time{}, gaveUp: map[netip.Addr]bool{}}
	pol := syncPolicy(d, cfg)
	r.policy.Store(&pol)
	r.cache = statesync.NewCache(statesync.CacheConfig{Timeouts: timeouts, Xlat6: xlat6})
	sc := s.Server
	sc.Credentials, sc.Cache, sc.Log = s.credentials(), r.cache, s.Log.WithName("statesync-server")
	sc.Allow, sc.Policy, sc.PeerAddr = r.allow, r.currentPolicy, r.peerAddr
	server, err := statesync.NewServer(sc)
	if err != nil {
		return nil, fmt.Errorf("state sync server: %w", err)
	}
	r.server = server
	srcCfg := statesync.SourceConfig{NS: ns, Log: s.Log.WithName("statesync-source"), MarkMask: pol.MarkMask, Xlat6: xlat6}
	if s.NewSource != nil {
		r.source = s.NewSource(ns, srcCfg)
	} else {
		r.source = statesync.NewSource(srcCfg)
	}
	repl, err := statesync.NewReplicator(statesync.ReplicatorConfig{Credentials: s.credentials(), Source: r.source, Log: s.Log.WithName("statesync-replicator")})
	if err != nil {
		return nil, fmt.Errorf("state sync replicator: %w", err)
	}
	r.repl = repl
	if s.NewCommitter != nil {
		r.committer = s.NewCommitter(ns, r.cache, s.Log.WithName("statesync-commit"))
	} else {
		r.committer = statesync.NewCommitter(ns, r.cache, s.Log.WithName("statesync-commit"))
	}
	listen := s.Listen
	if listen == nil {
		listen = func(ctx context.Context, addr string) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, "tcp4", addr)
		}
	}
	addr := netip.AddrPortFrom(d.NodeIP, s.Port).String()
	ln, err := listen(ctx, addr)
	if err != nil {
		if ns.IsOpen() {
			_ = ns.Close()
		}
		return nil, fmt.Errorf("listen for state sync on %s: %w", addr, err)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r.cancel = cancel
	r.wg.Go(func() {
		if err := server.Serve(runCtx, ln); err != nil {
			s.Log.Error(err, "state sync server stopped")
		}
	})
	r.wg.Go(func() { _ = repl.Run(runCtx) })
	r.wg.Go(func() {
		// The source re-opens after an error, as a lost socket must not
		// end the sync for the rest of the assignment.
		for runCtx.Err() == nil {
			if err := r.source.Run(runCtx, repl); err != nil && runCtx.Err() == nil {
				s.Log.Error(err, "state sync source failed; restarting it")
				select {
				case <-runCtx.Done():
				case <-time.After(time.Second):
				}
			}
		}
	})
	s.Log.Info("state sync started", "listen", addr, "nat64", d.Gateway.NAT64.IsValid())
	return r, nil
}

func (r *syncRun) currentPolicy() statesync.Policy { return *r.policy.Load() }

// DefaultStateSyncWait is Syncer.Wait's default: three of a peer's resync
// intervals (a minute each).
const DefaultStateSyncWait = 3 * time.Minute

// ReadyFor reports whether this gateway may take egress over now: the peer
// holding it has resynced to it since its sync started, so its cache holds
// that peer's flows of the address. An address no peer holds, or a gateway
// that does not sync, is ready: there is nothing to wait for. A holder
// whose node is gone is no peer at all, so its address has no holder here.
// One whose node is not ready, or that agents see down, may still be up
// and resync: it is waited for, at most Wait. After Wait
// without that resync it is ready anyway, logged and counted: the flows
// the holder carries for the address then end.
func (s *Syncer) ReadyFor(egress netip.Addr) bool {
	s.mu.Lock()
	r := s.run
	s.mu.Unlock()
	if r == nil {
		return true
	}
	r.mu.Lock()
	holder := ""
	for node, addrs := range r.grants {
		if slices.Contains(addrs, egress) {
			holder = node
		}
	}
	// A resync counts only if it ended after this sync started and after
	// the holder took the address: one from before holds none of its flows
	// of it.
	since := r.started
	if t := r.holderSince[egress]; t.After(since) {
		since = t
	}
	if holder == "" || r.server.LastResync(holder).After(since) {
		r.mu.Unlock()
		return true
	}
	wait := s.Wait
	if wait <= 0 {
		wait = DefaultStateSyncWait
	}
	if time.Since(since) < wait {
		r.mu.Unlock()
		return false
	}
	first := !r.gaveUp[egress]
	r.gaveUp[egress] = true
	r.mu.Unlock()
	if first {
		stateSyncWaitsExpired.Inc()
		s.Log.Info("stopped waiting for the peer holding this gateway's egress address to sync its flows; the flows it carries for the address end when it comes home",
			"egress", egress.String(), "holder", holder, "waited", wait.String())
	}
	return true
}

// allow returns the egress addresses node may sync for: those the
// controller says it holds. A takeover commits before the grants change
// (Syncer.Takeover runs before Syncer.Update in a pass), so a dead peer's
// address is still granted to it while its flows are committed.
func (r *syncRun) allow(node string) []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.grants[node])
}

func (r *syncRun) peerAddr(a netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addrs[a.Unmap()]
}

// Update tells a running sync the gateway's peers, policy and egress
// addresses, after the data path is applied.
func (s *Syncer) Update(d *agent.Desired) {
	s.mu.Lock()
	r := s.run
	s.mu.Unlock()
	if r == nil || d.Gateway == nil || d.Gateway.StateSync == nil {
		return
	}
	pol := syncPolicy(d, s.Config)
	r.policy.Store(&pol)
	var peers []statesync.Peer
	grants := map[string][]netip.Addr{}
	addrs := map[netip.Addr]bool{}
	for _, node := range slices.Sorted(maps.Keys(d.Gateway.StateSync.Peers)) {
		p := d.Gateway.StateSync.Peers[node]
		if node == s.Node {
			continue
		}
		at := netip.AddrPortFrom(p.Addr, s.Port).String()
		if s.PeerAddr != nil {
			at = s.PeerAddr(node, p)
		}
		peers = append(peers, statesync.Peer{Node: node, Addr: at})
		grants[node] = slices.Clone(p.Egress)
		addrs[p.Addr] = true
	}
	r.mu.Lock()
	old := r.grants
	r.grants, r.addrs = grants, addrs
	// Taken after the new grants are in place, under the lock Allow takes:
	// a resync whose grants were read later (Server.LastResync) saw them.
	now := time.Now()
	for node, ips := range grants {
		for _, ip := range ips {
			if !slices.Contains(old[node], ip) {
				r.holderSince[ip] = now
			}
		}
	}
	for a := range r.committed {
		if !slices.Contains(d.Gateway.Held, a) {
			delete(r.committed, a)
		}
	}
	r.mu.Unlock()
	r.repl.SetPeers(peers)
	r.source.SetEgress(d.Gateway.Held)
}

// syncPolicy is what this gateway accepts from its peers: the flows its own
// forward chain lets out (gatewayRuleset in the data path).
func syncPolicy(d *agent.Desired, cfg dataplane.Config) statesync.Policy {
	g := d.Gateway
	p := statesync.Policy{
		Private:  slices.Clone(d.Excluded),
		MarkMask: cfg.MarkMask | dataplane.RoutedMark,
		Timeouts: statesync.Timeouts{TCPEstablished: cfg.Conntrack.TCPEstablished, UDPStream: cfg.Conntrack.UDPStream, ICMP: cfg.Conntrack.ICMP},
	}
	for _, n := range d.Nodes {
		p.Sources = append(p.Sources, netip.PrefixFrom(n, 32))
	}
	p.Sources = append(p.Sources, g.Routed...)
	if g.NAT64.IsValid() {
		p.NAT64, p.Xlat4, p.Xlat6 = g.NAT64, cfg.Xlat4, cfg.Xlat6
		for _, n := range d.Nodes {
			p.Sources = append(p.Sources, netip.PrefixFrom(cfg.NodeAddr6(n), 128))
		}
	}
	return p
}

// syncCredentials gives the syncer the certificate and CA bundle the
// controller wrote on this pod.
func (a *Agent) syncCredentials(self *corev1.Pod, d *agent.Desired) {
	if a.StateSync == nil || self == nil || d.Gateway == nil || d.Gateway.StateSync == nil {
		return
	}
	if err := a.StateSync.SetCredentials(self.Annotations[v1.AnnotationStateSyncCert], self.Annotations[v1.AnnotationStateSyncCA]); err != nil {
		a.logOnce("credentials", err.Error(), func() { a.Log.Info("state sync waits for its certificate", "reason", err.Error()) })
	}
}

// syncState runs the gateway's state sync once its data path is applied,
// and publishes the certificate request the controller signs.
func (a *Agent) syncState(ctx context.Context, self *corev1.Pod, d *agent.Desired, st dataplane.Status) {
	if a.StateSync == nil {
		return
	}
	if d.Gateway == nil || d.Gateway.StateSync == nil || !st.Serving {
		a.StateSync.Stop()
		// Not syncing, and not meant to: the gauge is 1 only while it does.
		stateSyncRunning.Set(0)
		return
	}
	a.setCondition(ctx, self, v1.ConditionStateSyncCSR, true, corev1.ConditionTrue, "Published", a.StateSync.CSR())
	if err := a.StateSync.Ensure(ctx, d); err != nil {
		stateSyncRunning.Set(0)
		a.logOnce("ensure", err.Error(), func() { a.Log.Error(err, "state sync is not running") })
		return
	}
	stateSyncRunning.Set(1)
	// A sync that just started has nothing cached: this marks what the
	// gateway holds as committed, so only later takeovers commit.
	a.recordTakeovers(ctx, self, a.StateSync.Takeover(d))
	a.StateSync.Update(d)
}

// stopSyncBeforeTeardown stops the sync before an apply that leaves this
// node no state sync role: the apply tears the gateway namespace down, and
// a sync still running would stream the destroy of every flow there to its
// peers, which drop them from the cache a takeover commits from. A gateway
// whose node goes not ready while its agent still runs (an instance
// shutting down) is unassigned in the very pass that gives its address to
// a peer; the kind run modeled on EKS saw that peer commit the address's
// NAT44 legs but not their NAT66 legs, and a steered NAT64 connection
// reset.
func (a *Agent) stopSyncBeforeTeardown(d *agent.Desired) {
	if a.StateSync != nil && (d.Gateway == nil || d.Gateway.StateSync == nil) {
		a.StateSync.Stop()
		// The apply may fail and return before syncState says so.
		stateSyncRunning.Set(0)
	}
}

// logOnce runs log when what differs from the last one logged for key.
func (a *Agent) logOnce(key, what string, log func()) {
	a.mu.Lock()
	if a.logged == nil {
		a.logged = map[string]string{}
	}
	same := a.logged[key] == what
	a.logged[key] = what
	a.mu.Unlock()
	if !same {
		log()
	}
}
