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

// Command agent runs on every Linux node. It steers selected traffic to
// gateways and, on a node the controller assigned a slot, serves as one. It
// holds no cloud credentials.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/daemon"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
	"github.com/Tessarac-LLC/natterjack/internal/version"
)

// inheritFor bounds how long a new agent serves its predecessor's slot
// without an assignment of its own. The controller holds the slot for a
// restarting agent for a minute and assigns it as soon as the pod is up.
const inheritFor = 2 * time.Minute

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "natterjack agent:", err)
		os.Exit(1)
	}
}

func run() error {
	def := dataplane.DefaultConfig()
	var (
		nodeName           = flag.String("node-name", os.Getenv("NODE_NAME"), "name of this node")
		namespace          = flag.String("namespace", os.Getenv("POD_NAMESPACE"), "namespace of the agent pods")
		podName            = flag.String("pod-name", os.Getenv("POD_NAME"), "name of this agent's pod")
		agentSelector      = flag.String("agent-selector", "app.kubernetes.io/name=natterjack-agent,app.kubernetes.io/component=agent", "label selector of the agent pods")
		excluded           = flag.String("excluded-cidrs", "", "comma-separated destinations never steered, in addition to private, shared, link-local and reserved ranges: IPv4 CIDRs, and IPv6 CIDRs within NAT64 prefixes")
		markMask           = flag.String("mark-mask", fmt.Sprintf("%#08x", def.MarkMask), "packet mark bits the agent owns; one contiguous run of at least 4 bits")
		tableBase          = flag.Int("route-table-base", def.TableBase, "first policy routing table the agent owns")
		rulePriority       = flag.Int("rule-priority", def.RulePriority, "priority of the agent's policy routing rules")
		tunnelPort         = flag.Uint("tunnel-port", uint(def.TunnelPort), "GENEVE UDP port between nodes")
		nextTunnelPort     = flag.Uint("next-tunnel-port", uint(def.NextTunnelPort), "second GENEVE UDP port every node also receives on, for the staged move off 6081; 0 for none")
		sendNextTunnelPort = flag.Bool("send-next-tunnel-port", def.SendNextTunnelPort, "send the tunnel to a peer on --next-tunnel-port once the peer publishes it receives there; open that port between nodes first")
		wgPort             = flag.Uint("wireguard-port", uint(def.WireGuardPort), "UDP port gateways of encrypted pools take WireGuard on")
		nextWGPort         = flag.Uint("next-wireguard-port", uint(def.NextWireGuardPort), "second UDP port gateways of encrypted pools also take WireGuard on, for the staged move off 51871; 0 for none")
		probePort          = flag.Uint("probe-port", uint(def.ProbePort), "UDP port gateways answer probes on, inside their namespace")
		link               = flag.String("gateway-link", def.Link.String(), "link-local /30 between the host and gateway namespaces")
		stateDir           = flag.String("state-dir", def.StateDir, "directory that survives agent restarts and is emptied by a reboot (a tmpfs under /run)")
		mss                = flag.Uint("mss", uint(def.MSS), "TCP MSS ceiling for flows leaving a slot; NAT64 flows get 20 less")
		tunnelMTU          = flag.Int("tunnel-mtu", def.TunnelMTU, "MTU of the tunnel devices; 0 derives it from the node interface's MTU minus the tunnel's overhead")
		xlat6              = flag.String("nat64-translator-ipv6", def.Xlat6.String(), "address NAT64 flows are translated to inside a gateway namespace; never seen outside it")
		xlat4              = flag.String("nat64-translator-ipv4", def.Xlat4.String(), "IPv4 form of --nat64-translator-ipv6; never seen outside the gateway namespace")
		nodePrefix6        = flag.String("nat64-node-prefix", def.NodePrefix6.String(), "IPv6 /96 a node's NAT64 flows are translated into before the tunnel, its IPv4 address in the last 32 bits")
		ctTCP              = flag.Duration("conntrack-tcp-established-timeout", 0, "how long a gateway keeps an idle established TCP flow's translation; 0 uses the kernel's default")
		ctUDP              = flag.Duration("conntrack-udp-timeout", 0, "how long a gateway keeps a UDP flow's translation after one packet; 0 uses the kernel's default")
		ctUDPStream        = flag.Duration("conntrack-udp-stream-timeout", 0, "how long a gateway keeps an idle two-way UDP flow's translation; 0 uses the kernel's default")
		ctICMP             = flag.Duration("conntrack-icmp-timeout", 0, "how long a gateway keeps an ICMP echo's translation; 0 uses the kernel's default")
		mode               = flag.String("steering", string(def.Mode), "how pod traffic is steered: auto (eBPF when the CNI bypasses netfilter), nftables or ebpf")
		bpfDir             = flag.String("bpf-dir", def.BPFDir, "directory on the host's BPF filesystem for the eBPF fast path's pins")
		sysctlDir          = flag.String("sysctl-dir", def.SysctlDir, "where the kernel's network settings are written: /proc/sys, or, in an unprivileged container, a directory holding the host's /proc/sys/net at net")
		hostMounts         = flag.Bool("host-mounts", def.HostMounts, "the agent pins the gateway namespace and mounts the BPF filesystem itself (a privileged container with shared state and BPF directories); false leaves both to --prepare")
		prepare            = flag.Bool("prepare", false, "mount the BPF filesystem and pin the gateway namespace, then exit: the agent pod's privileged init container")
		syncPort           = flag.Uint("state-sync-port", daemon.DefaultStateSyncPort, "TCP port gateways of pools with stateSync exchange connection state on, over mutual TLS; 0 turns state sync off on this node")
		syncWait           = flag.Duration("state-sync-wait", daemon.DefaultStateSyncWait, "how long a gateway whose egress address is on a stand-in waits for the stand-in to sync it its flows before standing by anyway (without them); 0 or less is the default")
		steeredWait        = flag.Duration("steered-takeover-wait", agent.DefaultFollowWait, "how long the steered flows of a gateway of a pool with stateSync, lost without warning, wait for a gateway to take over its egress address before they are flushed (and end, as without state sync); 0 or less is the default")
		ghostMax           = flag.Int("steered-ghost-max", agent.DefaultGhostMax, "how many lost gateways a node keeps a mark for, for steered flows that still carry it once their pods are gone; beyond it the oldest are let go and their flows flushed; 0 or less is the default")
		ghostMaxAge        = flag.Duration("steered-ghost-max-age", agent.DefaultGhostMaxAge, "how long a node keeps a lost gateway's mark for steered flows that still carry it once its pod is gone; then they are flushed and end; 0 or less is the default")
		synRetryAfter      = flag.Duration("syn-retry-after", statesync.DefaultSynRetryAfter, "how long a gateway waits for the answer to a connection's SYN before forgetting the connection's translation, so the client's retry leaves on a new port (once per connection); 0 turns this off")
		selfTestURL        = flag.String("self-test-url", "https://checkip.amazonaws.com", "URL that answers with the caller's public IPv4 address")
		selfTestEvery      = flag.Duration("self-test-interval", 30*time.Second, "how often a gateway tests its slot")
		standbyTestAddr    = flag.String("standby-test-addr", "169.254.169.253:53", "TCP address in the VPC a gateway that holds no egress address connects to through its slot before it stands by (the Amazon DNS server by default)")
		resync             = flag.Duration("resync", 30*time.Second, "how often the data path is re-applied when nothing changes")
		metricsAddr        = flag.String("metrics-bind-address", ":9751", "HTTPS address for metrics, which require an authorized Kubernetes identity; 0 disables")
		probeAddr          = flag.String("health-probe-bind-address", ":9752", "address for liveness and readiness probes")
		showVersion        = flag.Bool("version", false, "print the release and exit")
	)
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	if *showVersion {
		fmt.Println(version.Version)
		return nil
	}
	ctrlmetrics.Registry.MustRegister(version.BuildInfo("agent"))
	ctrl.Log.Info("starting natterjack agent", "version", version.Version)
	log := ctrl.Log.WithName("agent")

	if *nodeName == "" || *namespace == "" || *podName == "" {
		return errors.New("--node-name, --namespace and --pod-name (or NODE_NAME, POD_NAMESPACE and POD_NAME) are required")
	}
	sel, err := labels.Parse(*agentSelector)
	if err != nil || sel.Empty() {
		return fmt.Errorf("--agent-selector %q must be a non-empty label selector", *agentSelector)
	}
	cfg := def
	mask, err := strconv.ParseUint(*markMask, 0, 32)
	if err != nil {
		return fmt.Errorf("--mark-mask %q: %w", *markMask, err)
	}
	if cfg.Link, err = netip.ParsePrefix(*link); err != nil {
		return fmt.Errorf("--gateway-link: %w", err)
	}
	if *tunnelPort > 65535 || *nextTunnelPort > 65535 || *wgPort > 65535 || *nextWGPort > 65535 || *probePort > 65535 || *mss > 65535 || *syncPort > 65535 {
		return errors.New("--tunnel-port, --next-tunnel-port, --wireguard-port, --next-wireguard-port, --probe-port, --state-sync-port and --mss must fit in 16 bits")
	}
	cfg.MarkMask, cfg.TableBase, cfg.RulePriority, cfg.StateDir = uint32(mask), *tableBase, *rulePriority, *stateDir
	cfg.TunnelPort, cfg.WireGuardPort, cfg.ProbePort, cfg.MSS = uint16(*tunnelPort), uint16(*wgPort), uint16(*probePort), uint16(*mss)
	cfg.NextTunnelPort, cfg.NextWireGuardPort = uint16(*nextTunnelPort), uint16(*nextWGPort)
	cfg.StateSyncPort = uint16(*syncPort)
	cfg.SendNextTunnelPort = *sendNextTunnelPort
	cfg.Mode, cfg.BPFDir, cfg.TunnelMTU = dataplane.Mode(*mode), *bpfDir, *tunnelMTU
	cfg.SysctlDir, cfg.HostMounts = *sysctlDir, *hostMounts
	if cfg.Xlat6, err = netip.ParseAddr(*xlat6); err != nil {
		return fmt.Errorf("--nat64-translator-ipv6: %w", err)
	}
	if cfg.Xlat4, err = netip.ParseAddr(*xlat4); err != nil {
		return fmt.Errorf("--nat64-translator-ipv4: %w", err)
	}
	if cfg.NodePrefix6, err = netip.ParsePrefix(*nodePrefix6); err != nil {
		return fmt.Errorf("--nat64-node-prefix: %w", err)
	}
	cfg.Conntrack = dataplane.ConntrackTimeouts{TCPEstablished: *ctTCP, UDP: *ctUDP, UDPStream: *ctUDPStream, ICMP: *ctICMP}
	exclude := append([]netip.Prefix(nil), agent.DefaultExcluded...)
	for _, s := range strings.Split(*excluded, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return fmt.Errorf("--excluded-cidrs: %q is not an IPv4 or IPv6 CIDR", s)
		}
		exclude = append(exclude, p.Masked())
	}
	if *selfTestEvery < time.Second || *resync < time.Second {
		return errors.New("--self-test-interval and --resync must be at least a second")
	}

	if *prepare {
		if err := dataplane.Prepare(cfg); err != nil {
			return fmt.Errorf("prepare the node: %w", err)
		}
		log.Info("node prepared", "gatewayNamespace", cfg.StateDir, "bpf", cfg.BPFDir)
		return nil
	}

	marks, err := agent.NewMarks(cfg.MarkMask)
	if err != nil {
		return err //nolint:wrapcheck // the message names the flag value
	}
	dp, err := dataplane.New(cfg, log.WithName("dataplane"))
	if err != nil {
		return fmt.Errorf("data path: %w", err)
	}
	// Flows established before a restart carry their gateway's mark; keep
	// every mark where it was.
	saved, err := dataplane.LoadMarks(cfg.StateDir)
	if err != nil {
		return err //nolint:wrapcheck // names the file
	}
	marks.Restore(saved)
	dp.SetMarks(saved)
	// Lost gateways whose steered flows wait for, or follow, their egress
	// address keep doing so across the restart.
	follows, err := dataplane.LoadFollows(cfg.StateDir)
	if err != nil {
		log.Error(err, "the remembered state sync gateways are lost; the steered flows of a lost gateway may end")
	}
	inherited, err := dataplane.LoadRole(cfg.StateDir)
	if err != nil {
		return err //nolint:wrapcheck // names the file
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return fmt.Errorf("register core types: %w", err)
	}
	if err := v1.AddToScheme(scheme); err != nil {
		return fmt.Errorf("register natterjack types: %w", err)
	}
	restCfg := ctrl.GetConfigOrDie()
	direct, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	daemonSet, err := ownDaemonSet(direct, *namespace, *podName)
	if err != nil {
		return err
	}
	byObject := map[client.Object]cache.ByObject{
		// Every agent caches only its own node's pods.
		&corev1.Pod{}: {Field: fields.OneTermEqualSelector("spec.nodeName", *nodeName)},
	}
	if daemonSet != "" {
		byObject[&appsv1.DaemonSet{}] = cache.ByObject{
			Namespaces: map[string]cache.Config{*namespace: {}},
			Field:      fields.OneTermEqualSelector("metadata.name", daemonSet),
		}
	}
	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme: scheme,
		Cache: cache.Options{
			ByObject:         byObject,
			DefaultTransform: cache.TransformStripManagedFields(),
		},
		Metrics: metricsserver.Options{
			BindAddress:    *metricsAddr,
			SecureServing:  true,
			FilterProvider: filters.WithAuthenticationAndAuthorization,
		},
		HealthProbeBindAddress: *probeAddr,
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	// Agent pods come from a second cache: a pod cache holds one selector
	// per namespace, and the first is taken by this node's pods. Gateways are
	// among them, and every agent publishes its node's WireGuard key on its
	// pod.
	agents, err := cache.New(restCfg, cache.Options{
		Scheme:            scheme,
		Mapper:            mgr.GetRESTMapper(),
		DefaultNamespaces: map[string]cache.Config{*namespace: {}},
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Pod{}: {Label: sel},
		},
		DefaultTransform: cache.TransformStripManagedFields(),
	})
	if err != nil {
		return fmt.Errorf("create agent pod cache: %w", err)
	}
	if err := mgr.Add(agents); err != nil {
		return fmt.Errorf("start agent pod cache: %w", err)
	}

	a := &daemon.Agent{
		Client:           mgr.GetClient(),
		Agents:           agents,
		AgentSelector:    sel,
		Dataplane:        dp,
		Marks:            marks,
		Prober:           agent.NewProber(dataplane.DialProbe, netip.AddrPortFrom(cfg.GatewayAddr(), cfg.ProbePort)),
		Node:             *nodeName,
		Namespace:        *namespace,
		Pod:              *podName,
		Excluded:         exclude,
		SelfTestURL:      *selfTestURL,
		SelfTestInterval: *selfTestEvery,
		SelfTest:         agent.SelfTest,
		StandbyTestAddr:  *standbyTestAddr,
		StandbyTest:      agent.StandbyTest,
		Resync:           *resync,
		Log:              log,
		StateDir:         cfg.StateDir,
		Inherited:        inherited,
		InheritUntil:     time.Now().Add(inheritFor),
		Follows:          follows,
		FollowWait:       *steeredWait,
		GhostMax:         *ghostMax,
		GhostMaxAge:      *ghostMaxAge,
		Recorder:         mgr.GetEventRecorder("natterjack-agent"),
	}
	if *syncPort != 0 {
		if a.StateSync, err = daemon.NewSyncer(*nodeName, uint16(*syncPort), cfg, log.WithName("statesync")); err != nil {
			return err //nolint:wrapcheck // already wrapped
		}
		a.StateSync.Wait = *syncWait
	}
	if *synRetryAfter > 0 {
		a.SynRetry = &daemon.SynRetrier{After: *synRetryAfter, StateDir: cfg.StateDir, Log: log.WithName("synretry")}
	}
	if err := a.SetupWithManager(mgr, agents); err != nil {
		return err //nolint:wrapcheck // already wrapped
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return fmt.Errorf("add liveness check: %w", err)
	}
	if err := mgr.AddReadyzCheck("dataplane", a.Ready); err != nil {
		return fmt.Errorf("add readiness check: %w", err)
	}

	removal := &daemon.RemovalWatch{}
	if daemonSet != "" {
		if err := removal.Watch(context.Background(), mgr.GetCache(), daemonSet); err != nil {
			return err //nolint:wrapcheck // already wrapped
		}
	}

	ctx := ctrl.SetupSignalHandler()
	runErr := mgr.Start(ctx)
	a.Close()
	if runErr != nil {
		return fmt.Errorf("run manager: %w", runErr)
	}
	if !removal.Removed() && !daemonSetGone(direct, *namespace, daemonSet, log) {
		// An upgrade, a node drain or a crash: the data path stays and
		// traffic keeps flowing until the agent is back.
		return nil
	}
	log.Info("agent DaemonSet removed; removing the data path")
	if err := dp.Teardown(); err != nil {
		return fmt.Errorf("remove the data path: %w", err)
	}
	return nil
}

// ownDaemonSet names the DaemonSet that runs this pod, or "" when none does.
func ownDaemonSet(c client.Reader, namespace, podName string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pod := &corev1.Pod{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: podName}, pod); err != nil {
		return "", fmt.Errorf("read own pod %s/%s: %w", namespace, podName, err)
	}
	if owner := metav1.GetControllerOf(pod); owner != nil && owner.Kind == "DaemonSet" {
		return owner.Name, nil
	}
	return "", nil
}

// daemonSetGone asks the API server, at shutdown, whether the agent's
// DaemonSet is gone or being deleted, for a removal the watch missed. When
// the answer is unknown the data path stays.
func daemonSetGone(c client.Reader, namespace, name string, log logr.Logger) bool {
	if name == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ds := &appsv1.DaemonSet{}
	err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, ds)
	switch {
	case apierrors.IsNotFound(err), err == nil && ds.DeletionTimestamp != nil:
		return true
	case err != nil:
		log.Error(err, "cannot read the agent DaemonSet at shutdown; leaving the data path in place")
	}
	return false
}
