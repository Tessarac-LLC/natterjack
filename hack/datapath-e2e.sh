#!/usr/bin/env bash
# Runs real egress traffic through Natterjack on a throwaway kind cluster.
# hack/fakecloud stands in for EC2 and the internet: the controller's AWS
# provider talks to it as it would to EC2, attaching a slot moves a real
# interface with the slot's MAC into the node, and the fake internet host
# answers with the address it sees, after the fake VPC has translated a
# slot's private address to its Elastic IP. It proves, per CNI:
#   1. a slot that fails a safety check is quarantined and never attached;
#   2. every zone's usable slot is attached to a node in its zone and its
#      gateway passes the self-test through the slot;
#   3. a selected pod leaves from its own zone's Elastic IP; an
#      unselected pod and the node leave from the node's address;
#   4. traffic to an excluded destination is not steered;
#   5. when a gateway node dies, new flows take another zone's gateway
#      within seconds, then its slot moves to another node in the zone and
#      the pod leaves from the same Elastic IP again;
#   6. uninstalling removes every kernel object and every attachment.
# With MESH set, the test pods run in that service mesh, whose proxies
# redirect their traffic and mark their own sockets: istio (sidecars),
# ambient (Istio's ztunnel) or linkerd.
#
# With IPFAMILY=ipv6 the cluster is an IPv6 kind cluster, as EKS builds
# with ipFamily ipv6: pods have only IPv6 addresses, nodes have an IPv6
# InternalIP and an IPv4 address on the same interface, which their agents
# publish. The pool translates NAT64 and the pods reach the IPv4-only
# internet host at its address in 64:ff9b::/96, as DNS64 would give it.
# The fake VPC has an IPv6 block; each subnet's route table sends
# 64:ff9b::/96 to its zone's slot, and the nodes' to a NAT gateway that
# translates it to the node address. Every check above then runs over
# NAT64, and the run also proves:
#   7. every node's InternalIP is IPv6, and every agent publishes its
#      node's IPv4 address;
#   8. a slot whose security group admits every IPv6 address is
#      quarantined; the gateways' NAT64 self-test passes, through the
#      translator;
#   9. NAT64 to an address that embeds a private IPv4 address, or to an
#      excluded IPv4 or IPv6 range, is not steered, and a gateway drops it
#      when a route table sends it there;
#  10. an instance in each subnet reaches the internet through the routed
#      path, from its zone's Elastic IP, before and after its slot moves;
#      when its gateway dies, the controller repoints the route within
#      seconds, on the agents' probes, and returns it once the zone's slot
#      serves again;
#  11. with node traffic selected, a node's IPv4 and NAT64 flows both
#      leave from its zone's Elastic IP;
#  12. uninstalling leaves no IPv6 table, rule, route or translator.
#
# With TUNNEL=wireguard the pool encrypts its tunnel: every check above,
# the failover included, then runs through WireGuard, and the run also
# proves that steered flows cross the source node's WireGuard device.
#
# With ROUTE_MODE=gatewayLoadBalancer the pool runs behind the fake Gateway
# Load Balancer instead, and lb_checks replaces the traffic, restart and
# failover steps.
#
# An instance in a private subnet of zone a (IPv4, Direct mode) or behind
# the load balancer keeps a TCP connection and a UDP flow open to the
# internet host while zone a's gateway dies without warning. Without state
# sync they break: their next packets leave from another public address.
# With STATE_SYNC=true the pool has stateSync Enabled and every slot an
# egress address; zone a gets a second slot, and state_sync_checks (Direct)
# or lb_checks prove that both flows keep their public address and port
# and go on, that the dead slot's egress address, Elastic IP and route (or
# target address) moved to the other gateway of the zone, which committed
# the flows it had synced, and that they all come home once the slot
# serves again. With IPFAMILY=ipv6 the flows are NAT64, from the subnet's
# instance through its NAT64 route. The fake VPC tracks connections per
# slot as EC2's security groups do. The cluster has an untracked group, as
# the Terraform module creates it, attached to no slot: the controller adds
# it to a slot only while its gateway holds it, and takes it off when the
# slot's node dies; no slot is attached or detached with it, and
# unsolicited traffic to the slots' addresses, from the internet and the
# VPC, is all dropped. With SLOT_SG=tracked there is no such group, and the
# TCP flow must break (the stand-in's interface never saw it start), which
# the run then fails on.
#
# Usage: [MESH=istio|ambient|linkerd] [IPFAMILY=ipv4|ipv6] [TUNNEL=geneve|wireguard] [ROUTE_MODE=direct|gatewayLoadBalancer] [STATE_SYNC=true|false] [DEATH=eks|kill] [RESTART_LOOPS=n] hack/datapath-e2e.sh [kindnet|cilium|calico] [kindest/node image]
# RESTART_LOOPS repeats the agent-restart step n times (1 by default), to
# catch a rare failure there in one run.
set -euo pipefail

cni="${1:-kindnet}"
node_image="${2:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"
mesh="${MESH:-}"
family="${IPFAMILY:-ipv4}"
tunnel="${TUNNEL:-geneve}"
loops="${RESTART_LOOPS:-1}"
if [[ ! "$loops" =~ ^[1-9][0-9]*$ ]]; then
	echo "RESTART_LOOPS must be a whole number from 1, not '$loops'" >&2
	exit 2
fi
case "$tunnel" in geneve | wireguard) ;; *)
	echo "unknown tunnel $tunnel; want geneve or wireguard" >&2
	exit 2
	;;
esac
# SEND_NEXT_TUNNEL_PORT=true turns on agent.sendNextTunnelPort: nodes send the
# tunnel to each other's next port, which the traffic step then checks.
send_next="${SEND_NEXT_TUNNEL_PORT:-false}"
case "$send_next" in true | false) ;; *)
	echo "SEND_NEXT_TUNNEL_PORT must be true or false, not $send_next" >&2
	exit 2
	;;
esac
# STREAM_SECONDS: how long a state sync run's flows last. They must outlast
# the gateway's death, its slot's move to stand by and the stand-in's
# death: about 60 s and then 20 s more after they start on kind, so 180
# leaves as much again.
stream_secs="${STREAM_SECONDS:-180}"
if [[ ! "$stream_secs" =~ ^[0-9]+$ ]] || ((stream_secs < 90)); then
	echo "STREAM_SECONDS must be a whole number from 90, not '$stream_secs'" >&2
	exit 2
fi
state_sync="${STATE_SYNC:-false}"
case "$state_sync" in true | false) ;; *)
	echo "STATE_SYNC must be true or false, not $state_sync" >&2
	exit 2
	;;
esac
synced() { [[ "$state_sync" == true ]]; }
# DEATH says how a state sync run's gateway dies: as EKS terminates an
# instance (eks: see die_like_eks), or killed outright with its node left
# ready until Kubernetes notices (kill), when only the source nodes' probes
# and the agents' votes see it go.
death="${DEATH:-eks}"
case "$death" in eks | kill) ;; *)
	echo "DEATH must be eks or kill, not $death" >&2
	exit 2
	;;
esac
# With state sync a detach takes as long as EKS's of a terminating
# instance's slot (about 20 s): the controller's passes see it through.
detach_delay=1s
if [[ "$state_sync" == true ]]; then detach_delay=20s; fi
slot_sg="${SLOT_SG:-untracked}"
case "$slot_sg" in untracked | tracked) ;; *)
	echo "SLOT_SG must be untracked or tracked, not $slot_sg" >&2
	exit 2
	;;
esac
# ROUTE_MODE=gatewayLoadBalancer runs the pool behind the fake Gateway Load
# Balancer instead of the route-table checks: see lb_checks.
route_mode="${ROUTE_MODE:-direct}"
case "$route_mode" in direct) ;; gatewayLoadBalancer)
	if [[ "${IPFAMILY:-ipv4}" != ipv4 || "${TUNNEL:-geneve}" != geneve || -n "${MESH:-}" ]]; then
		echo "ROUTE_MODE=gatewayLoadBalancer runs on IPv4, with the GENEVE tunnel and no mesh" >&2
		exit 2
	fi
	;;
*)
	echo "ROUTE_MODE must be direct or gatewayLoadBalancer, not $route_mode" >&2
	exit 2
	;;
esac
lb() { [[ "$route_mode" == gatewayLoadBalancer ]]; }
case "$cni" in kindnet | cilium | calico) ;; *)
	echo "unknown CNI $cni; want kindnet, cilium or calico" >&2
	exit 2
	;;
esac
case "$mesh" in "" | istio | ambient | linkerd) ;; *)
	echo "unknown mesh $mesh; want istio, ambient or linkerd" >&2
	exit 2
	;;
esac
case "$family" in ipv4) ;; ipv6)
	if [[ "$cni" == calico || -n "$mesh" ]]; then
		echo "IPFAMILY=ipv6 runs with kindnet or cilium, and no mesh" >&2
		exit 2
	fi
	;;
*)
	echo "unknown IP family $family; want ipv4 or ipv6" >&2
	exit 2
	;;
esac
v6() { [[ "$family" == ipv6 ]]; }
wg() { [[ "$tunnel" == wireguard ]]; }
root="$(cd "$(dirname "$0")/.." && pwd)"
suffix=""
if v6; then suffix=-v6; fi
if wg; then suffix="$suffix-wg"; fi
if synced; then suffix="$suffix-sync"; fi
cluster="nj-dp-$cni${mesh:+-$mesh}$suffix-$$"
cloud="$cluster-cloud"
ns=natterjack
release=dp
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
# Pinned: the fake cloud's container and the test pods.
alpine=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

cleanup() {
	if [[ "${KEEP_CLUSTER:-}" != "1" ]]; then
		kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
		docker rm -f "$cloud" >/dev/null 2>&1 || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	# Inside an agent-restart round, whatever failed, its evidence first.
	if [[ -n "${in_restart:-}" ]]; then
		in_restart=""
		restart_diag
	fi
	kubectl get egresspools -o yaml >&2 || true
	kubectl -n "$ns" get pods -o wide >&2 || true
	# The controller's decisions: slots attached, routes moved and why.
	kubectl get events -A --field-selector involvedObject.kind=EgressPool --sort-by=.lastTimestamp >&2 || true
	# What each agent publishes now: the gateways it sees down, and its
	# gateway's readiness.
	kubectl -n "$ns" get pods -o json 2>/dev/null | jq -r '.items[] | .spec.nodeName as $n | .status.conditions[]? |
		select(.type | startswith("natterjack.io/")) | "\($n) \(.type)=\(.status) \(.reason): \(.message)"' >&2 || true
	for p in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
		printf -- '--- %s\n' "$p" >&2
		kubectl -n "$ns" logs "$p" --tail=60 >&2 || true
	done
	# Every node's WireGuard devices, in the host and the gateway namespace:
	# a device that sends but never receives has no working session.
	for n in $(kind get nodes --name "$cluster" 2>/dev/null); do
		printf -- '--- WireGuard on %s\n' "$n" >&2
		docker exec "$n" sh -c 'ip -s -d link show type wireguard; ip -4 rule; ip -4 route show table all | grep -E "njw|table [0-9]"
			[ -e /run/natterjack/netns/gateway ] && nsenter --net=/run/natterjack/netns/gateway ip -s -d link show type wireguard
			echo "probe sockets:"; ss -uanpe "( dport = :6086 )"
			echo "probe flows:"; conntrack -L -p udp --dport 6086 2>/dev/null
			echo "drops:"; nstat -asz 2>/dev/null | grep -E "UdpNoPorts|UdpInErrors|IPReversePathFilter|InNoRoutes|InDiscards"' >&2 || true
	done
	# Every node's gateway namespace, if it has one: what its addresses,
	# neighbours, rules and routes were when the check failed.
	for n in $(kind get nodes --name "$cluster" 2>/dev/null); do
		docker exec "$n" test -e /run/natterjack/netns/gateway 2>/dev/null || continue
		printf -- '--- gateway namespace on %s\n' "$n" >&2
		docker exec "$n" nsenter --net=/run/natterjack/netns/gateway sh -c \
			'ip addr; ip -6 neigh; ip rule; ip -6 rule; ip route show table all; ip -6 route show table all' >&2 || true
	done
	if v6 && declare -F vpc_from >/dev/null; then
		# Where one routed NAT64 request from subnet-a stops: counters at
		# each hop in every gateway namespace, then its flows.
		diag='table inet njdiag {
	chain pre { type filter hook prerouting priority -400; policy accept;
		iifname "egress0" meta nfproto ipv6 ip6 daddr 64:ff9b::/96 counter
		iifname "nj64" meta nfproto ipv4 counter
		iifname "egress0" meta nfproto ipv4 counter
		iifname "nj64" meta nfproto ipv6 counter }
	chain post { type filter hook postrouting priority 400; policy accept;
		oifname "nj64" meta nfproto ipv6 counter
		oifname "egress0" meta nfproto ipv4 counter
		oifname "nj64" meta nfproto ipv4 counter
		oifname "egress0" meta nfproto ipv6 counter }
}'
		gws=()
		for n in $(kind get nodes --name "$cluster" 2>/dev/null); do
			docker exec "$n" test -e /run/natterjack/netns/gateway 2>/dev/null || continue
			docker exec -i "$n" nsenter --net=/run/natterjack/netns/gateway nft -f - <<<"$diag" 2>/dev/null && gws+=("$n")
		done
		printf -- '--- one routed NAT64 request from subnet-a: %s\n' "$(vpc_from subnet-a 203.0.113.9 2>&1)" >&2
		for n in "${gws[@]}"; do
			printf -- '--- hops on %s (prerouting: egress0 v6 to prefix, nj64 v4, egress0 v4, nj64 v6; postrouting: nj64 v6, egress0 v4, nj64 v4, egress0 v6)\n' "$n" >&2
			docker exec "$n" nsenter --net=/run/natterjack/netns/gateway sh -c \
				'nft list table inet njdiag | grep -o "packets [0-9]*" | tr "\n" " "; echo; nft delete table inet njdiag; conntrack -L -f ipv6 2>/dev/null | grep -v "dport=6081"; conntrack -L -f ipv4 2>/dev/null | grep 203.0.113' >&2 || true
		done
	fi
	if lb; then
		# Where the load balancer's flows stop. On each gateway: what its
		# programs took and refused, by reason (the agent's counters), what
		# they are attached to, the addresses and sources its rules admit,
		# and its flows. Decapsulated packets that never leave were refused
		# by the gateway's rules: an empty routed set refuses them all.
		for n in $(kind get nodes --name "$cluster" 2>/dev/null); do
			docker exec "$n" test -e /run/natterjack/netns/gateway 2>/dev/null || continue
			printf -- '--- load balancer on %s\n' "$n" >&2
			if declare -F agent_metric >/dev/null; then
				agent_metric "$n" natterjack_agent_gwlb >&2 || true
			fi
			docker exec "$n" nsenter --net=/run/natterjack/netns/gateway sh -c \
				'ip -br addr show egress0; ip -d link show egress0 | head -1; tc filter show dev egress0 ingress; tc filter show dev egress0 egress
				for s in routed lb_sources lb_targets; do nft list set ip natterjack $s 2>/dev/null | grep -E "set|elements"; done
				nft list chain ip natterjack input; nft list chain ip natterjack forward
				conntrack -L -f ipv4 2>/dev/null | grep -vE "dport=(6086|6088) " | head -20
				nstat -asz 2>/dev/null | grep -E "IPReversePathFilter|InNoRoutes|InDiscards|UdpNoPorts"' >&2 || true
		done
		printf -- '--- fake load balancer (addresses %s %s): counters, then its drops\n' "$lb_addr_a" "$lb_addr_b" >&2
		cat "$work/out/gwlb-stats.json" >&2 2>/dev/null || true
		echo >&2
		docker logs "$cloud" 2>&1 | grep -E "load balancer" | tail -n 20 >&2 || true
		docker exec "$cloud" sh -c 'ip -br addr | grep njbr; ip neigh show nud permanent' >&2 || true
	fi
	if ! v6 && ! lb && [[ -n "${cloud_ip:-}" ]]; then
		# Where the private subnet's routed flows stop: the fake VPC's route
		# for them, and on each gateway what its rules admit and its flows.
		printf -- '--- private subnet routing in the fake VPC\n' >&2
		docker exec "$cloud" sh -c 'ip rule; ip route show table all | grep -E "table 50[0-9]"; ip neigh show nud permanent; ip netns exec vpc-subnet-a-private ip -br addr; ip netns exec vpc-subnet-a-private ip route
			ip netns exec vpc-subnet-a-private curl -sS --max-time 3 http://203.0.113.1/ 2>&1; nstat -asz 2>/dev/null | grep -E "IPReversePathFilter|InNoRoutes|InDiscards|ForwDatagrams"' >&2 || true
		for n in $(kind get nodes --name "$cluster" 2>/dev/null); do
			docker exec "$n" test -e /run/natterjack/netns/gateway 2>/dev/null || continue
			printf -- '--- routed flows on %s\n' "$n" >&2
			docker exec "$n" nsenter --net=/run/natterjack/netns/gateway sh -c \
				'nft list set ip natterjack routed; nft list chain ip natterjack forward; nft list chain ip natterjack postrouting; ip rule; conntrack -L -f ipv4 2>/dev/null | grep -E "10.250.11|7000"
				nstat -asz 2>/dev/null | grep -E "IPReversePathFilter|InNoRoutes|InDiscards|ForwDatagrams"' >&2 || true
		done
	fi
	printf -- '--- fake cloud\n' >&2
	docker logs --tail=60 "$cloud" >&2 || true
	fake_state >&2 || true
	if v6; then
		docker exec "$cloud" sh -c 'ip -6 rule; ip -6 route show table all | grep -E "ff9b|default"; ip -6 neigh; bridge fdb show | grep -i "02:4e:4a"; ip -br link' >&2 || true
	fi
	exit 1
}
# eventually SECONDS DESCRIPTION COMMAND...: retries COMMAND every second.
# Release hosts and chart repositories answer 5xx now and then; every
# download is retried rather than failing the run.
istio_charts=https://blob.istio.io/istio-release/charts
linkerd_charts=https://helm.linkerd.io/edge
# fetch URL: the document at URL, saved under $work; prints its path.
fetch() {
	local f
	f="$work/fetched/$(printf '%s' "$1" | sha256sum | cut -c1-16)-${1##*/}"
	mkdir -p "$work/fetched"
	curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --max-time 120 -o "$f" "$1" || fail "could not download $1"
	printf '%s' "$f"
}
# chart REPO_URL NAME VERSION: the chart pulled under $work; prints its path.
chart() {
	local i d="$work/charts/$2-$3"
	mkdir -p "$d"
	for i in 1 2 3 4 5; do
		helm pull "$2" --repo "$1" --version "$3" -d "$d" >/dev/null 2>&1 && break
		((i < 5)) || fail "could not pull chart $2 $3 from $1"
		sleep $((i * 5))
	done
	printf '%s' "$d"/*.tgz
}
eventually() {
	local secs="$1" what="$2"
	shift 2
	for _ in $(seq "$secs"); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 1
	done
	fail "$what (after ${secs}s)"
}

# Topology: zone-a has three workers and one usable slot, plus one that
# fails the safety checks; zone-b has two workers and one usable slot. A
# test pod runs on a zone's non-gateway worker, and in zone-a a spare
# worker is left for the slot to move to.
workers=(worker worker2 worker3 worker4 worker5)
zones=(zone-a zone-a zone-a zone-b zone-b)
instance() { printf 'i-%016x' "$1"; }

step "cluster $cluster ($cni${mesh:+, $mesh}) on $node_image"
{
	cat <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
EOF
	if [[ "$cni" != kindnet ]] || v6; then
		echo "networking:"
	fi
	if [[ "$cni" != kindnet ]]; then
		cat <<EOF
  disableDefaultCNI: true
  kubeProxyMode: none
EOF
	fi
	# Nodes keep their IPv4 address on the kind network, as EKS nodes keep
	# theirs on dual-stack subnets; only their InternalIP is IPv6.
	if v6; then
		echo "  ipFamily: ipv6"
	fi
	cat <<EOF
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: InitConfiguration
        nodeRegistration:
          kubeletExtraArgs:
            - name: provider-id
              value: aws:///zone-c/$(instance 9)
EOF
	for i in "${!workers[@]}"; do
		cat <<EOF
  - role: worker
    labels:
      topology.kubernetes.io/zone: ${zones[$i]}
    kubeadmConfigPatches:
      - |
        kind: JoinConfiguration
        nodeRegistration:
          kubeletExtraArgs:
            - name: provider-id
              value: aws:///${zones[$i]}/$(instance $((i + 1)))
EOF
	done
} >"$work/kind.yaml"
kind create cluster --name "$cluster" --image "$node_image" --config "$work/kind.yaml" --wait 0s
node() { printf '%s-%s' "$cluster" "$1"; }

step "CNI"
case "$cni" in
kindnet) ;;
cilium)
	api_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(node control-plane)")"
	# kube-proxy-free with eBPF host routing: pod traffic goes from the
	# pod's device to the uplink without the host's netfilter hooks.
	families=(--set ipv4NativeRoutingCIDR=10.244.0.0/16)
	if v6; then
		# The API server's certificate names its IPv6 address alone.
		api_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "$(node control-plane)")"
		families=(--set ipv4.enabled=false --set ipv6.enabled=true --set ipv6NativeRoutingCIDR=fd00:10:244::/56
			--set enableIPv6Masquerade=true)
	fi
	helm install cilium "$(chart https://helm.cilium.io cilium "${CILIUM_VERSION:?set CILIUM_VERSION}")" -n kube-system \
		--set kubeProxyReplacement=true --set k8sServiceHost="$api_ip" --set k8sServicePort=6443 \
		--set bpf.masquerade=true --set routingMode=native --set autoDirectNodeRoutes=true \
		"${families[@]}" --set ipam.mode=kubernetes \
		--set image.pullPolicy=IfNotPresent --set operator.replicas=1 --wait --timeout 10m
	;;
calico)
	api_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(node control-plane)")"
	v="${CALICO_VERSION:?set CALICO_VERSION}"
	kubectl create -f "$(fetch "https://raw.githubusercontent.com/projectcalico/calico/$v/manifests/operator-crds.yaml")"
	kubectl create -f "$(fetch "https://raw.githubusercontent.com/projectcalico/calico/$v/manifests/tigera-operator.yaml")"
	# The eBPF data plane needs the API server's address without kube-proxy.
	kubectl create -f - <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: kubernetes-services-endpoint, namespace: tigera-operator}
data: {KUBERNETES_SERVICE_HOST: "$api_ip", KUBERNETES_SERVICE_PORT: "6443"}
EOF
	eventually 120 "Installation CRD" kubectl get crd installations.operator.tigera.io
	kubectl create -f - <<EOF
apiVersion: operator.tigera.io/v1
kind: Installation
metadata: {name: default}
spec:
  calicoNetwork:
    linuxDataplane: BPF
    bgp: Disabled
    ipPools:
      - {cidr: 10.244.0.0/16, encapsulation: VXLAN, natOutgoing: Enabled, nodeSelector: all()}
---
apiVersion: operator.tigera.io/v1
kind: APIServer
metadata: {name: default}
spec: {}
EOF
	eventually 600 "calico ready" kubectl wait --for=condition=Available tigerastatus/calico --timeout=1s
	;;
esac
kubectl wait --for=condition=Ready nodes --all --timeout=600s >/dev/null || fail "nodes not ready"
# The agent refuses strict reverse-path filtering, which the kind node
# image sets (/etc/sysctl.d/10-network-security.conf) at every boot; EKS
# AMIs ship loose mode. Kept in a file that sorts after it, so a node that
# is stopped and started again boots loose too.
for n in $(kind get nodes --name "$cluster"); do
	docker exec "$n" sh -c 'echo net.ipv4.conf.all.rp_filter=2 >/etc/sysctl.d/99-natterjack-e2e.conf && sysctl -qw net.ipv4.conf.all.rp_filter=2'
done
if v6; then
	# The agents must find each node's IPv4 address themselves: no node may
	# have an IPv4 InternalIP, and every node must have an IPv4 address.
	for n in $(kind get nodes --name "$cluster"); do
		internal="$(kubectl get node "$n" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
		[[ "$internal" == *:* && "$internal" != *.* ]] || fail "$n's InternalIP is $internal, not IPv6 alone"
		ipv4="$(docker exec "$n" ip -4 -o addr show dev eth0 scope global)"
		[[ -n "$ipv4" ]] || fail "$n has no IPv4 address"
		echo "$n: InternalIP $internal, IPv4 $(awk '{print $4}' <<<"$ipv4")"
	done
fi

if [[ -n "$mesh" ]]; then
	step "mesh"
	case "$mesh" in
	istio)
		iv="${ISTIO_VERSION:?set ISTIO_VERSION}"
		helm install istio-base "$(chart "$istio_charts" base "$iv")" -n istio-system --create-namespace --wait >/dev/null
		helm install istiod "$(chart "$istio_charts" istiod "$iv")" -n istio-system --wait --timeout 10m >/dev/null
		;;
	ambient)
		iv="${ISTIO_VERSION:?set ISTIO_VERSION}"
		helm install istio-base "$(chart "$istio_charts" base "$iv")" -n istio-system --create-namespace --wait >/dev/null
		helm install istiod "$(chart "$istio_charts" istiod "$iv")" -n istio-system --set profile=ambient --wait --timeout 10m >/dev/null
		helm install istio-cni "$(chart "$istio_charts" cni "$iv")" -n istio-system --set profile=ambient --wait --timeout 10m >/dev/null
		helm install ztunnel "$(chart "$istio_charts" ztunnel "$iv")" -n istio-system --wait --timeout 10m >/dev/null
		;;
	linkerd)
		kubectl apply --server-side -f "$(fetch \
			"https://github.com/kubernetes-sigs/gateway-api/releases/download/${GATEWAY_API_VERSION:?set GATEWAY_API_VERSION}/experimental-install.yaml")" >/dev/null
		# Linkerd's identity needs a trust anchor and an issuer under it.
		pki="$work/linkerd"
		mkdir -p "$pki"
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=root.linkerd.cluster.local \
			-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
			-keyout "$pki/ca.key" -out "$pki/ca.crt" 2>/dev/null
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=identity.linkerd.cluster.local \
			-keyout "$pki/issuer.key" -out "$pki/issuer.csr" 2>/dev/null
		printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' >"$pki/issuer.ext"
		openssl x509 -req -in "$pki/issuer.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -CAcreateserial -days 2 \
			-extfile "$pki/issuer.ext" -out "$pki/issuer.crt" 2>/dev/null
		lv="${LINKERD_VERSION:?set LINKERD_VERSION}"
		helm install linkerd-crds "$(chart "$linkerd_charts" linkerd-crds "$lv")" -n linkerd --create-namespace --wait >/dev/null
		helm install linkerd-control-plane "$(chart "$linkerd_charts" linkerd-control-plane "$lv")" -n linkerd \
			--set-file identityTrustAnchorsPEM="$pki/ca.crt" \
			--set-file identity.issuer.tls.crtPEM="$pki/issuer.crt" \
			--set-file identity.issuer.tls.keyPEM="$pki/issuer.key" --wait --timeout 10m >/dev/null
		;;
	esac
fi

step "fake cloud"
lb_arn="arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/gwy/natterjack/0123456789abcdef"
tg_arn="arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/natterjack/0123456789abcdef"
tags='"tags": {"natterjack.io/egress": "true", "natterjack.io/cluster": "e2e", "node.k8s.amazonaws.com/no_manage": "true"}'
# usable_slot ID SUBNET PRIVATE MAC PUBLIC EGRESS TARGET: a usable slot's
# JSON. Its Elastic IP is PUBLIC, on its primary address, or with
# STATE_SYNC on its egress address EGRESS (tagged, as the Terraform module
# tags it). TARGET, behind the load balancer, is its target address.
usable_slot() {
	local id="$1" subnet="$2" priv="$3" mac="$4" public="$5" egress="$6" target="$7" t addr
	t='"natterjack.io/egress": "true", "natterjack.io/cluster": "e2e", "node.k8s.amazonaws.com/no_manage": "true"'
	addr="\"publicIP\": \"$public\""
	if synced; then
		t="$t, \"natterjack.io/egress-ip\": \"$egress\", \"natterjack.io/egress-eip\": \"eipalloc-$id\""
		addr="\"egressIP\": \"$egress\", \"egressEIP\": \"$public\""
	fi
	if [[ -n "$target" ]]; then
		t="$t, \"natterjack.io/target-ip\": \"$target\""
		addr="$addr, \"targetIP\": \"$target\""
	fi
	# A route table holds one NAT64 route: zone a's second slot has none.
	local groups="$usable"
	if [[ "$id" == eni-a2 ]]; then groups="${usable/, \"nat64Route\": true/}"; fi
	printf '{"id": "%s", "subnet": "%s", "privateIP": "%s", "mac": "%s", %s, %s, "tags": {%s}}' "$id" "$subnet" "$priv" "$mac" "$addr" "$groups" "$t"
}
# IPv6: the VPC has an IPv6 block, each subnet a /64 of it, and each
# subnet's route table sends 64:ff9b::/96 to its zone's usable slot, whose
# security group admits the VPC's blocks, as a NAT64 route needs. A slot
# whose group admits every IPv6 address must be quarantined.
vpc6="" subnet6a="" subnet6b="" groups6="" usable='"groups": ["sg-closed"]' open6=""
if v6; then
	vpc6='"ipv6CIDR": "2001:db8:4e4a::/56",'
	subnet6a=', "ipv6CIDR": "2001:db8:4e4a:1::/64"'
	subnet6b=', "ipv6CIDR": "2001:db8:4e4a:2::/64"'
	groups6=', {"id": "sg-vpc", "inboundFromVPC": true, "tags": {"natterjack.io/cluster": "e2e"}}, {"id": "sg-open6", "inboundIPv6": true}'
	usable='"groups": ["sg-vpc"], "nat64Route": true'
	open6=",
    {\"id\": \"eni-b9\", \"subnet\": \"subnet-b\", \"privateIP\": \"10.250.2.99\", \"publicIP\": \"198.51.100.29\",
     \"mac\": \"02:4e:4a:02:00:63\", \"groups\": [\"sg-open6\"], $tags}"
fi
# IPv4 in Direct mode: a private subnet of zone a, whose route table sends
# 0.0.0.0/0 to eni-a1 as the Terraform module's bootstrap route does, and
# whose instance keeps flows open across a gateway's death. The slots'
# security group admits the VPC, as a route's traffic needs.
private="" groups4=""
if ! v6 && ! lb; then
	private=',
    {"id": "subnet-a-private", "zone": "zone-a", "cidr": "10.250.11.0/24", "defaultRoute": "eni-a1"}'
	groups4=', {"id": "sg-routed", "inboundFromVPC": true, "tags": {"natterjack.io/cluster": "e2e"}}'
	usable='"groups": ["sg-routed"]'
fi
# Behind the load balancer: a second usable slot in zone a, so a dead
# gateway's target address has somewhere to go, and every usable slot with
# a target address, as the Terraform module creates it. With state sync, a
# Direct pool has the second zone-a slot too, for the dead slot's egress
# address to go to.
lbslot="" lbcfg="" lbgroups="" gwlba="" gwlbb="" ta1="" tb1="" ta2=""
# The fake load balancer's own address in each of its subnets (host 5,
# which the fake uses): where it sends GENEVE and health checks from, as its
# network interface there would, and what the fake EC2 reports as that
# interface. The gateways must admit exactly these as sources.
lb_addr_a=10.250.1.5 lb_addr_b=10.250.2.5
if lb; then
	# The slots' security group admits the load balancer's subnets (here
	# every subnet), as the Terraform module's admits UDP 6081 and the
	# health port from them. A group with no inbound rule at all would leave
	# the gateways no routed sources, and they would drop every flow the
	# load balancer brings, which reaches them only inside GENEVE.
	usable='"groups": ["sg-gwlb"]'
	lbgroups=', {"id": "sg-gwlb", "inboundFromVPC": true, "tags": {"natterjack.io/cluster": "e2e"}}'
	gwlba=", \"gwlbAddress\": \"$lb_addr_a\"" gwlbb=", \"gwlbAddress\": \"$lb_addr_b\""
	ta1=10.250.1.20 tb1=10.250.2.20 ta2=10.250.1.21
	lbcfg="\"loadBalancer\": {\"arn\": \"$lb_arn\", \"targetGroupARN\": \"$tg_arn\",
    \"subnets\": [\"subnet-a\", \"subnet-b\"], \"clients\": [\"subnet-a\"], \"deregistrationDelay\": 20, \"healthCheckPort\": 6088},"
fi
# Every slot group is tagged for the cluster, as the Terraform module tags
# the slot group with state sync: the controller may write a slot's groups
# only when all of them are the cluster's.
# With state sync, the cluster's untracked group, tagged as the Terraform
# module tags it, on no slot: the controller adds it to a slot while its
# gateway holds it, so the fake VPC does not track its connections and a
# stand-in gets the replies of a TCP connection it did not see start.
# SLOT_SG=tracked leaves it out.
untracked=""
if synced && [[ "$slot_sg" == untracked ]]; then
	untracked=', {"id": "sg-untracked", "untracked": true, "tags": {"natterjack.io/cluster": "e2e", "natterjack.io/untracked": "true"}}'
fi
if lb || synced; then
	lbslot=",
    $(usable_slot eni-a2 subnet-a 10.250.1.12 02:4e:4a:01:00:0c 198.51.100.12 10.250.1.32 "$ta2")"
fi
cat >"$work/config.json" <<EOF
{
  "cluster": "e2e", "vpc": "vpc-fake", "nodePublicIP": "198.51.100.200", $vpc6 $lbcfg
  "subnets": [
    {"id": "subnet-a", "zone": "zone-a", "cidr": "10.250.1.0/24"$subnet6a$gwlba},
    {"id": "subnet-b", "zone": "zone-b", "cidr": "10.250.2.0/24"$subnet6b$gwlbb}$private
  ],
  "securityGroups": [{"id": "sg-closed", "tags": {"natterjack.io/cluster": "e2e"}}$groups6$lbgroups$groups4$untracked],
  "slots": [
    $(usable_slot eni-a1 subnet-a 10.250.1.10 02:4e:4a:01:00:0a 198.51.100.11 10.250.1.30 "$ta1"),
    {"id": "eni-a9", "subnet": "subnet-a", "privateIP": "10.250.1.99",
     "mac": "02:4e:4a:01:00:63", "groups": ["sg-closed"], "sourceDestCheck": true,
     $tags},
    $(usable_slot eni-b1 subnet-b 10.250.2.10 02:4e:4a:02:00:0a 198.51.100.21 10.250.2.30 "$tb1")$open6$lbslot
  ],
  "instances": [
$(for i in "${!workers[@]}"; do
	printf '    {"id": "%s", "zone": "%s", "node": "%s", "tags": {"kubernetes.io/cluster/e2e": "owned"}},\n' \
		"$(instance $((i + 1)))" "${zones[$i]}" "$(node "${workers[$i]}")"
done)
    {"id": "$(instance 9)", "zone": "zone-c", "node": "$(node control-plane)", "tags": {"kubernetes.io/cluster/e2e": "owned"}}
  ]
}
EOF
jq . "$work/config.json" >/dev/null || fail "the fake cloud's configuration is not JSON: $(cat "$work/config.json")"
arch="$(docker version --format '{{.Server.Arch}}')"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK=off go build -o "$work/fakecloud" ./hack/fakecloud)
mkdir -p "$work/out"
# Privileged in the host's process namespace: it moves interfaces into the
# kind nodes' network namespaces, as EC2 moves an ENI to an instance.
# curl: the VPC instances' requests.
packages="nftables iproute2 tcpdump ethtool curl"
docker run -d --name "$cloud" --privileged --pid=host --network kind \
	-v "$work:/fakecloud" "$alpine" \
	sh -c "apk add -q --no-progress $packages >/dev/null && exec /fakecloud/fakecloud -detach-delay $detach_delay" >/dev/null
cloud_ip="$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "$cloud")"
eventually 120 "fake cloud ready" test -f "$work/out/ready"
for n in $(kind get nodes --name "$cluster"); do
	docker exec "$n" ip route replace 203.0.113.0/24 via "$cloud_ip"
done
whoami_from() { docker exec "$1" curl -fsS --max-time 5 http://203.0.113.1/; }
# The fake's admin API is asked from a node: the kind network is not
# routable from the host on every platform (Docker Desktop on macOS).
fake_state() { docker exec "$cluster-control-plane" curl -fsS --max-time 5 "http://$cloud_ip:4566/_fake/state"; }
# fail_self_tests IP N: the next N self-tests from public address IP fail;
# self_test_faults_left IP: how many of them have not happened yet.
fail_self_tests() { docker exec "$cluster-control-plane" curl -fsS --max-time 5 -X POST "http://$cloud_ip:4566/_fake/fail-self-test?ip=$1&count=$2"; }
self_test_faults_left() { docker exec "$cluster-control-plane" curl -fsS --max-time 5 "http://$cloud_ip:4566/_fake/fail-self-test?ip=$1"; }
# holder IP: the slot holding secondary address IP; associated ALLOC: the
# slot its Elastic IP is associated on.
holder() { fake_state | jq -r --arg ip "$1" '.secondary[$ip] // ""'; }
holder_is() { [[ "$(holder "$1")" == "$2" ]]; }
associated() { fake_state | jq -r --arg a "$1" '.associations[$a].slot // ""'; }
associated_is() { [[ "$(associated "$1")" == "$2" ]]; }
# sync_running NODE: the gateway on NODE syncs with its peers. caches NODE
# N: it holds at least N of its peers' flows.
sync_running() { [[ "$(agent_metric "$1" natterjack_agent_statesync_running | awk '{print $2}')" == 1 ]]; }
caches() {
	local n
	n="$(agent_metric "$1" natterjack_agent_statesync_cached_flows | awk '{print $2}')"
	[[ -n "$n" ]] && ((${n%.*} >= $2))
}
# untracked_on SLOT: the slot carries the untracked group now.
untracked_on() { fake_state | jq -e --arg s "$1" '(.groups[$s] // []) | index("sg-untracked") != null' >/dev/null; }
tracked_on() { ! untracked_on "$1"; }
# no_untracked_moves: no slot was attached to or detached from a node while
# it carried the untracked group.
no_untracked_moves() {
	local m
	m="$(fake_state | jq -r '(.untrackedMoves // []) | join(", ")')"
	[[ -z "$m" ]] || fail "slots moved while they carried the untracked group: $m"
	echo "no slot was attached or detached while it carried the untracked group"
	m="$(fake_state | jq -r '(.trackedArrivals // []) | join(", ")')"
	[[ -z "$m" ]] || fail "addresses moved to a slot without the untracked group, whose interface would drop their TCP connections' replies: $m"
	echo "every address moved went to a slot carrying the untracked group"
}
# probe_closed NS ADDRESS PORTS: unsolicited TCP connections to PORTS, UDP
# datagrams, an ICMP echo and a fragmented one, from namespace NS of the
# fake cloud to ADDRESS, all go unanswered: the slot's gateway namespace
# drops them.
probe_closed() {
	local r
	r="$(docker exec "$cloud" ip netns exec "$1" /fakecloud/fakecloud probe -target "$2" -tcp "$3" -udp 53,123,6086,7000 -wait 2s)" ||
		fail "probe of $2 from $1 failed: $r"
	[[ "$r" == "none answered" ]] || fail "unsolicited traffic from $1 to $2 was answered: $r"
	if docker exec "$cloud" ip netns exec "$1" ping -c 2 -W 1 "$2" >/dev/null 2>&1; then
		fail "$2 answered an ICMP echo from $1"
	fi
	if docker exec "$cloud" ip netns exec "$1" ping -c 2 -W 1 -s 3000 "$2" >/dev/null 2>&1; then
		fail "$2 answered a fragmented ICMP echo from $1"
	fi
	echo "$2 from $1: TCP $3, UDP, ICMP and fragments all dropped"
}
# probe_slots INSTANCE: the held, untracked slots' Elastic IPs from the
# internet, and their private, egress and target addresses from the VPC
# instance in namespace INSTANCE, take nothing unsolicited. The health
# check port of a target address is left out from the VPC: the load
# balancer's checks come from there, by design.
probe_slots() {
	local eip a
	for eip in 198.51.100.11 198.51.100.12 198.51.100.21; do
		probe_closed internet "$eip" 22,10250,6087,6088,7000
	done
	# The NAT64 run's instance has no IPv4 address to probe from.
	v6 && return 0
	for a in 10.250.1.10 10.250.1.12 10.250.1.30 10.250.1.32; do
		probe_closed "$1" "$a" 22,10250,6087,6088,7000
	done
	if lb; then
		probe_closed "$1" 10.250.1.20 22,10250,6087,7000
		probe_closed "$1" 10.250.1.21 22,10250,6087,7000
	fi
}
# watch_invalid: counts, in every worker's gateway namespace, the packets
# of the internet host's flows that conntrack finds invalid (count only, no
# verdict); no_invalid fails if any were. A taken-over or homecoming flow
# must never look invalid to the gateway that carries it.
watch_invalid() {
	local n
	for n in $(kind get nodes --name "$cluster" | grep -v control-plane); do
		docker exec -i "$n" nsenter --net=/run/natterjack/netns/gateway nft -f - <<'NFT' 2>/dev/null || true
table inet njinvalid
delete table inet njinvalid
table inet njinvalid {
	chain forward {
		type filter hook forward priority -150; policy accept;
		ip daddr 203.0.113.0/24 ct state invalid counter
		ip saddr 203.0.113.0/24 ct state invalid counter
	}
}
NFT
	done
}
# no_invalid NODE...: the counters read 0 everywhere, and NODE (the
# stand-in, and the node the slot came home on) has them.
no_invalid() {
	local n t c total=0
	for n in $(kind get nodes --name "$cluster" | grep -v control-plane); do
		if ! t="$(docker exec "$n" nsenter --net=/run/natterjack/netns/gateway nft list table inet njinvalid 2>/dev/null)"; then
			[[ " $* " == *" $n "* ]] && fail "$n's gateway namespace has no invalid-packet counter"
			echo "$n: no counter (not running, or no gateway namespace)"
			continue
		fi
		c="$(grep -oE 'packets [0-9]+' <<<"$t" | awk '{s += $2} END {print s + 0}')"
		echo "$n: $c invalid packets of the internet host's flows in its gateway namespace"
		total=$((total + c))
	done
	((total == 0)) || fail "gateway namespaces found $total packets of the taken-over flows invalid"
}
# took_over ADDRESS N: gateways recorded committing ADDRESS's flows, and
# creating some, at least N times (the takeover, and the coming home).
took_over() {
	local evs n
	evs="$(kubectl -n "$ns" get events -o jsonpath='{range .items[?(@.reason=="StateSyncTakeover")]}{.message}{"\n"}{end}')"
	n="$(grep -cE "egress address $1: [1-9][0-9]* flows created" <<<"$evs" || true)"
	((n >= $2)) || fail "gateways recorded committing $1's flows $n times, not $2: $evs"
	grep -E "egress address $1:" <<<"$evs"
}
# cloud_rm PATTERN: removes the fake cloud's files matching PATTERN, a path
# under /fakecloud, from inside its container. A file the container writes
# must not be deleted from the host: Docker Desktop's file sharing then
# leaves the container a stale entry for it, and the container's next
# attempt to create a file of that name fails ("nonexistent directory"),
# here and for several attempts after (measured on Docker 29.7.2). A
# stream client's first-answer file was lost that way, and every flow
# after the first one ended looked unanswered.
cloud_rm() { docker exec "$cloud" sh -c "rm -f $1"; }
# start_streams NS TARGET SECONDS PUBLIC: a TCP connection and a UDP flow
# from the VPC instance in namespace NS to the internet host's stream port
# at TARGET, for SECONDS, in the background, each through the gateway that
# leaves from PUBLIC: a flow the load balancer gives another gateway is
# ended and opened again, from another port. Each ends in
# $work/out/stream-{tcp,udp}.json: what the internet host saw it come
# from, how many answers came back, the longest gap between two, when the
# last came, and any error.
start_streams() {
	cloud_rm '/fakecloud/out/stream-*'
	local p first
	for p in tcp udp; do
		for _ in $(seq 20); do
			cloud_rm "/fakecloud/out/stream-$p.first"
			docker exec -d "$cloud" sh -c "echo \$\$ >/fakecloud/out/stream-$p.pid; ip netns exec $1 /fakecloud/fakecloud stream -proto $p -target '$2' -duration ${3}s -first /fakecloud/out/stream-$p.first >/fakecloud/out/stream-$p.part 2>&1; mv /fakecloud/out/stream-$p.part /fakecloud/out/stream-$p.json"
			for _ in $(seq 75); do
				[[ -s "$work/out/stream-$p.first" ]] && break
				sleep 0.2
			done
			first="$(cat "$work/out/stream-$p.first" 2>/dev/null || true)"
			[[ "$first" == "$4:"* ]] && break
			echo "$p flow from $1 left from \"$first\", not $4; again" >&2
			# By process ID: the fake cloud shares the Docker host's process
			# namespace, where a pattern would also match another run's flows.
			docker exec "$cloud" sh -c "s=\$(cat /fakecloud/out/stream-$p.pid) && c=\$(pgrep -P \$s); kill \$s \$c" >/dev/null 2>&1 || true
			sleep 1
			first=""
		done
		[[ -n "$first" ]] || fail "no $p flow from $1 left from $4 in 20 tries"
		echo "$p flow from $1 leaves from $first"
	done
}
streams_done() { [[ -s "$work/out/stream-tcp.json" && -s "$work/out/stream-udp.json" ]]; }
# streams_survived PUBLIC SECONDS: both flows kept one source, on PUBLIC,
# and were answered until their end, with no gap of 45 seconds or more.
streams_survived() {
	local p r
	for p in tcp udp; do
		r="$(cat "$work/out/stream-$p.json")"
		jq -e --arg pub "$1:" --argjson end $((($2 - 3) * 1000)) \
			'(.sources | length) == 1 and (.sources[0] | startswith($pub)) and .lastMs >= $end and .maxGapMs < 15000 and (.proto == "udp" or (.err == null and .received == .sent))' <<<"$r" >/dev/null ||
			fail "the $p flow did not survive its gateway's death: $r"
		echo "$p: one source, $(jq -r '.sources[0]' <<<"$r"), $(jq -r '.received' <<<"$r") of $(jq -r '.sent' <<<"$r") answered, longest gap $(jq -r '.maxGapMs' <<<"$r") ms"
	done
}
# streams_broke SECONDS: both flows lost their source or their answers.
streams_broke() {
	local p r
	for p in tcp udp; do
		r="$(cat "$work/out/stream-$p.json")"
		jq -e --argjson end $((($1 - 3) * 1000)) '(.sources | length) > 1 or .lastMs < $end or (.proto == "tcp" and .err != null)' <<<"$r" >/dev/null ||
			fail "the $p flow survived its gateway's death without state sync: $r"
		echo "$p broke, as it does without state sync: $r"
	done
}
# start_steered NODE PUBLIC SECONDS: a TCP connection and a UDP flow from a
# pod on NODE that an EgressPolicy selects, so its node's agent steers them,
# to the internet host's stream port, for SECONDS, each through the gateway
# that leaves from PUBLIC: a flow the node's ring deals to another gateway
# is ended and opened again, from another port. Each flow is its pod's only
# process (namespace steer, pod stream-tcp or stream-udp), which waits a
# few seconds first so its node's agent steers it from its first packet;
# start_streams' retries end only their own flows, by process ID, though
# the fake cloud shares the host's process namespace, where these run too;
# its records are the pod's log, a partial one every 5 seconds and the
# final one last.
start_steered() {
	local node="$1" pub="$2" secs="$3" p first
	# An earlier step's namespace, deleted without waiting, must be gone:
	# nothing can be created in one that is terminating.
	kubectl wait --for=delete namespace/steer --timeout=180s >/dev/null 2>&1 || true
	[[ "$(kubectl get namespace steer -o jsonpath='{.status.phase}' 2>/dev/null || true)" != Terminating ]] ||
		fail "namespace steer is still terminating after 180s"
	kubectl create namespace steer --dry-run=client -o yaml | kubectl apply -f - >/dev/null
	kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata: {name: stream, namespace: steer}
spec:
  poolName: default
  podSelector: {matchLabels: {app: stream}}
EOF
	for p in tcp udp; do
		for _ in $(seq 20); do
			kubectl -n steer delete pod "stream-$p" --ignore-not-found --grace-period=0 --force --wait=true >/dev/null 2>&1 || true
			kubectl -n steer apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: stream-$p, labels: {app: stream}}
spec:
  nodeName: $node
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  containers:
    - name: c
      image: natterjack-e2e/stream:test
      imagePullPolicy: Never
      command: [sh, -c, "sleep 5; exec /fakecloud stream -target '$(at 203.0.113.1):7000' -proto $p -duration ${secs}s -progress 5s"]
EOF
			first=""
			for _ in $(seq 100); do
				first="$(kubectl -n steer logs "stream-$p" 2>/dev/null | head -n 1 | jq -r '.sources[0] // empty' 2>/dev/null || true)"
				[[ -n "$first" ]] && break
				sleep 0.2
			done
			[[ "$first" == "$pub:"* ]] && break
			echo "steered $p flow from $node left from \"$first\", not $pub; again" >&2
			first=""
		done
		[[ -n "$first" ]] || fail "no steered $p flow from $node left from $pub in 20 tries"
		echo "steered $p flow from a pod on $node leaves from $first"
	done
}
# steered_state: each steered flow's pod, its phase and its last record.
steered_state() {
	local p
	for p in tcp udp; do
		printf '%s: %s %s; ' "stream-$p" "$(kubectl -n steer get pod "stream-$p" -o jsonpath='{.status.phase} {.status.reason} {.status.startTime}' 2>&1)" "$(kubectl -n steer logs "stream-$p" 2>&1 | tail -n 1)"
	done
}
# steered_done: both steered flows' pods have ended.
steered_done() {
	local p
	for p in tcp udp; do
		case "$(kubectl -n steer get pod "stream-$p" -o jsonpath='{.status.phase}' 2>/dev/null)" in Succeeded | Failed) ;; *) return 1 ;; esac
	done
}
# steered_survived PUBLIC SECONDS: both steered flows kept one source, on
# PUBLIC, and were answered until their end, within the EKS suite's bounds
# (their path does not depend on the load balancer): UDP's longest gap
# under 5 s, TCP's under what its retransmission backoff makes of that.
steered_survived() {
	local p r udp_gap
	for p in udp tcp; do
		r="$(kubectl -n steer logs "stream-$p" | tail -n 1)"
		[[ "$p" == udp ]] && udp_gap="$(jq -r '.maxGapMs' <<<"$r")"
		jq -e --arg pub "$1:" --argjson end $((($2 - 3) * 1000)) --argjson udpgap "${udp_gap:-0}" \
			'(.partial | not) and (.sources | length) == 1 and (.sources[0] | startswith($pub)) and .lastMs >= $end and
				(if .proto == "udp" then .maxGapMs < 5000 else .err == null and .received == .sent and .maxGapMs < 2 * ($udpgap + 1000) + 1000 end)' <<<"$r" >/dev/null ||
			fail "the steered $p flow did not survive its gateway's death (UDP gap bound 5000 ms, TCP's 2 x (UDP gap + 1000) + 1000, as on EKS): $r; $(steered_state)"
		echo "steered $p: one source, $(jq -r '.sources[0]' <<<"$r"), $(jq -r '.received' <<<"$r") of $(jq -r '.sent' <<<"$r") answered, longest gap $(jq -r '.maxGapMs' <<<"$r") ms"
	done
	kubectl delete namespace steer --wait=false >/dev/null
}
# die_like_eks NODE: NODE's instance is terminated as EKS terminates one:
# its kubelet says at once that the node is shutting down, its gateway
# stops forwarding, and it goes on answering probes (EKS: some 15 s,
# measured) until it is gone. Here: the kubelet stops, the node's Ready
# condition says it is shutting down, the gateway namespace drops every
# forwarded packet (probes are answered before netfilter), and the node is
# killed 15 s later. A docker kill alone fails probes at once and leaves
# the node ready for 40 s: neither what a source node sees nor what the
# controller does on EKS.
die_like_eks() {
	local n="$1" now
	now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	docker exec "$n" systemctl stop kubelet
	kubectl patch node "$n" --subresource=status --type=strategic -p "{\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"False\",\"reason\":\"KubeletNotReady\",\"message\":\"node is shutting down\",\"lastHeartbeatTime\":\"$now\",\"lastTransitionTime\":\"$now\"}]}}" >/dev/null
	docker exec -i "$n" nsenter --net=/run/natterjack/netns/gateway nft -f - <<'NFT'
table inet njdying {
	chain forward {
		type filter hook forward priority -300; policy drop;
	}
}
NFT
	(
		sleep 15
		docker kill "$n" >/dev/null 2>&1
	) &
}
# die NODE: a state sync run's gateway node dies as DEATH says.
die() {
	if [[ "$death" == eks ]]; then
		die_like_eks "$1"
	else
		docker kill "$1" >/dev/null
	fi
}
# zone_a_spare NODE...: the first zone-a worker that is none of NODE...: with
# zone a's two gateways named, the only one left, where the steered flows
# start and the dead gateway's slot comes back.
zone_a_spare() {
	local i n
	for i in "${!workers[@]}"; do
		n="$(node "${workers[$i]}")"
		if [[ "${zones[$i]}" == zone-a && " $* " != *" $n "* ]]; then
			printf '%s' "$n"
			return
		fi
	done
}
[[ "$(whoami_from "$(node worker)")" == 198.51.100.200 ]] || fail "a node does not reach the fake internet through the fake NAT"
# at IPV4: where a client dials an IPv4 internet address: the address
# itself, or on IPv6 its NAT64 address, as DNS64 synthesizes it.
at() {
	if v6; then
		local a b c d
		IFS=. read -r a b c d <<<"$1"
		printf '[64:ff9b::%x:%x]' $((a << 8 | b)) $((c << 8 | d))
	else
		printf '%s' "$1"
	fi
}
if v6; then
	# The nodes' route table sends NAT64 to the VPC's NAT gateway, which
	# translates it to the node public address.
	cloud_ip6="$(docker inspect -f '{{.NetworkSettings.Networks.kind.GlobalIPv6Address}}' "$cloud")"
	[[ -n "$cloud_ip6" ]] || fail "the fake cloud has no IPv6 address on the kind network"
	for n in $(kind get nodes --name "$cluster"); do
		docker exec "$n" ip -6 route replace 64:ff9b::/96 via "$cloud_ip6"
	done
	whoami6_from() { docker exec "$1" curl -fsS -g --max-time 5 "http://$(at "$2")/"; }
	[[ "$(whoami6_from "$(node worker)" 203.0.113.1)" == 198.51.100.200 ]] ||
		fail "a node does not reach the fake internet through the fake NAT gateway's NAT64"
	# vpc_from SUBNET IPV4: what the internet host sees of the instance in
	# SUBNET reaching IPV4 by NAT64, through its route table's slot.
	vpc_from() { docker exec "$cloud" ip netns exec "vpc-$1" curl -fsS -g --max-time 5 "http://$(at "$2")/"; }
	vpc_from subnet-a 203.0.113.1 && fail "an instance reached the internet by NAT64 before any slot was attached"
	echo "nodes reach $(at 203.0.113.1) through the NAT gateway; the subnets' NAT64 routes are blackholes until their slots attach"
fi

step "images"
export KO_DOCKER_REPO=ko.local GOWORK=off VERSION=v0.0.0-e2e
platform="linux/$arch"
for c in controller agent natterjack; do
	(cd "$root" && ko build --local --platform="$platform" --base-import-paths --tags e2e "./cmd/$c" >/dev/null)
	kind load docker-image --name "$cluster" "ko.local/$c:e2e"
done
# Built for this platform alone: kind cannot load a multi-platform image
# whose other platforms the Docker host never pulled.
printf 'FROM %s\n' "$alpine" | docker build -q --provenance=false --platform="$platform" -t natterjack-e2e/alpine:test - >/dev/null
kind load docker-image --name "$cluster" natterjack-e2e/alpine:test
# The stream client in a pod of its own, for steered flows: state sync,
# a short pause, and failover.
mkdir -p "$work/stream-image"
cp "$work/fakecloud" "$work/stream-image/fakecloud"
printf 'FROM %s\nCOPY fakecloud /fakecloud\n' "$alpine" |
	docker build -q --provenance=false --platform="$platform" -t natterjack-e2e/stream:test -f - "$work/stream-image" >/dev/null
kind load docker-image --name "$cluster" natterjack-e2e/stream:test

step "install"
helm install "$release" "$root/charts/natterjack" -n "$ns" --create-namespace \
	--set clusterName=e2e --set controller.aws.region=us-east-1 \
	--set controller.image.repository=ko.local/controller --set controller.image.tag=e2e \
	--set agent.image.repository=ko.local/agent --set agent.image.tag=e2e \
	--set doctor.image.repository=ko.local/natterjack --set doctor.image.tag=e2e \
	--set images.pullPolicy=Never --set agent.selfTest.url=https://203.0.113.1/ \
	--set agent.selfTest.interval=5s --set agent.sendNextTunnelPort="$send_next"
ds="natterjack-$release-agent"
deploy="natterjack-$release-controller"
# Test only: the controller talks to the fake, and the agents trust its CA.
# An IPv6 kind pod has no IPv4 address (an EKS IPv6 pod has an egress-only
# one), so there the controller reaches the fake over IPv6.
endpoint="http://$cloud_ip:4566"
if v6; then endpoint="http://[$cloud_ip6]:4566"; fi
kubectl -n "$ns" set env "deploy/$deploy" AWS_ENDPOINT_URL_EC2="$endpoint" AWS_ENDPOINT_URL_ELASTIC_LOAD_BALANCING_V2="$endpoint" \
	AWS_ACCESS_KEY_ID=fake AWS_SECRET_ACCESS_KEY=fake AWS_EC2_METADATA_DISABLED=true >/dev/null
kubectl -n "$ns" create configmap fakecloud-ca --from-file=ca.crt="$work/out/ca.crt" >/dev/null
kubectl -n "$ns" patch ds "$ds" --type=json -p '[
  {"op": "add", "path": "/spec/template/spec/volumes/-", "value": {"name": "fakecloud-ca", "configMap": {"name": "fakecloud-ca"}}},
  {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-", "value": {"name": "fakecloud-ca", "mountPath": "/etc/fakecloud", "readOnly": true}},
  {"op": "add", "path": "/spec/template/spec/containers/0/env/-", "value": {"name": "SSL_CERT_FILE", "value": "/etc/fakecloud/ca.crt"}}
]' >/dev/null
if [[ "$cni" == calico ]]; then
	# Calico keeps its marks in 0xffff0000, over the agent's default bits.
	# The agents must say so, and steer once given bits of their own.
	mark_clash() {
		grep -q "table ip calico.*agent.markMask" <<<"$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
			-o jsonpath='{.items[*].status.conditions[?(@.type=="natterjack.io/dataplane-ready")].message}')"
	}
	eventually 180 "the agents report Calico's use of their mark bits" mark_clash
	helm upgrade "$release" "$root/charts/natterjack" -n "$ns" --reuse-values --set agent.markMask=0x00003f00 >/dev/null
fi
kubectl -n "$ns" rollout status "deploy/$deploy" --timeout=180s >/dev/null || fail "controllers did not roll out"
kubectl -n "$ns" rollout status "ds/$ds" --timeout=300s >/dev/null || fail "agents did not become ready"
# What the kernel says about every running agent, not what the chart asks
# for: exactly NET_ADMIN, SYS_ADMIN, PERFMON and BPF (bits 12, 21, 38, 39),
# seccomp filtering, and no way to gain privileges.
# shellcheck disable=SC2016 # expanded on the node, not here
agent_caps='for d in /proc/[0-9]*; do
	cmd="$(tr "\0" " " 2>/dev/null <"$d/cmdline")" || continue
	case "$cmd" in *ko-app/agent*--prepare*) ;; */ko-app/agent*) grep -E "^(CapEff|CapBnd|Seccomp|NoNewPrivs):" "$d/status"; exit 0 ;; esac
done
exit 1'
for n in $(kind get nodes --name "$cluster"); do
	got="$(docker exec "$n" sh -c "$agent_caps" | awk '{ printf "%s%s ", $1, $2 }')" || fail "no agent process on $n"
	[[ "$got" == "CapEff:000000c000201000 CapBnd:000000c000201000 NoNewPrivs:1 Seccomp:2 " ]] ||
		fail "the agent on $n runs with $got; want exactly NET_ADMIN, SYS_ADMIN, PERFMON and BPF, seccomp and no new privileges"
done
echo "every agent runs unprivileged: NET_ADMIN, SYS_ADMIN, PERFMON and BPF only, under seccomp, without new privileges"

step "slots"
nat64=""
if v6; then nat64="nat64: {enabled: true}"; fi
encrypt=""
if wg; then encrypt="tunnel: WireGuard"; fi
balanced=""
if lb; then balanced="routeMode: GatewayLoadBalancer
  gatewayLoadBalancer: {targetGroupARN: \"$tg_arn\"}"; fi
sync=""
if synced; then sync="stateSync: Enabled"; fi
kubectl apply -f - <<EOF >/dev/null
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata: {name: default}
spec:
  probe: {intervalMilliseconds: 200, failureThreshold: 5}
  $nat64
  $encrypt
  $balanced
  $sync
EOF
if v6; then
	prefix="$(kubectl get egresspool default -o jsonpath='{.spec.nat64.prefix}')"
	[[ "$prefix" == 64:ff9b::/96 ]] || fail "the pool's NAT64 prefix defaulted to \"$prefix\", not 64:ff9b::/96"
	# Every agent finds its node's IPv4 address and publishes it.
	node_ipv4() {
		local want got
		want="$(kind get nodes --name "$cluster" | wc -l | tr -d ' ')"
		got="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
			-o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="natterjack.io/node-ipv4")].status}={.status.conditions[?(@.type=="natterjack.io/node-ipv4")].message}{"\n"}{end}')"
		[[ "$(grep -cE '^True=([0-9]+\.){3}[0-9]+$' <<<"$got")" == "$want" ]]
	}
	eventually 120 "every agent publishes its node's IPv4 address" node_ipv4
	while read -r n published; do
		have="$(docker exec "$n" ip -4 -o addr show dev eth0 scope global | awk '{sub("/.*", "", $4); print $4}')"
		[[ "$published" == "$have" ]] || fail "$n's agent published $published, but the node's IPv4 address is $have"
		echo "$n: published $published"
	done < <(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
		-o jsonpath='{range .items[*]}{.spec.nodeName} {.status.conditions[?(@.type=="natterjack.io/node-ipv4")].message}{"\n"}{end}')
fi
slot() { kubectl get egresspool default -o jsonpath="{.status.slots[?(@.id==\"$1\")].$2}"; }
slot_is() { [[ "$(slot "$1" state)" == "$2" ]]; }
eventually 180 "eni-a1 active" slot_is eni-a1 Active
eventually 60 "eni-b1 active" slot_is eni-b1 Active
eventually 60 "eni-a9 quarantined" slot_is eni-a9 Quarantined
grep -q "source/destination check" <<<"$(slot eni-a9 reason)" || fail "eni-a9's reason does not name the failed check: $(slot eni-a9 reason)"
attached="$(fake_state)"
jq -e '.attached | has("eni-a9")' <<<"$attached" >/dev/null && fail "the quarantined slot was attached: $attached"
gw_a="$(slot eni-a1 node)"
gw_b="$(slot eni-b1 node)"
echo "gateways: zone-a $gw_a, zone-b $gw_b"
[[ " $(node worker) $(node worker2) $(node worker3) " == *" $gw_a "* ]] || fail "eni-a1 is on $gw_a, outside zone-a"
[[ " $(node worker4) $(node worker5) " == *" $gw_b "* ]] || fail "eni-b1 is on $gw_b, outside zone-b"
gw_ready() {
	[[ "$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector spec.nodeName="$1" \
		-o jsonpath='{.items[0].status.conditions[?(@.type=="natterjack.io/gateway-ready")].status}')" == True ]]
}
# The agents' metrics, for NAT64's checks, the load balancer's failure dump
# and state sync.
if v6 || lb || synced; then
	kubectl create serviceaccount -n "$ns" e2e-metrics >/dev/null
	kubectl create clusterrole e2e-metrics --verb=get --non-resource-url=/metrics >/dev/null
	kubectl create clusterrolebinding e2e-metrics --clusterrole=e2e-metrics --serviceaccount="${ns}:e2e-metrics" >/dev/null
	# agent_metric NODE NAME: the agent's samples of metric NAME on NODE.
	agent_metric() {
		docker exec "$1" curl -fsSk --max-time 5 -H "Authorization: Bearer $(kubectl create token -n "$ns" e2e-metrics --duration=10m)" \
			https://127.0.0.1:9751/metrics | grep "^$2"
	}
fi
eventually 120 "the zone-a gateway passes its self-test" gw_ready "$gw_a"
eventually 60 "the zone-b gateway passes its self-test" gw_ready "$gw_b"
if v6; then
	eventually 60 "eni-b9 quarantined" slot_is eni-b9 Quarantined
	grep -q "allows inbound traffic from outside the VPC" <<<"$(slot eni-b9 reason)" ||
		fail "eni-b9's reason does not name its open IPv6 rule: $(slot eni-b9 reason)"
	fake_state | jq -e '.attached | has("eni-b9")' >/dev/null && fail "the quarantined eni-b9 was attached: $(fake_state)"
	# A gateway of a translating pool is ready only once its NAT64 self-test
	# passed, and that test's packets went through the translator: before
	# any pod sends NAT64, each gateway's translator has carried both ways.
	translated() { # NODE DIRECTION: packets the translator on NODE carried in DIRECTION.
		agent_metric "$1" natterjack_agent_nat64_packets_total | awk -v d="direction=\"$2\"" 'index($0, d) {print $2}'
	}
	for gw in "$gw_a" "$gw_b"; do
		for d in ipv6_to_ipv4 ipv4_to_ipv6; do
			n="$(translated "$gw" "$d" || true)"
			[[ -n "$n" && "$n" != 0 ]] || fail "$gw is ready, but its translator carried no $d packets: the NAT64 self-test did not run through it"
		done
		echo "$gw: NAT64 self-test passed; translator $(translated "$gw" ipv6_to_ipv4) packets out, $(translated "$gw" ipv4_to_ipv6) back"
	done
fi

uninstall() {
	step "uninstall"
	kubectl delete egresspolicy -n app egress --ignore-not-found >/dev/null
	kubectl delete egresspool default --wait=true --timeout=120s >/dev/null || fail "the pool was not deleted"
	# Attachments only: a load balancer's target addresses stay on their
	# slots, as the Terraform module creates them.
	none_attached() { fake_state | jq -e '.attached | length == 0' >/dev/null; }
	eventually 120 "every slot is detached once the pool is gone" none_attached
	# Helm names the resource it could not delete only in its debug output.
	helm uninstall "$release" -n "$ns" --wait --cascade foreground --timeout 180s --debug >"$work/uninstall.log" 2>&1 ||
		fail "uninstall failed: $(grep -iE 'error|fail' "$work/uninstall.log" | tail -n 20)"
	# No table in any family (ip, ip6, inet), no link, and no rule at the
	# agent's priorities (1000-1002) or route in its tables (7700 on) in either
	# family.
	for n in $(kind get nodes --name "$cluster"); do
		if docker exec "$n" sh -c 'nft list tables; ip link; ip -4 rule; ip -6 rule; ip -4 route show table all; ip -6 route show table all' |
			grep -E 'natterjack|nj(gw|tun|wg|d0|64)|^100[0-2]:|table 77[0-9][0-9]\b'; then
			fail "$n still holds Natterjack kernel objects"
		fi
	done
	echo "PASS ($cni${mesh:+, $mesh}, $family${route_mode/direct/})"
}

# lb_checks proves the GatewayLoadBalancer route mode against the fake load
# balancer: every serving slot's target address is registered and passes
# the health check; the instance in subnet-a reaches the internet through
# zone a's gateways, its flows spread over both, and every reply came back
# through the load balancer as it accepts them; when a gateway dies without
# warning, its target address moves to the other gateway of the zone and
# new flows keep working within seconds; without state sync the address
# comes home once its slot serves again, and with it the slot stands by
# and takes both slots' addresses over when the other gateway dies too.
# shellcheck disable=SC2329 # its checks run through eventually
lb_checks() {
	step "gateway load balancer"
	eventually 180 "eni-a2 active" slot_is eni-a2 Active
	healthy() {
		local st ip
		st="$(fake_state)"
		for ip in "$@"; do
			jq -e --arg ip "$ip" '.targets[$ip] == "healthy"' <<<"$st" >/dev/null || return 1
		done
	}
	eventually 120 "the three target addresses registered and healthy" healthy 10.250.1.20 10.250.1.21 10.250.2.20
	holder() { fake_state | jq -r --arg ip "$1" '.secondary[$ip] // ""'; }
	drops() { fake_state | jq -r '.loadBalancerDrops // 0'; }
	# lb_from PORT: what the internet host saw, from a flow out of local PORT.
	lb_from() { docker exec "$cloud" ip netns exec vpc-subnet-a curl -fsS --max-time 5 --local-port "$1" http://203.0.113.1/; }
	local seen=() p got
	for p in $(seq 41001 41020); do
		got="$(lb_from "$p")" || fail "a flow from subnet-a's instance through the load balancer failed (port $p)"
		[[ "$got" == 198.51.100.11 || "$got" == 198.51.100.12 ]] || fail "a load-balanced flow left from $got, not a zone-a Elastic IP"
		seen+=("$got")
	done
	[[ " ${seen[*]} " == *" 198.51.100.11 "* && " ${seen[*]} " == *" 198.51.100.12 "* ]] ||
		fail "twenty flows all took one gateway: ${seen[*]}"
	[[ "$(drops)" == 0 ]] || fail "the load balancer dropped $(drops) replies: a gateway re-encapsulated one wrong"
	echo "twenty load-balanced flows left through both zone-a gateways; no reply dropped"

	# A TCP connection and a UDP flow through eni-a1's gateway stay open
	# across its death with state sync, and break without.
	local gw start ok gw2 src
	gw="$(slot eni-a1 node)" gw2="$(slot eni-a2 node)"
	if synced; then
		for s in eni-a1 eni-a2 eni-b1; do
			eventually 60 "$s's Elastic IP associated on its egress address" associated_is "eipalloc-$s" "$s"
		done
		eventually 120 "$gw syncs" sync_running "$gw"
		eventually 60 "$gw2 syncs" sync_running "$gw2"
		if [[ "$slot_sg" == untracked ]]; then
			for s in eni-a1 eni-a2 eni-b1; do
				eventually 60 "$s carries the untracked group while its gateway holds it" untracked_on "$s"
			done
			probe_slots vpc-subnet-a
		fi
	fi
	# With state sync the flows run until both of zone a's gateways have
	# died in turn, so that both takeovers are proven with them open.
	local secs=90
	if synced; then
		secs=$stream_secs
		# Two flows are steered, from a pod on zone a's third node, where
		# eni-a1 comes back.
		src="$(zone_a_spare "$gw" "$gw2")"
		[[ -n "$src" ]] || fail "zone a has no worker besides its gateways $gw and $gw2 for the steered flows"
		start_steered "$src" 198.51.100.11 $((secs + 180))
	fi
	start_streams vpc-subnet-a 203.0.113.1:7000 "$secs" 198.51.100.11
	if synced; then
		eventually 90 "$gw2 caches the flows of eni-a1's egress address" caches "$gw2" 4
		watch_invalid
	fi
	sleep 5

	# Without warning: the node serving eni-a1 dies.
	start=$(date +%s)
	if synced; then die "$gw"; else docker kill "$gw" >/dev/null; fi
	moved() { [[ "$(holder 10.250.1.20)" == eni-a2 ]]; }
	eventually 60 "eni-a1's target address moves to eni-a2" moved
	all_ok() {
		local p
		for p in $(seq 42001 42010); do
			[[ "$(lb_from "$p")" == 198.51.100.12 ]] || return 1
		done
	}
	if synced; then
		# Its egress address and Elastic IP go with its target address, and
		# new flows through either target address leave from either.
		eventually 60 "eni-a1's egress address moves with its target address" holder_is 10.250.1.30 eni-a2
		eventually 30 "its Elastic IP follows" associated_is eipalloc-eni-a1 eni-a2
		if [[ "$slot_sg" == untracked ]]; then
			eventually 30 "eni-a1's untracked group comes off once its node is dead" tracked_on eni-a1
		fi
	fi
	eventually 60 "new load-balanced flows work again, all through eni-a2" all_ok
	ok=$(($(date +%s) - start))
	echo "eni-a1's node died; its target address moved to eni-a2 and new flows worked again after ${ok}s"
	home() { [[ "$(holder 10.250.1.20)" == eni-a1 ]] && slot_is eni-a1 Active; }
	if synced; then
		# The slot comes back on another node of zone a, whose gateway gets
		# the flows from eni-a2 and stands by: its egress and target
		# addresses stay on eni-a2, which carries the flows.
		elsewhere() { [[ -n "$(slot eni-a1 node)" && "$(slot eni-a1 node)" != "$gw" ]]; }
		eventually 180 "eni-a1 moves to another node" elsewhere
		eventually 180 "eni-a1 stands by on $(slot eni-a1 node)" slot_is eni-a1 Standby
		[[ "$(holder 10.250.1.20)" == eni-a2 && "$(holder 10.250.1.30)" == eni-a2 ]] ||
			fail "eni-a1's target or egress address left eni-a2 for its standby slot"
		# The dead nodes stay down until the flows end (state_sync_checks).
		# Then eni-a2's gateway dies too: the standby takes both slots'
		# egress and target addresses over, with their flows.
		streams_done && fail "the flows ended before eni-a2 died: lengthen them"
		local gw3
		gw3="$(slot eni-a1 node)"
		start=$(date +%s)
		die "$gw2"
		both() {
			local ip
			for ip in 10.250.1.20 10.250.1.21 10.250.1.30 10.250.1.32; do
				[[ "$(holder "$ip")" == eni-a1 ]] || return 1
			done
			[[ "$(associated eipalloc-eni-a1)" == eni-a1 && "$(associated eipalloc-eni-a2)" == eni-a1 ]]
		}
		eventually 60 "eni-a1 takes both slots' egress and target addresses and Elastic IPs over" both
		eventually 120 "eni-a1 serves with them" slot_is eni-a1 Active
		eventually 60 "both target addresses healthy on eni-a1" healthy 10.250.1.20 10.250.1.21
		echo "eni-a2's node died; both slots' addresses were on eni-a1 after $(($(date +%s) - start))s"
		streams_done && fail "the flows ended before eni-a1 took over: lengthen them"
		steered_done && fail "the steered flows ended before eni-a1 took over: lengthen them: $(steered_state)"
		eventually $((secs + 60)) "the long flows finish" streams_done
		streams_survived 198.51.100.11 "$secs"
		eventually 240 "the steered flows finish" steered_done
		steered_survived 198.51.100.11 $((secs + 180))
		took_over 10.250.1.30 2
		no_invalid "$gw3"
		if [[ "$slot_sg" == untracked ]]; then
			eventually 30 "eni-a2's untracked group comes off once its node is dead" tracked_on eni-a2
			no_untracked_moves
		fi
		docker start "$gw" "$gw2" >/dev/null
		eventually 180 "eni-a2 stands by again" slot_is eni-a2 Standby
		echo "eni-a1 serves on $gw3 with both slots' addresses; eni-a2 stands by on $(slot eni-a2 node)"
	else
		eventually $((secs + 60)) "the long flows finish" streams_done
		streams_broke "$secs"
		docker start "$gw" >/dev/null
		eventually 300 "eni-a1 serves again and its target address comes home" home
		eventually 60 "eni-a1's target address healthy again" healthy 10.250.1.20
		echo "eni-a1 serves on $(slot eni-a1 node) with its target address again"
	fi
}

# state_sync_checks proves state sync in Direct mode: zone a's two gateways
# sync over mutual TLS; a TCP connection and a UDP flow from the instance
# behind eni-a1's route (IPv4, or NAT64 on an IPv6 cluster) keep their
# public address and port and go on when eni-a1's gateway dies without
# warning, because eni-a1's egress address, its Elastic IP and the route
# move to eni-a2, whose gateway commits the flows it synced first; eni-a1's
# slot comes back on another node and stands by, holding nothing; and when
# eni-a2's gateway dies too, the standby takes both addresses, their
# Elastic IPs and the route, and the flows go on through it.
# shellcheck disable=SC2329 # its checks run through eventually
state_sync_checks() {
	step "state sync"
	local inst table gw gw2 start s x y src
	inst=vpc-subnet-a-private table=defaults
	if v6; then inst=vpc-subnet-a table=nat64; fi
	route() { fake_state | jq -r --arg s "${inst#vpc-}" ".${table}[\$s] // \"\""; }
	route_on() { [[ "$(route)" == "$1" ]]; }
	routed_from() { [[ "$(docker exec "$cloud" ip netns exec "$inst" curl -fsS -g --max-time 5 "http://$(at 203.0.113.1)/")" == "$1" ]]; }
	eventually 180 "eni-a2 active" slot_is eni-a2 Active
	for s in eni-a1 eni-a2 eni-b1; do
		eventually 60 "$s's Elastic IP associated on its egress address, as the Terraform module leaves it to the controller" associated_is "eipalloc-$s" "$s"
	done
	# The route starts on eni-a1, or on eni-a2 when the controller moved it
	# there while eni-a1's gateway was still coming up: x is the slot it is
	# on, y the other.
	declare -A egress=([eni-a1]=10.250.1.30 [eni-a2]=10.250.1.32) public=([eni-a1]=198.51.100.11 [eni-a2]=198.51.100.12)
	x="$(route)"
	case "$x" in eni-a1) y=eni-a2 ;; eni-a2) y=eni-a1 ;; *) fail "the instance's route is on \"$x\", not a zone-a slot" ;; esac
	eventually 60 "the instance behind $x's route leaves from its Elastic IP" routed_from "${public[$x]}"
	gw="$(slot "$x" node)" gw2="$(slot "$y" node)"
	eventually 120 "$gw syncs" sync_running "$gw"
	eventually 60 "$gw2 syncs" sync_running "$gw2"
	if [[ "$slot_sg" == untracked ]]; then
		for s in "$x" "$y" eni-b1; do
			eventually 60 "$s carries the untracked group while its gateway holds it" untracked_on "$s"
		done
		probe_slots "$inst"
	fi
	# The flows run until both gateways have died in turn. Two of them are
	# steered, from a pod on zone a's third node, where the slot comes back
	# to stand by.
	src="$(zone_a_spare "$gw" "$gw2")"
	[[ -n "$src" ]] || fail "zone a has no worker besides its gateways $gw and $gw2 for the steered flows"
	start_steered "$src" "${public[$x]}" $((stream_secs + 180))
	start_streams "$inst" "$(at 203.0.113.1):7000" "$stream_secs" "${public[$x]}"
	eventually 90 "$gw2 caches the flows of $x's egress address" caches "$gw2" 4
	watch_invalid
	sleep 5

	start=$(date +%s)
	echo "$gw dies (DEATH=$death)"
	die "$gw"
	eventually 60 "$x's egress address moves to $y" holder_is "${egress[$x]}" "$y"
	eventually 30 "its Elastic IP follows" associated_is "eipalloc-$x" "$y"
	eventually 30 "the route goes with it, not across zones" route_on "$y"
	echo "$x's node died; its egress address, Elastic IP and route were on $y after $(($(date +%s) - start))s"
	if [[ "$slot_sg" == untracked ]]; then
		eventually 30 "$x's untracked group comes off once its node is dead" tracked_on "$x"
		echo "$x's untracked group came off $(($(date +%s) - start))s after its node died"
	fi
	# New flows leave from the stand-in's own address, while it stands in.
	eventually 30 "new routed flows leave through $y" routed_from "${public[$y]}"

	# Kubernetes notices the dead node and the slot moves to another node
	# of zone a, whose gateway gets the stand-in's flows (StateSyncPending)
	# and stands by: its egress address, Elastic IP and route stay on the
	# stand-in, which carries the flows. The flows run throughout.
	elsewhere() { [[ -n "$(slot "$x" node)" && "$(slot "$x" node)" != "$gw" ]]; }
	eventually 180 "$x moves to another node" elsewhere
	eventually 180 "$x stands by on $(slot "$x" node)" slot_is "$x" Standby
	holder_is "${egress[$x]}" "$y" || fail "$x's egress address left $y for its standby slot"
	route_on "$y" || fail "the route left $y for $x's standby slot"
	echo "$x stands by on $(slot "$x" node), its egress address, Elastic IP and route still on $y, $(($(date +%s) - start))s after its node died"
	# The dead nodes stay down until the flows end: a slot coming back on
	# one would take a lost gateway's node address, and a source node lets
	# the steered flows of a gateway whose address another takes go.

	# Then the stand-in dies too: the standby takes both addresses over,
	# with the flows of both, and the route goes with them. Its first
	# self-test with them fails, as one did on EKS while an address moved:
	# it holds the addresses with the flows, so the route stays with it.
	streams_done && fail "the flows ended before $y died: lengthen them"
	local gw3
	gw3="$(slot "$x" node)"
	fail_self_tests "${public[$x]}" 1
	start=$(date +%s)
	echo "$gw2 dies (DEATH=$death)"
	die "$gw2"
	eventually 60 "$x takes its own egress address back over from $y" holder_is "${egress[$x]}" "$x"
	eventually 60 "and $y's" holder_is "${egress[$y]}" "$x"
	eventually 30 "their Elastic IPs follow" associated_is "eipalloc-$x" "$x"
	eventually 30 "$y's Elastic IP follows" associated_is "eipalloc-$y" "$x"
	eventually 30 "the route goes with them" route_on "$x"
	eventually 120 "$x serves with both addresses" slot_is "$x" Active
	echo "$gw2 died; both egress addresses, their Elastic IPs and the route were on $x after $(($(date +%s) - start))s"
	echo "$x's gateway self-tests failed on purpose as it took over: $((1 - $(self_test_faults_left "${public[$x]}"))) of 1"
	eventually 30 "new routed flows leave through $x" routed_from "${public[$x]}"
	streams_done && fail "the flows ended before $x took over: lengthen them"
	steered_done && fail "the steered flows ended before $x took over: lengthen them: $(steered_state)"
	eventually $((stream_secs + 60)) "the long flows finish" streams_done
	streams_survived "${public[$x]}" "$stream_secs"
	eventually 240 "the steered flows finish" steered_done
	steered_survived "${public[$x]}" $((stream_secs + 180))
	took_over "${egress[$x]}" 2
	no_invalid "$gw3"
	if [[ "$slot_sg" == untracked ]]; then
		eventually 30 "$y's untracked group comes off once its node is dead" tracked_on "$y"
		no_untracked_moves
	fi
	docker start "$gw" "$gw2" >/dev/null
	[[ -z "$(kubectl get egresspool default -o jsonpath='{.metadata.annotations.natterjack\.io/moved-routes}')" ]] ||
		fail "the pool still remembers the route once it is back with its own slot's address"
	eventually 180 "$y stands by again" slot_is "$y" Standby
	echo "$x serves on $gw3 with both egress addresses and the route; $y stands by on $(slot "$y" node)"
}

if lb; then
	lb_checks
	uninstall
	exit 0
fi
if synced; then
	state_sync_checks
	uninstall
	exit 0
fi
step "traffic"
# A selected and an unselected pod on a non-gateway worker in each zone.
pick() {
	local zone="$1" skip="$2" i
	for i in "${!workers[@]}"; do
		[[ "${zones[$i]}" == "$zone" && "$(node "${workers[$i]}")" != "$skip" ]] && {
			node "${workers[$i]}"
			return
		}
	done
}
pod_a="$(pick zone-a "$gw_a")"
pod_b="$(pick zone-b "$gw_b")"
kubectl create namespace app >/dev/null
case "$mesh" in
istio) kubectl label namespace app istio-injection=enabled >/dev/null ;;
ambient) kubectl label namespace app istio.io/dataplane-mode=ambient >/dev/null ;;
linkerd) kubectl annotate namespace app linkerd.io/inject=enabled >/dev/null ;;
esac
kubectl -n app create configmap fakecloud-ca --from-file=ca.crt="$work/out/ca.crt" >/dev/null
run_pod() {
	kubectl -n app apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, labels: {egress: "$3"}}
spec:
  nodeName: $2
  terminationGracePeriodSeconds: 0
  containers:
    - name: c
      image: natterjack-e2e/alpine:test
      imagePullPolicy: Never
      command: [sleep, infinity]
      volumeMounts: [{name: ca, mountPath: /etc/fakecloud}]
  volumes: [{name: ca, configMap: {name: fakecloud-ca}}]
EOF
}
run_pod steered-a "$pod_a" "yes"
run_pod steered-b "$pod_b" "yes"
run_pod plain-a "$pod_a" "no"
kubectl -n app wait pod --all --for=condition=Ready --timeout=300s >/dev/null || fail "test pods did not start"
# The mesh must really have taken the pods' traffic, or the test proves
# nothing about it.
containers() { kubectl -n app get pod "$1" -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}'; }
meshed() {
	case "$mesh" in
	istio) grep -qw istio-proxy <<<"$(containers "$1")" ;;
	ambient) [[ "$(kubectl -n app get pod "$1" -o jsonpath='{.metadata.annotations.ambient\.istio\.io/redirection}')" == enabled ]] ;;
	linkerd) grep -qw linkerd-proxy <<<"$(containers "$1")" ;;
	esac
}
if [[ -n "$mesh" ]]; then
	for p in steered-a steered-b plain-a; do meshed "$p" || fail "$p is not in the $mesh mesh"; done
fi
if v6; then
	for p in steered-a steered-b plain-a; do
		ips="$(kubectl -n app get pod "$p" -o jsonpath='{.status.podIPs[*].ip}')"
		[[ "$ips" == *:* && "$ips" != *.* ]] || fail "$p has addresses $ips, not IPv6 alone"
	done
	echo "the test pods have IPv6 addresses alone: $(kubectl -n app get pods -o jsonpath='{.items[*].status.podIP}')"
fi
# 64:ff9b::cb00:710c/126 is 203.0.113.12-15 in the NAT64 prefix.
excluded="203.0.113.0/30"
if v6; then excluded="$excluded, 64:ff9b::cb00:710c/126"; fi
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata: {name: egress, namespace: app}
spec:
  poolName: default
  podSelector: {matchLabels: {egress: "yes"}}
  excludedCIDRs: [$excluded]
EOF
# 203.0.113.0/30 holds the internet host, so it is excluded; the HTTPS
# check goes through the same host's 203.0.113.1 and must therefore leave
# unsteered. A second address on the host is not excluded.
docker exec "$cloud" ip netns exec internet ip addr add 203.0.113.9/24 dev eth0
http() { kubectl -n app exec "$1" -c c -- wget -qO- -T 5 "http://$(at "$2")/"; }
from_is() { [[ "$(http "$1" "$2")" == "$3" ]]; }
eventually 60 "steered-a leaves from zone-a's Elastic IP" from_is steered-a 203.0.113.9 198.51.100.11
eventually 30 "steered-b leaves from zone-b's Elastic IP" from_is steered-b 203.0.113.9 198.51.100.21
from_is plain-a 203.0.113.9 198.51.100.200 || fail "an unselected pod was steered: $(http plain-a 203.0.113.9)"
from_is steered-a 203.0.113.1 198.51.100.200 || fail "an excluded destination was steered: $(http steered-a 203.0.113.1)"
[[ "$(whoami_from "$pod_a")" == 198.51.100.200 ]] || fail "node traffic was steered without nodeTraffic"
echo "steered-a: $(http steered-a 203.0.113.9), steered-b: $(http steered-b 203.0.113.9), plain-a: $(http plain-a 203.0.113.9)"
if wg; then
	# The pool encrypts: steered flows leave the source node through its
	# WireGuard device to the gateway.
	wg_tx() { docker exec "$pod_a" sh -c 'cat /sys/class/net/njw-*/statistics/tx_bytes 2>/dev/null' | awk '{ s += $1 } END { print s + 0 }'; }
	before="$(wg_tx)"
	for _ in 1 2 3 4 5; do from_is steered-a 203.0.113.9 198.51.100.11 || fail "steered-a did not leave from zone-a's Elastic IP over WireGuard"; done
	sent=$(($(wg_tx) - before))
	((sent >= 1000)) || fail "five steered requests sent ${sent} bytes through $pod_a's WireGuard devices"
	echo "five steered requests crossed $pod_a's WireGuard devices (${sent} bytes)"
fi
# The tunnel's next port (nj1) carries the steered traffic exactly when
# sending to it is on, which takes a GENEVE pool: the gateway received
# there from the source, or nothing at all.
next_rx="$(docker exec "$gw_a" cat /sys/class/net/nj1/statistics/rx_packets 2>/dev/null || echo 0)"
if [[ "$send_next" == true ]] && ! wg; then
	((next_rx > 0)) || fail "sending to the next tunnel port is on, but $gw_a received nothing on nj1"
	echo "the tunnel used the next port: $gw_a received $next_rx packets on nj1"
else
	((next_rx == 0)) || fail "sending to the next tunnel port is off, but $gw_a received $next_rx packets on nj1"
	echo "the tunnel kept to its first port: nothing on $gw_a's nj1"
fi
if wg; then
	# WireGuard to the gateway's next port, redirected to its device, exactly
	# when sending to next ports is on: the gateway's flows from the nodes
	# show it. Handshakes made before the gateway published the port may
	# still be on the first, so only the next port is counted.
	wg_next="$(docker exec "$gw_a" conntrack -L -p udp --orig-port-dst 51881 2>/dev/null | grep -c 'dport=51881')" || wg_next=0
	if [[ "$send_next" == true ]]; then
		((wg_next > 0)) || fail "sending to next ports is on, but no node sent WireGuard to $gw_a's port 51881"
		echo "WireGuard used the next port: $wg_next flows to $gw_a's 51881"
	else
		((wg_next == 0)) || fail "sending to next ports is off, but $wg_next flows reached $gw_a's WireGuard port 51881"
		echo "WireGuard kept to its first port: no flow to $gw_a's 51881"
	fi
fi
if v6; then
	[[ "$(whoami6_from "$pod_a" 203.0.113.9)" == 198.51.100.200 ]] || fail "a node's NAT64 traffic was steered without nodeTraffic"
	# 203.0.113.13 is excluded by its IPv6 NAT64 range alone.
	docker exec "$cloud" ip netns exec internet ip addr add 203.0.113.13/24 dev eth0
	from_is steered-a 203.0.113.13 198.51.100.200 || fail "an excluded NAT64 range was steered: $(http steered-a 203.0.113.13)"
	# 10.99.0.1, a private address, answers on the internet host; the NAT
	# gateway reaches it, but no gateway may: RFC 6052 forbids translating
	# the well-known prefix to a private address.
	docker exec "$cloud" ip netns exec internet ip addr add 10.99.0.1/32 dev eth0
	docker exec "$cloud" ip route add 10.99.0.1/32 via 203.0.113.1
	from_is steered-a 10.99.0.1 198.51.100.200 || fail "NAT64 to a private address was steered: $(http steered-a 10.99.0.1)"

	step "routed NAT64"
	# An instance in each subnet, outside the cluster, reaches the internet
	# through its route table's slot: the gateway takes NAT64 from the VPC's
	# IPv6 block and answers through the subnet router at fe80:ec2::1.
	vpc_is() { [[ "$(vpc_from "$1" "$2")" == "$3" ]]; }
	eventually 30 "the instance in subnet-a leaves from zone-a's Elastic IP" vpc_is subnet-a 203.0.113.9 198.51.100.11
	eventually 30 "the instance in subnet-b leaves from zone-b's Elastic IP" vpc_is subnet-b 203.0.113.9 198.51.100.21
	if got="$(vpc_from subnet-a 10.99.0.1 2>&1)"; then
		fail "a gateway translated routed NAT64 to a private address: $got"
	fi
	echo "subnet-a: $(vpc_from subnet-a 203.0.113.9), subnet-b: $(vpc_from subnet-b 203.0.113.9); NAT64 to a private address dropped ($got)"

	step "node traffic"
	# With node traffic selected, a node's own IPv4 flows and its NAT64
	# flows both leave from its zone's Elastic IP.
	kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: ClusterEgressPolicy
metadata: {name: nodes}
spec:
  poolName: default
  nodeTraffic: true
EOF
	node_from_is() { [[ "$(docker exec "$1" curl -fsS --max-time 5 http://203.0.113.9/)" == "$2" ]]; }
	node6_from_is() { [[ "$(whoami6_from "$1" 203.0.113.9)" == "$2" ]]; }
	eventually 60 "a zone-a node's IPv4 flows leave from zone-a's Elastic IP" node_from_is "$pod_a" 198.51.100.11
	eventually 60 "a zone-a node's NAT64 flows leave from zone-a's Elastic IP" node6_from_is "$pod_a" 198.51.100.11
	eventually 60 "a zone-b node's NAT64 flows leave from zone-b's Elastic IP" node6_from_is "$pod_b" 198.51.100.21
	kubectl delete clusteregresspolicy nodes >/dev/null
	eventually 60 "a node's IPv4 flows leave unsteered once the policy is gone" node_from_is "$pod_a" 198.51.100.200
	eventually 60 "a node's NAT64 flows leave unsteered once the policy is gone" node6_from_is "$pod_a" 198.51.100.200
	echo "node traffic: IPv4 and NAT64 left from each zone's Elastic IP, and unsteered again once the policy was gone"
fi

step "agent restart"
# restart_flows NODE: the stream's flows on NODE, in its host and, if it has
# one, its gateway namespace, as conntrack sees them.
restart_flows() {
	docker exec "$1" sh -c "conntrack -L 2>/dev/null | grep -F 203.0.113.9 || true"
	if docker exec "$1" test -e /run/natterjack/netns/gateway 2>/dev/null; then
		echo "(gateway namespace)"
		docker exec "$1" nsenter --net=/run/natterjack/netns/gateway sh -c "conntrack -L 2>/dev/null | grep -F 203.0.113.9 || true"
	fi
}
# restart_diag: what a connection that died in a restart left behind: its
# flows before and now on the source and gateway nodes, and the logs of
# every agent, the replaced ones included.
restart_diag() {
	local n p
	for n in "$pod_a" "$gw_a" "$pod_b" "$gw_b"; do
		printf -- '--- flows on %s before the restart\n%s\n--- and now\n' "$n" "$(cat "$work/flows-before-$n" 2>/dev/null)" >&2
		restart_flows "$n" >&2 || true
	done
	for p in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o name); do
		printf -- '--- %s (previous container, then current)\n' "$p" >&2
		kubectl -n "$ns" logs "$p" --previous --tail=200 >&2 2>/dev/null || true
		kubectl -n "$ns" logs "$p" --tail=200 >&2 || true
	done
	# A reset the internet host sent names the address it saw the
	# connection's packet come from: zone-a's Elastic IP, zone-b's, or the
	# node's own NAT.
	printf -- '--- resets the internet host sent\n' >&2
	docker exec "$cloud" tcpdump -nn -tttt -r /fakecloud/resets.pcap >&2 2>/dev/null || true
	for f in "$work"/agent-log-*; do
		[[ -e "$f" ]] || continue
		printf -- '--- %s, followed through the restart\n' "${f#"$work"/agent-log-}" >&2
		tail -n 200 "$f" >&2
	done
}
# Every reset the internet host sends, for the diagnostics.
docker exec -d "$cloud" ip netns exec internet tcpdump -nn -U -i eth0 -w /fakecloud/resets.pcap 'tcp[tcpflags] & tcp-rst != 0'
for ((round = 1; round <= loops; round++)); do
	echo "agent restart, round $round"
	in_restart=1
	# This round's flows replace the last round's, so a failure before they
	# are recorded shows none rather than the last round's.
	rm -f "$work"/flows-before-*
	# Follow every agent's log through the restart: a replaced pod's log is
	# gone with the pod.
	rm -f "$work"/agent-log-*
	followers=()
	for p in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.name}'); do
		kubectl -n "$ns" logs -f "$p" >"$work/agent-log-$p" 2>&1 &
		followers+=($!)
	done
	# Every agent restarts, as in an upgrade. The gateways' kernel state stays,
	# so the slots stay where they are, connections through them live on, and
	# new flows keep leaving from their own zone's Elastic IP throughout.
	# stream sends a line every 200ms; wget gives up after 3s without one.
	stream() {
		# exec: the background job is kubectl itself, so killing it ends the
		# stream instead of leaving it writing into the next round's file.
		exec kubectl -n app exec "$1" -c c -- wget -qO- -T 3 "http://$(at 203.0.113.9)/stream?seconds=900" \
			>"$work/stream-$1.out" 2>"$work/stream-$1.err"
	}
	lines() { wc -l <"$work/stream-$1.out" | tr -d ' '; }
	# Last round's output would pass the start check before the new stream
	# truncates it.
	rm -f "$work"/stream-steered-*
	stream steered-a &
	stream_a=$!
	stream steered-b &
	stream_b=$!
	eventually 30 "steered-a's stream started" test -s "$work/stream-steered-a.out"
	eventually 30 "steered-b's stream started" test -s "$work/stream-steered-b.out"
	# The streams' own flows, now that they exist, in both zones.
	for n in "$pod_a" "$gw_a" "$pod_b" "$gw_b"; do restart_flows "$n" >"$work/flows-before-$n" 2>&1 || true; done
	old_agents="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.uid}')"
	kubectl -n "$ns" rollout restart "ds/$ds" >/dev/null
	kubectl -n "$ns" rollout status "ds/$ds" --timeout=600s >/dev/null &
	rollout=$!
	checks=0
	while kill -0 "$rollout" 2>/dev/null; do
		for s in "eni-a1 $gw_a" "eni-b1 $gw_b"; do
			read -r id want <<<"$s"
			[[ "$(slot "$id" state)" == Active && "$(slot "$id" node)" == "$want" ]] ||
				fail "$id left $want during the restart: $(slot "$id" state) on $(slot "$id" node)"
		done
		from_is steered-a 203.0.113.9 198.51.100.11 || fail "a new flow from steered-a left zone-a's Elastic IP during the restart: $(http steered-a 203.0.113.9)"
		from_is steered-b 203.0.113.9 198.51.100.21 || fail "a new flow from steered-b left zone-b's Elastic IP during the restart: $(http steered-b 203.0.113.9)"
		checks=$((checks + 1))
		sleep 1
	done
	wait "$rollout" || fail "the agents did not roll out again"
	for uid in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.uid}'); do
		[[ " $old_agents " != *" $uid "* ]] || fail "agent pod $uid was not restarted"
	done
	eventually 120 "the zone-a gateway passes its self-test after the restart" gw_ready "$gw_a"
	eventually 60 "the zone-b gateway passes its self-test after the restart" gw_ready "$gw_b"
	for p in steered-a steered-b; do
		before="$(lines "$p")"
		sleep 3
		pid=stream_${p#steered-}
		kill -0 "${!pid}" 2>/dev/null || { fail "$p's connection through its gateway ended in the restart: $(tail -n 2 "$work/stream-$p.out") $(cat "$work/stream-$p.err")"; }
		(($(lines "$p") > before)) || { fail "$p's connection through its gateway stalled after the restart"; }
	done
	grep -aqv '^198\.51\.100\.11 ' "$work/stream-steered-a.out" && { fail "steered-a's connection changed address: $(grep -av '^198\.51\.100\.11 ' "$work/stream-steered-a.out" | head -n 1)"; }
	grep -aqv '^198\.51\.100\.21 ' "$work/stream-steered-b.out" && { fail "steered-b's connection changed address: $(grep -av '^198\.51\.100\.21 ' "$work/stream-steered-b.out" | head -n 1)"; }
	kill "$stream_a" "$stream_b" "${followers[@]}" 2>/dev/null || true
	wait "$stream_a" "$stream_b" "${followers[@]}" 2>/dev/null || true
	in_restart=""
	echo "every agent restarted; slots stayed put through $checks checks, and both connections lived on ($(lines steered-a) and $(lines steered-b) lines)"
done

step "short pause"
# The zone-a gateway stalls for 2.5 s, longer than the probes' window
# (200ms x 5) and shorter than the pool's flush delay (5 s by default): a
# node in zone a stops sending it new flows, but the flows it steered there
# keep their route, and go on through it, from the same public address,
# once it answers again. The stall drops every tunnel packet the gateway's
# node receives, probes and flows alike, ahead of conntrack: a paused
# container would not do, since the gateway answers probes and forwards in
# its kernel.
# down_seen NODE: the agent on NODE published a gateway as down.
down_seen() {
	[[ -n "$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector spec.nodeName="$1" \
		-o jsonpath='{.items[0].status.conditions[?(@.type=="natterjack.io/gateways-down")].message}')" ]]
}
down_seen "$pod_a" && fail "the agent on $pod_a sees a gateway down before the pause"
start_steered "$pod_a" 198.51.100.11 25
sleep 3
docker exec -i "$gw_a" nft -f - <<'NFT'
table inet njpause {
	chain in {
		type filter hook prerouting priority -400; policy accept;
		udp dport { 6081, 6181, 51871, 51881 } drop
	}
}
NFT
sleep 2.5
docker exec "$gw_a" nft delete table inet njpause
# The agent publishes a gateway it saw down for 10 s after it is back.
eventually 8 "the agent on $pod_a saw $gw_a down in the pause" down_seen "$pod_a"
eventually 60 "the steered flows finish" steered_done
steered_survived 198.51.100.11 25
eventually 60 "the zone-a gateway serves again after the pause" gw_ready "$gw_a"
echo "a 2.5 s pause of the zone-a gateway, seen down by the source node, ended none of its open flows"

step "failover"
# The zone-a gateway node dies without warning. Within the probes' window
# (200ms x 5) new flows from zone-a take zone-b's gateway; the slot then
# moves to another zone-a node once Kubernetes marks the dead node not
# ready, and flows come back to zone-a's Elastic IP.
#
# A steered TCP connection through it cannot go on from zone b's address,
# and the fake VPC drops the server's reset to zone b's slot, which never
# saw the connection start: the source node resets it itself, at its next
# packet. A steered UDP flow is steered to zone b and goes on. A steered
# connection through zone b's gateway, open meanwhile, is untouched.
start_steered "$pod_a" 198.51.100.11 60
kubectl -n app exec steered-b -c c -- wget -qO- -T 30 "http://$(at 203.0.113.9)/stream?seconds=120" \
	>"$work/failover-b.out" 2>"$work/failover-b.err" &
unrelated=$!
eventually 30 "steered-b's stream started" test -s "$work/failover-b.out"
# steered_reset: the TCP connection through the dead gateway was reset
# within 15 s of its last answer (the probes' second, the flush delay if
# any, and the client's retransmission backoff), and the UDP flow went on
# from zone b's address once flushed.
steered_reset() {
	local tcp udp
	tcp="$(kubectl -n steer logs stream-tcp | tail -n 1)"
	jq -e '(.partial | not) and (.err // "" | test("connection reset by peer")) and .errMs - .lastMs <= 15000' <<<"$tcp" >/dev/null ||
		fail "the steered TCP connection through the dead gateway was not reset within 15 s of its last answer: $tcp; $(steered_state)"
	udp="$(kubectl -n steer logs stream-udp | tail -n 1)"
	# Answered from zone b for 10 s after the flush. Not to its end: the
	# dead slot comes back on another zone-a node within the stream, which
	# may be the stream's own node.
	jq -e '(.partial | not) and (.sources | map(startswith("198.51.100.21:")) | any) and .lastMs >= .maxGapAtMs + .maxGapMs + 10000' <<<"$udp" >/dev/null ||
		fail "the steered UDP flow through the dead gateway was not steered to zone b: $udp; $(steered_state)"
	echo "steered TCP reset $(($(jq -r '.errMs - .lastMs' <<<"$tcp"))) ms after its last answer ($(jq -r .err <<<"$tcp")); steered UDP went on from $(jq -r '.sources | join(" then ")' <<<"$udp")"
	kubectl delete namespace steer --wait=false >/dev/null
}
if ! v6; then
	# Without state sync, a routed instance's open flows break with their
	# gateway: their next packets leave from zone b's address.
	routed4() { docker exec "$cloud" ip netns exec vpc-subnet-a-private curl -fsS --max-time 5 http://203.0.113.1/; }
	routed4_is() { [[ "$(routed4)" == "$1" ]]; }
	eventually 60 "the instance behind eni-a1's route leaves from its Elastic IP" routed4_is 198.51.100.11
	start_streams vpc-subnet-a-private 203.0.113.1:7000 60 198.51.100.11
	sleep 5
fi
start=$(date +%s)
docker kill "$gw_a" >/dev/null
eventually 30 "steered-a falls back to zone-b's gateway" from_is steered-a 203.0.113.9 198.51.100.21
fallback=$(($(date +%s) - start))
# The probes need about a second; the rest of the bound is the exec and
# the client's own timeout.
((fallback <= 10)) || fail "new flows took ${fallback}s to leave the dead gateway"
if v6; then
	# Route-table traffic: agents in two zones see the dead gateway, and the
	# controller repoints subnet-a's NAT64 route at a serving slot. Zone a
	# has no other usable slot, so the route crosses to zone b's until
	# eni-a1 serves again; Kubernetes has not yet noticed the dead node.
	eventually 30 "subnet-a's routed NAT64 survives through zone-b's slot" vpc_is subnet-a 203.0.113.9 198.51.100.21
	routed=$(($(date +%s) - start))
	((routed <= 15)) || fail "routed NAT64 took ${routed}s to leave the dead gateway"
	echo "routed NAT64 from subnet-a moved to zone-b's slot after ${routed}s"
fi
if ! v6; then
	eventually 90 "the long flows finish" streams_done
	streams_broke 60
fi
eventually 120 "the steered flows through the dead gateway finish" steered_done
steered_reset
before="$(wc -l <"$work/failover-b.out")"
sleep 3
kill -0 "$unrelated" 2>/dev/null || fail "steered-b's connection through zone b ended in zone a's failover: $(tail -n 2 "$work/failover-b.out") $(cat "$work/failover-b.err")"
(($(wc -l <"$work/failover-b.out") > before)) || fail "steered-b's connection through zone b stalled in zone a's failover"
grep -aqv '^198\.51\.100\.21 ' "$work/failover-b.out" && fail "steered-b's connection changed address in zone a's failover: $(grep -av '^198\.51\.100\.21 ' "$work/failover-b.out" | head -n 1)"
kill "$unrelated" 2>/dev/null || true
wait "$unrelated" 2>/dev/null || true
echo "steered-b's connection through zone b went on through zone a's failover ($(wc -l <"$work/failover-b.out" | tr -d ' ') lines)"
moved() { [[ "$(slot eni-a1 state)" == Active && "$(slot eni-a1 node)" != "$gw_a" ]]; }
eventually 240 "eni-a1 moves off the dead node" moved
eventually 120 "steered-a leaves from the same Elastic IP" from_is steered-a 203.0.113.9 198.51.100.11
echo "new flows left through zone-b after ${fallback}s; eni-a1 moved from $gw_a to $(slot eni-a1 node), zone-a's Elastic IP back after $(($(date +%s) - start))s"
if v6; then
	# Once eni-a1 serves again, on its new node, the route returns to its
	# zone.
	eventually 60 "the instance in subnet-a leaves through zone-a's slot again" vpc_is subnet-a 203.0.113.9 198.51.100.11
	vpc_is subnet-b 203.0.113.9 198.51.100.21 || fail "the instance in subnet-b lost its route: $(vpc_from subnet-b 203.0.113.9)"
	echo "routed NAT64 back on eni-a1, now on $(slot eni-a1 node)"
fi
docker start "$gw_a" >/dev/null

uninstall
