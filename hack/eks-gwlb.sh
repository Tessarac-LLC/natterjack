#!/usr/bin/env bash
# Runs Natterjack's GatewayLoadBalancer route mode on a real EKS cluster:
# test/eks applied with TF_VAR_route_mode=gatewayLoadBalancer, whose private
# route tables send 0.0.0.0/0 (and on the IPv6 variant 64:ff9b::/96) to each
# zone's Gateway Load Balancer endpoint, and proves:
#   1. every slot is attached in its zone, every gateway passes its
#      self-test, and every slot's target address is registered and healthy;
#   2. node traffic, which follows the route tables, leaves from its zone's
#      Elastic IPs, spread over both of the zone's gateways (on the IPv6
#      variant, a pod's NAT64 traffic, which no policy selects, too);
#   3. when a gateway instance is terminated without warning, its target
#      address moves to the zone's other gateway, and new flows work again
#      within seconds (timed); the address comes home once its slot serves
#      again on a new node;
#   4. draining a gateway node deregisters its target first, with no failed
#      request while it drains;
#   5. deleting the pool deregisters every target.
#
# Results go to $OUT/gwlb.txt. The cluster must already exist; destroy it
# afterwards.
#
# On a failure it writes what the gateways saw to $OUT/gwlb-diag.txt (see
# diagnose), then removes the pool and the release. With KEEP_ON_FAIL=1 it
# removes nothing: it keeps the kubeconfig in $OUT/kubeconfig and exits 1
# with the pool, the agents and the debug pods still running, for live
# debugging; destroying the cluster stays the caller's job either way.
#
# Usage: OUT=dir TF_VAR_run_id=... TF_VAR_api_allowed_cidrs=... [KEEP_ON_FAIL=1] hack/eks-gwlb.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tf="$root/test/eks"
: "${OUT:?OUT is required: where results are written}"
: "${TF_VAR_run_id:?TF_VAR_run_id is required, as when test/eks was applied}"
keep_on_fail="${KEEP_ON_FAIL:-0}"
[[ "$keep_on_fail" == 0 || "$keep_on_fail" == 1 ]] || {
	echo "KEEP_ON_FAIL must be 0 or 1, not $keep_on_fail" >&2
	exit 2
}
mkdir -p "$OUT"
ns=natterjack
release=natterjack
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
trap 'rm -rf "$work"' EXIT
netshoot=docker.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
# Set once the chart is installed: only then is there anything to diagnose
# or remove.
installed=false
failing=false

step() { printf '\n== %s (%s)\n' "$*" "$(date -u +%H:%M:%S)"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	# A failure inside the diagnosis or the cleanup ends here: it must not
	# start them again.
	if $failing; then exit 1; fi
	failing=true
	kubectl get egresspools -o yaml >&2 || true
	kubectl -n "$ns" get pods -o wide >&2 || true
	kubectl get events -A --field-selector involvedObject.kind=EgressPool --sort-by=.metadata.creationTimestamp >&2 || true
	if $installed; then
		diagnose 2>&1 | tee "$OUT/gwlb-diag.txt" >&2 || true
		echo "diagnosis: $OUT/gwlb-diag.txt" >&2
	fi
	if [[ "$keep_on_fail" == 1 ]]; then
		cp "$KUBECONFIG" "$OUT/kubeconfig" 2>/dev/null || true
		echo "KEEP_ON_FAIL=1: nothing removed; KUBECONFIG=$OUT/kubeconfig" >&2
		exit 1
	fi
	if $installed; then
		kubectl -n e2e delete pod -l natterjack-e2e/debug --wait=false >/dev/null 2>&1 || true
		kubectl delete egresspool default --timeout=300s >/dev/null 2>&1 || true
		helm uninstall "$release" -n "$ns" --wait --timeout 300s >/dev/null 2>&1 || true
	fi
	exit 1
}
eventually() {
	local secs="$1" what="$2" end
	shift 2
	end=$(($(date +%s) + secs))
	while (($(date +%s) < end)); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 2
	done
	fail "$what (after ${secs}s)"
}
record() { printf '%s\n' "$*" | tee -a "$OUT/gwlb.txt"; }

outputs="$(terraform -chdir="$tf" output -json)"
# out NAME[.FIELD...]: a Terraform output, or a field of an object output.
out() { jq -er --arg p "$1" '($p | split(".")) as $k | .[$k[0]].value | getpath($k[1:])' <<<"$outputs" || fail "no output $1"; }
[[ "$(out route_mode)" == GatewayLoadBalancer ]] || fail "test/eks was applied in $(out route_mode) mode; set TF_VAR_route_mode=gatewayLoadBalancer"
cluster="$(out cluster_name)"
region="$(out region)"
registry="$(out registry)"
registry_host="${registry%%/*}"
tg="$(out target_group_arn)"
outside_ip="$(out outside.public_ip)"
v6=false
[[ "$(jq -r '.ip_family.value // "ipv4"' <<<"$outputs")" == ipv6 ]] && v6=true
read -r -a zones <<<"$(jq -r '.zones.value | join(" ")' <<<"$outputs")"
export AWS_REGION="$region"
slot_ips() { jq -r --arg z "$1" '.slots.value | to_entries[] | select(.value.availability_zone == $z) | .value.public_ip' <<<"$outputs"; }
targets() { jq -r '.slots.value[].target_ip' <<<"$outputs"; }
# target_of SLOT_ENI: the slot's own target address.
target_of() { jq -r --arg id "$1" '.slots.value[] | select(.network_interface_id == $id) | .target_ip' <<<"$outputs"; }

# --- Diagnosis on failure ----------------------------------------------------
#
# debug_pod NODE: the name of a privileged pod on NODE's host network and
# process namespaces, with the agent's state directory (where the gateway
# namespace is pinned) mounted, created on first use. It runs the test image
# (netshoot: ip, tc, nft, conntrack, tcpdump, curl) and stays until the
# failure cleanup, or, with KEEP_ON_FAIL=1, for live debugging.
debug_pod() {
	local pod="debug-${1%%.*}"
	if ! kubectl -n e2e get pod "$pod" >/dev/null 2>&1; then
		kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $pod, labels: {natterjack-e2e/debug: "true"}}
spec:
  nodeName: $1
  hostNetwork: true
  hostPID: true
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
    - name: c
      image: $test_image
      command: [sleep, infinity]
      securityContext: {privileged: true}
      volumeMounts: [{name: state, mountPath: /run/natterjack, mountPropagation: HostToContainer}]
  volumes: [{name: state, hostPath: {path: /run/natterjack}}]
EOF
	fi
	kubectl -n e2e wait pod "$pod" --for=condition=Ready --timeout=120s >/dev/null 2>&1 || {
		echo "(debug pod $pod on $1 did not start)" >&2
		return 1
	}
	echo "$pod"
}
# on_node NODE SCRIPT: runs SCRIPT as root on NODE's host network.
on_node() {
	local pod
	pod="$(debug_pod "$1")" || return 1
	kubectl -n e2e exec -i "$pod" -- sh -s <<<"$2"
}
# in_gateway NODE SCRIPT: runs SCRIPT in NODE's gateway namespace.
in_gateway() {
	local pod
	pod="$(debug_pod "$1")" || return 1
	kubectl -n e2e exec -i "$pod" -- nsenter --net=/run/natterjack/netns/gateway sh -s <<<"$2"
}
# metrics_token: a token that may read the agents' metrics.
metrics_token() {
	kubectl -n e2e create serviceaccount e2e-metrics --dry-run=client -o yaml | kubectl apply -f - >/dev/null
	kubectl create clusterrole e2e-metrics --verb=get --non-resource-url=/metrics --dry-run=client -o yaml | kubectl apply -f - >/dev/null
	kubectl create clusterrolebinding e2e-metrics --clusterrole=e2e-metrics --serviceaccount=e2e:e2e-metrics --dry-run=client -o yaml | kubectl apply -f - >/dev/null
	kubectl -n e2e create token e2e-metrics --duration=30m
}
# gwlb_counters NODE TOKEN: the agent's Gateway Load Balancer counters on
# NODE: packets decapsulated, encapsulated and stale, and drops by reason
# (source, malformed, options, failed).
gwlb_counters() {
	on_node "$1" "curl -fsSk --max-time 5 -H 'Authorization: Bearer $2' https://127.0.0.1:9751/metrics | grep '^natterjack_agent_gwlb'" 2>&1 || echo "(no counters from $1)"
}

# What the gateways saw, to tell the candidate failures apart without
# another run:
#   - GENEVE never reaches a gateway: no packets on egress0 in the capture,
#     decapsulated stays flat (the load balancer, its endpoint or the route
#     tables; compare the routes and the load balancer's interfaces below);
#   - GENEVE arrives but is refused: dropped{reason="source"} grows, and the
#     capture's outer source is missing from lb_sources and the assignment's
#     sources (compare with the load balancer's interfaces below);
#   - decapsulated, but nothing leaves to the outside host: the gateway's
#     rules, routes or reverse-path check (the nft sets, the rules and routes,
#     IPReversePathFilter and conntrack);
#   - the request leaves and its reply comes back, but encapsulated stays flat
#     or the client never gets it: the return path (the flow's conntrack mark
#     and the capture's outgoing GENEVE);
#   - only the first flows fail: a target address that had just moved (the
#     pool's TargetMoved events, the retries below, and which interface EC2
#     says holds each target address).
# shellcheck disable=SC2016 # JMESPath literals, not shell expansions
diagnose() {
	local token n s pod subnets gws=() srcs=() ok i port got
	echo "=== diagnosis ($(date -u +%H:%M:%S))"
	kubectl create namespace e2e --dry-run=client -o yaml | kubectl apply -f - >/dev/null || true
	for s in $(kubectl get egresspool default -o jsonpath='{range .status.slots[*]}{.node}{"\n"}{end}' 2>/dev/null | sort -u); do
		[[ -n "$s" ]] && gws+=("$s")
	done
	srcs=("${src[@]}")
	echo "gateway nodes: ${gws[*]:-none}; source nodes: ${srcs[*]}"

	echo "--- the gateways' assignments (natterjack.io/gateway on each agent pod)"
	kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
		-o jsonpath='{range .items[*]}{.spec.nodeName}{" "}{.metadata.annotations.natterjack\.io/gateway}{"\n"}{end}' || true
	echo "--- the agents' gateway conditions"
	kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
		-o jsonpath='{range .items[*]}{.spec.nodeName}{" "}{range .status.conditions[?(@.type=="natterjack.io/gateway-ready")]}{.status}{" "}{.reason}{" "}{.message}{end}{"\n"}{end}' || true

	echo "--- target health"
	aws elbv2 describe-target-health --target-group-arn "$tg" \
		--query 'TargetHealthDescriptions[].[Target.Id,Target.AvailabilityZone,TargetHealth.State,TargetHealth.Reason,TargetHealth.Description]' --output text || true
	# The slot subnets, which are the load balancer's and its endpoints'.
	subnets="$(aws ec2 describe-network-interfaces --filters "Name=tag:natterjack.io/cluster,Values=$cluster" \
		--query 'join(`","`,NetworkInterfaces[].SubnetId)' --output text 2>/dev/null)" || subnets=""
	echo "--- the load balancer's network interfaces in the slot subnets $subnets (its GENEVE sources)"
	aws ec2 describe-network-interfaces --filters Name=interface-type,Values=gateway_load_balancer "Name=subnet-id,Values=$subnets" \
		--query 'NetworkInterfaces[].[NetworkInterfaceId,AvailabilityZone,SubnetId,PrivateIpAddress,join(`","`,PrivateIpAddresses[].PrivateIpAddress),join(`","`,Ipv6Addresses[].Ipv6Address),Description]' --output text || true
	echo "--- the load balancer's endpoints"
	aws ec2 describe-network-interfaces --filters Name=interface-type,Values=gateway_load_balancer_endpoint "Name=subnet-id,Values=$subnets" \
		--query 'NetworkInterfaces[].[NetworkInterfaceId,AvailabilityZone,SubnetId,PrivateIpAddress,join(`","`,Ipv6Addresses[].Ipv6Address),Description]' --output text || true
	echo "--- which slot interface holds each target address (EC2)"
	aws ec2 describe-network-interfaces --filters Name=tag-key,Values=natterjack.io/target-ip "Name=tag:natterjack.io/cluster,Values=$cluster" \
		--query 'NetworkInterfaces[].[NetworkInterfaceId,AvailabilityZone,Status,Attachment.InstanceId,PrivateIpAddress,join(`","`,PrivateIpAddresses[?Primary==`false`].PrivateIpAddress),join(`","`,Ipv6Addresses[].Ipv6Address),Association.PublicIp]' --output text || true
	echo "--- the private route tables' default routes"
	aws ec2 describe-route-tables --filters "Name=tag:Name,Values=$cluster-private-*" \
		--query 'RouteTables[].[Tags[?Key==`Name`]|[0].Value,join(`" "`,Routes[].join(`">"`,[DestinationCidrBlock||DestinationIpv6CidrBlock||DestinationPrefixListId,GatewayId||VpcEndpointId||NetworkInterfaceId||EgressOnlyInternetGatewayId||`"?"`,State]))]' --output text || true

	echo "--- agent logs (last 5 minutes) on the gateway and source nodes, and the controller's"
	for n in "${gws[@]}" "${srcs[@]}"; do
		pod="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector "spec.nodeName=$n" -o name 2>/dev/null | head -1)"
		[[ -n "$pod" ]] || continue
		echo "----- $pod on $n"
		kubectl -n "$ns" logs "$pod" --since=5m || true
	done
	for pod in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=controller -o name 2>/dev/null); do
		echo "----- $pod"
		kubectl -n "$ns" logs "$pod" --since=5m || true
	done

	token="$(metrics_token 2>/dev/null)" || token=""
	for n in "${gws[@]}"; do
		echo "--- gateway $n"
		echo "counters:"
		gwlb_counters "$n" "$token"
		in_gateway "$n" "
			echo addresses:; ip -br addr
			echo slot:; ip -d link show egress0 | head -2
			echo 'tc ingress:'; tc filter show dev egress0 ingress
			echo 'tc egress:'; tc filter show dev egress0 egress
			echo rules:; ip rule; ip -6 rule
			echo routes:; ip route show table all | grep -v '^local\\|^broadcast'; ip -6 route show table all | grep -v '^local\\|^multicast\\|^anycast'
			echo nftables:; nft list ruleset
			echo 'conntrack to the outside host:'; conntrack -L -f ipv4 -d $outside_ip 2>/dev/null | head -40
			echo 'conntrack from the outside host:'; conntrack -L -f ipv4 -s $outside_ip 2>/dev/null | head -20
			echo 'conntrack, load balancer (6081, 6088):'; conntrack -L -f ipv4 2>/dev/null | grep -E 'dport=(6081|6088) ' | head -20
			echo 'drops:'; nstat -asz 2>/dev/null | grep -E 'IPReversePathFilter|InNoRoutes|InDiscards|InAddrErrors|UdpNoPorts|UdpInErrors|OutDiscards|FragFails'
			echo neighbours:; ip neigh show dev egress0" 2>&1 || true
	done
	for n in "${srcs[@]}"; do
		echo "--- source $n"
		on_node "$n" "ip -4 route get $outside_ip; ip rule; nft list tables; conntrack -L -f ipv4 -d $outside_ip 2>/dev/null | tail -20" 2>&1 || true
	done

	# Live: more routed flows from each zone's source node, with every
	# gateway capturing its slot and its counters read before and after.
	# Flows that now work point at a transient; flows that still fail, at
	# the stage the counters and the capture stop at.
	declare -F from >/dev/null || return 0
	kubectl -n e2e get pod node-0 >/dev/null 2>&1 || return 0
	for n in "${gws[@]}"; do
		echo "--- counters before the retries, $n"
		gwlb_counters "$n" "$token"
		pod="$(debug_pod "$n")" || continue
		# Stopped after the retries, or by itself after 240 s or 400 packets.
		kubectl -n e2e exec "$pod" -- sh -c "rm -f /tmp/cap.txt; nsenter --net=/run/natterjack/netns/gateway timeout 240 tcpdump -l -nn -e -c 400 -i egress0 'udp port 6081 or host $outside_ip' >/tmp/cap.txt 2>&1 &" >/dev/null 2>&1 || true
	done
	sleep 3
	for i in "${!zones[@]}"; do
		ok=0
		for port in $(seq 42901 42910); do
			if got="$(from "$i" "$port" 5 2>&1)"; then
				ok=$((ok + 1))
				echo "retry ${zones[$i]} port $port: ok, from $got"
			else
				echo "retry ${zones[$i]} port $port: FAILED ($got)"
			fi
		done
		echo "retries from ${zones[$i]}: $ok of 10 routed flows succeeded"
	done
	sleep 2
	for n in "${gws[@]}"; do
		echo "--- counters after the retries, $n"
		gwlb_counters "$n" "$token"
		echo "--- capture on $n's slot (GENEVE and the outside host)"
		pod="$(debug_pod "$n")" || continue
		kubectl -n e2e exec "$pod" -- sh -c 'pkill -INT tcpdump; sleep 1; cat /tmp/cap.txt' 2>&1 | tail -n 120 || true
	done
	echo "=== end of diagnosis ($(date -u +%H:%M:%S))"
}

step "cluster $cluster in $region"
aws eks update-kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
nodes_ready() { (($(kubectl get nodes --no-headers | grep -cw Ready) >= 8)); }
eventually 900 "eight nodes ready" nodes_ready
role=natterjack-e2e/role
src=()
for z in "${zones[@]}"; do
	s="$(kubectl get nodes -l "topology.kubernetes.io/zone=$z,kubernetes.io/arch=amd64" -o jsonpath='{.items[0].metadata.name}')"
	src+=("$s")
	kubectl label node "$s" "$role=source" --overwrite >/dev/null
done
for n in $(kubectl get nodes -l "!$role" -o jsonpath='{.items[*].metadata.name}'); do
	kubectl label node "$n" "$role=gateway" --overwrite >/dev/null
done

step "images"
pw="$(aws ecr get-login-password)"
crane auth login "$registry_host" -u AWS -p "$pw" >/dev/null
helm registry login "$registry_host" --username AWS --password-stdin <<<"$pw" >/dev/null 2>&1
crane copy "$netshoot" "$registry/netshoot:test" >/dev/null
test_image="$registry/netshoot@$(crane digest "$registry/netshoot:test")"
version="v0.0.0-gwlb.$(date -u +%Y%m%d%H%M%S)"
VERSION="$version" REGISTRY="$registry" OUT="$work/dist" "$root/hack/release.sh" >"$work/release.log" 2>&1 ||
	fail "release failed: $(tail -n 30 "$work/release.log")"

step "install"
helm upgrade --install "$release" "oci://$registry/charts/natterjack" --version "${version#v}" -n "$ns" --create-namespace \
	--set clusterName="$cluster" --set controller.aws.region="$region" >/dev/null
installed=true
kubectl -n "$ns" rollout status deploy/natterjack-controller --timeout=300s >/dev/null || fail "controller did not roll out"
kubectl -n "$ns" rollout status ds/natterjack-agent --timeout=600s >/dev/null || fail "agents did not become ready"
nat64_spec=""
$v6 && nat64_spec="nat64: {enabled: true, prefix: \"$(out nat64_prefix)\"}"
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata: {name: default}
spec:
  gatewayNodeSelector: {$role: gateway}
  probe: {intervalMilliseconds: 200, failureThreshold: 5}
  drainSeconds: 30
  routeMode: GatewayLoadBalancer
  gatewayLoadBalancer: {targetGroupARN: "$tg"}
  $nat64_spec
EOF
slot() { kubectl get egresspool default -o jsonpath="{.status.slots[?(@.id==\"$1\")].$2}"; }
active() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.id}{"\n"}{end}' | grep -c .; }
all_active() { (($(active) == $(jq '.slots.value | length' <<<"$outputs"))); }
eventually 600 "every slot active" all_active
health() { aws elbv2 describe-target-health --target-group-arn "$tg" --query "TargetHealthDescriptions[?Target.Id=='$1'].TargetHealth.State" --output text; }
all_healthy() {
	local ip
	for ip in $(targets); do [[ "$(health "$ip")" == healthy ]] || return 1; done
}
eventually 600 "every target address registered and healthy" all_healthy
record "install: every slot active; targets $(targets | tr '\n' ' ')all registered and healthy"

step "routed traffic"
kubectl create namespace e2e --dry-run=client -o yaml | kubectl apply -f - >/dev/null
for i in "${!zones[@]}"; do
	kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: node-$i}
spec:
  nodeName: ${src[$i]}
  hostNetwork: true
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
done
kubectl -n e2e wait pod --all --for=condition=Ready --timeout=300s >/dev/null || fail "host pods did not start"
# from I PORT: the address the outside host saw for a request from zone I's
# source node, from local PORT: a distinct port is a distinct flow.
from() { kubectl -n e2e exec "node-$1" -- curl -fsS --max-time "${3:-5}" --local-port "$2" "http://$outside_ip/"; }
# A target address that moved while its slot attached (a gateway that came
# up first takes a slot's address, which comes home once that slot serves)
# can leave a few seconds in which new flows to it fail: wait until each
# zone's routed flows work at all before holding every one to account.
settled() { local i; for i in "${!zones[@]}"; do from "$i" $((41000 + RANDOM % 900)) >/dev/null 2>&1 || return 1; done; }
settle_start=$(date +%s)
eventually 120 "routed flows work from every zone" settled
record "routed: flows from every zone worked $(($(date +%s) - settle_start))s after the routed step began (target moves during install: $(kubectl get events -A --field-selector reason=TargetMoved --no-headers 2>/dev/null | grep -c . || true))"
for i in "${!zones[@]}"; do
	z="${zones[$i]}"
	seen=""
	for p in $(seq 42001 42020); do
		got="$(from "$i" "$p")" || fail "a routed flow from $z failed (port $p)"
		grep -qxF "$got" <<<"$(slot_ips "$z")" || fail "a routed flow from $z left from $got, not one of the zone's Elastic IPs"
		seen+="$got"$'\n'
	done
	n="$(sort -u <<<"$seen" | grep -c .)"
	((n >= 2)) || fail "twenty routed flows from $z all took one gateway ($seen)"
	record "routed: twenty node flows from $z left through $n of its gateways"
done
if $v6; then
	IFS=. read -r a b c d <<<"$outside_ip"
	outside6="$(printf '%s%x:%x' "$(out nat64_prefix | sed 's|/96$||')" $((a << 8 | b)) $((c << 8 | d)))"
	kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: pod6}
spec:
  nodeName: ${src[0]}
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
	kubectl -n e2e wait pod/pod6 --for=condition=Ready --timeout=300s >/dev/null || fail "the IPv6 pod did not start"
	got="$(kubectl -n e2e exec pod6 -- curl -6 -gfsS --max-time 10 "http://[$outside6]/")" ||
		fail "a pod's routed NAT64 flow through the load balancer failed"
	grep -qxF "$got" <<<"$(slot_ips "${zones[0]}")" || fail "routed NAT64 left from $got"
	record "routed NAT64: a pod no policy selects reached an IPv4-only host through the load balancer, from $got"
fi

step "gateway instance terminated"
z="${zones[0]}"
victim_slot="$(kubectl get egresspool default -o jsonpath="{range .status.slots[?(@.zone==\"$z\")]}{.id}{\"\\n\"}{end}" | head -1)"
victim_node="$(slot "$victim_slot" node)"
victim_ip="$(target_of "$victim_slot")"
instance="$(kubectl get node "$victim_node" -o jsonpath='{.spec.providerID}' | sed 's|.*/||')"
holder() { aws ec2 describe-network-interfaces --filters "Name=addresses.private-ip-address,Values=$1" --query 'NetworkInterfaces[0].NetworkInterfaceId' --output text; }
[[ "$(holder "$victim_ip")" == "$victim_slot" ]] || fail "$victim_ip is not on $victim_slot before the test"
aws ec2 terminate-instances --instance-ids "$instance" >/dev/null
start=$(date +%s.%N)
# Probe new flows from the zone's source node until ten in a row succeed.
ok=0 port=43000 first_fail="" last_fail=""
while ((ok < 10)); do
	port=$((port + 1))
	if from 0 "$port" 2 >/dev/null 2>&1; then
		ok=$((ok + 1))
	else
		ok=0
		t=$(date +%s.%N)
		[[ -z "$first_fail" ]] && first_fail="$t"
		last_fail="$t"
	fi
	(($(date +%s) - ${start%.*} < 600)) || fail "new flows did not recover in 10 minutes after $instance was terminated"
done
recovered="none failed"
[[ -n "$last_fail" ]] && recovered="the last failure $(awk -v a="$start" -v b="$last_fail" 'BEGIN{printf "%.1f", b-a}')s after"
moved_to="$(holder "$victim_ip")"
[[ "$moved_to" != "$victim_slot" ]] || fail "$victim_ip stayed on $victim_slot after its gateway died"
record "unplanned: $instance ($victim_node, $victim_slot) terminated; $victim_ip moved to $moved_to; new flows: $recovered the termination"
home() { [[ "$(holder "$victim_ip")" == "$victim_slot" ]] && [[ "$(slot "$victim_slot" state)" == Active ]]; }
eventually 1200 "$victim_slot serves again on a new node and its target address comes home" home
eventually 300 "$victim_ip healthy again" bash -c "[[ \"\$(aws elbv2 describe-target-health --target-group-arn '$tg' --query \"TargetHealthDescriptions[?Target.Id=='$victim_ip'].TargetHealth.State\" --output text)\" == healthy ]]"
record "unplanned: $victim_slot serves on $(slot "$victim_slot" node) with $victim_ip again"

step "gateway node drained"
z="${zones[-1]}"
i=$((${#zones[@]} - 1))
drain_slot="$(kubectl get egresspool default -o jsonpath="{range .status.slots[?(@.zone==\"$z\")]}{.id}{\"\\n\"}{end}" | head -1)"
drain_node="$(slot "$drain_slot" node)"
drain_ip="$(target_of "$drain_slot")"
fails=0 tries=0
kubectl drain "$drain_node" --ignore-daemonsets --delete-emptydir-data --timeout=300s >/dev/null 2>&1 &
drainer=$!
deregistered=false
while kill -0 "$drainer" 2>/dev/null; do
	tries=$((tries + 1))
	from "$i" $((44000 + tries)) 3 >/dev/null 2>&1 || fails=$((fails + 1))
	h="$(health "$drain_ip")"
	[[ -z "$h" || "$h" == draining ]] && deregistered=true
done
wait "$drainer" || true
h="$(health "$drain_ip")"
$deregistered || [[ -z "$h" || "$h" == draining || "$h" == unused ]] || fail "$drain_ip was never deregistered while $drain_node drained"
((fails == 0)) || fail "$fails of $tries routed requests failed while $drain_node drained"
record "planned: $drain_node drained; $drain_ip deregistered first; $tries routed requests during the drain, none failed"
kubectl uncordon "$drain_node" >/dev/null

step "uninstall"
kubectl delete egresspool default --timeout=300s >/dev/null || fail "the pool was not deleted"
# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
none() { [[ -z "$(aws elbv2 describe-target-health --target-group-arn "$tg" --query 'TargetHealthDescriptions[?TargetHealth.State!=`draining`].Target.Id' --output text)" ]]; }
eventually 120 "every target deregistered once the pool is gone" none
helm uninstall "$release" -n "$ns" --wait --timeout 300s >/dev/null || fail "uninstall failed"
record "uninstall: the pool's targets were deregistered before it went"
echo PASS
