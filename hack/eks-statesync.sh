#!/usr/bin/env bash
# Proves connection state sync on a real EKS cluster: test/eks applied with
# TF_VAR_state_sync=true, in whichever route mode (TF_VAR_route_mode) and IP
# family (TF_VAR_ip_family) it was built with. A pod in a private subnet that
# no policy selects holds a TCP connection and a UDP flow open to "outside"
# through its route (Direct: the zone's route table names a slot; behind a
# Gateway Load Balancer: the zone's endpoint, which picks a gateway per
# flow), IPv4 or, on the IPv6 variant, NAT64; beside them, pods on the same
# node that an EgressPolicy selects hold another TCP connection and UDP
# flow, which the node's agent steers through the same gateway. The gateway
# they leave through dies without warning, and the suite proves:
#   1. before anything dies, EC2 itself (not only the pool's status) shows
#      every slot holding its egress address with its Elastic IP associated
#      on it, and the sync port is open between nodes and to nothing else;
#   2. all four flows, routed and steered, keep exactly one public source,
#      address AND port, at the receiver for their whole life, are answered to their end, and the TCP
#      connection is never reset, every TCP message is answered; the
#      longest gap between answers is measured and bounded: the UDP one,
#      the path's, by MAX_GAP_MS, the TCP one by what TCP's retransmission
#      backoff makes of the UDP one (survived);
#   3. the dead slot's egress address moves to the zone's other slot, its
#      Elastic IP is re-associated there, and its route (Direct) or target
#      address (load balancer) follows: each timed from the failure;
#   4. the slot comes home on another node with its egress address, Elastic
#      IP and route or target address, while the flows still run, and they
#      go on through the return; gateways recorded committing the address's
#      flows twice (the takeover and the coming home);
#   5. the control: with stateSync Disabled the same flows, routed and
#      steered, break on the same failure, so the checks above can fail.
# Failures (STATESYNC_CASES, comma-separated, in this order):
#   terminate  aws ec2 terminate-instances on the gateway's node: EC2 shuts
#              it down and detaches the slot itself.
#   stop       aws ec2 stop-instances --force: the node loses power; the slot
#              stays attached to a stopped instance until the controller (or
#              the node group replacing the instance) lets it go.
#   control    terminate, with the pool's stateSync Disabled.
# Each failure waits for the node group to replace the instance before the
# next. Each flow runs as its own pod's only process (hack/fakecloud's
# stream client, in an image built on the test image), which logs a partial
# record every 5s and its final one. Timings, the flows' records, the EC2
# timeline of the move (and the move itself, sampled as fast as EC2
# answers), the stand-in's and home gateway's connection tracking for the
# flows, events and the natterjack_* takeover metrics go to
# $OUT/statesync.txt and files beside it; a failure dumps diagnostics to
# $OUT/statesync-diag-*/, the flow pods' state, records and processes and
# the case's gateways' connection tracking included.
# KEEP_ON_FAIL=1 leaves everything as it failed (test pods, metrics access,
# the work directory with its kubeconfig); otherwise the test pods are
# removed, and on success Natterjack is uninstalled. RUN_BUDGET bounds the
# whole run (seconds). Destroy the cluster afterwards (hack/eks-e2e-sweep.sh
# first, if a run stopped part-way).
# STREAM_SECONDS (at least 240) is how long each case's flows last: once the
# slot is home they must still run, and there they were 105 to 165 s old on
# EKS (26 cases), so 300 leaves over two minutes for a slower move.
# CONTROL_SECONDS (at least 90): the control's flows must run past the
# gateway's death and the route's move, 47 to 72 s and some 5 s more into
# them on EKS, so 120 leaves over half a minute. The usage below shows the
# longer values a release's evidence run asks for.
#
# Usage: OUT=dir TF_VAR_run_id=... TF_VAR_api_allowed_cidrs=... \
#   [STATESYNC_CASES=terminate,stop,control] [STREAM_SECONDS=600] [CONTROL_SECONDS=180] \
#   [MAX_GAP_MS=5000 Direct, 20000 load balancer] [MAX_STEERED_GAP_MS=5000] [RUN_BUDGET=9000] [KEEP_ON_FAIL=1] hack/eks-statesync.sh
set -euo pipefail
# The whole script is one block: bash reads it all before running any of
# it, so editing the file while a run (an hour) is under way changes
# nothing in that run, rather than having bash read on from a shifted
# offset ("syntax error near unexpected token" past the end of the file).
# Its checks run through eventually, which shellcheck cannot see inside it.
# shellcheck disable=SC2329
{
((BASH_VERSINFO[0] >= 4)) || {
	echo "hack/eks-statesync.sh needs bash 4 or later (associative arrays); macOS: brew install bash" >&2
	exit 1
}

root="$(cd "$(dirname "$0")/.." && pwd)"
tf="$root/test/eks"
: "${OUT:?OUT is required: where results are written}"
: "${TF_VAR_run_id:?TF_VAR_run_id is required, as when test/eks was applied}"
cases="${STATESYNC_CASES:-terminate,stop,control}"
stream_secs="${STREAM_SECONDS:-300}"
control_secs="${CONTROL_SECONDS:-120}"
max_gap_ms="${MAX_GAP_MS:-}"
steered_gap_ms="${MAX_STEERED_GAP_MS:-5000}"
budget="${RUN_BUDGET:-9000}"
keep="${KEEP_ON_FAIL:-0}"
whole() {
	[[ "$2" =~ ^[0-9]+$ ]] || {
		echo "$1 must be a whole number, not $2" >&2
		exit 2
	}
}
whole STREAM_SECONDS "$stream_secs"
whole CONTROL_SECONDS "$control_secs"
[[ -z "$max_gap_ms" ]] || whole MAX_GAP_MS "$max_gap_ms"
whole MAX_STEERED_GAP_MS "$steered_gap_ms"
whole RUN_BUDGET "$budget"
# The flows must outlast a failure, a move and a coming home.
((stream_secs >= 240)) || {
	echo "STREAM_SECONDS must be at least 240: the flows must outlast the slot's coming home" >&2
	exit 2
}
((control_secs >= 90)) || {
	echo "CONTROL_SECONDS must be at least 90" >&2
	exit 2
}
IFS=, read -r -a case_list <<<"$cases"
((${#case_list[@]} > 0)) || {
	echo "STATESYNC_CASES names no case" >&2
	exit 2
}
for c in "${case_list[@]}"; do
	case "$c" in terminate | stop | control) ;; *)
		echo "STATESYNC_CASES: unknown case \"$c\" (terminate, stop, control)" >&2
		exit 2
		;;
	esac
done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
results="$OUT/statesync.txt"
ns=natterjack
release=natterjack
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
netshoot=docker.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
role=natterjack-e2e/role

failed=false
# Instances this run stopped, terminated on the way out so the node group
# replaces them; background watchers and the run's watchdog.
stopped=()
bg=()
watchdog=""
cleanup() {
	local rc=$? p i
	((rc == 0)) || failed=true
	[[ -n "$watchdog" ]] && kill "$watchdog" 2>/dev/null || true
	for p in "${bg[@]}"; do kill "$p" 2>/dev/null || true; done
	if $failed && [[ "$keep" == 1 ]]; then
		echo "KEEP_ON_FAIL=1: left as it failed; KUBECONFIG=$KUBECONFIG, work directory $work" >&2
		((${#stopped[@]} == 0)) || echo "stopped instances left for the node group to replace: ${stopped[*]}" >&2
		return
	fi
	for i in "${stopped[@]}"; do
		aws ec2 terminate-instances --instance-ids "$i" >/dev/null 2>&1 || true
	done
	kubectl delete namespace e2e --wait=false >/dev/null 2>&1 || true
	kubectl delete clusterrolebinding e2e-statesync-metrics --ignore-not-found >/dev/null 2>&1 || true
	kubectl delete clusterrole e2e-statesync-metrics --ignore-not-found >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s (%s)\n' "$*" "$(date -u +%H:%M:%S)"; }
record() { printf '%s\n' "$*" | tee -a "$results"; }
fail() {
	$failed && exit 1
	failed=true
	printf 'FAIL: %s\n' "$*" >&2
	printf 'FAIL: %s\n' "$*" >>"$results"
	diag
	exit 1
}
# The watchdog: the whole run is bounded.
trap 'fail "the run went past its budget of ${budget}s (RUN_BUDGET)"' USR1
(
	sleep "$budget"
	kill -USR1 $$ 2>/dev/null
) &
watchdog=$!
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

outputs="$(terraform -chdir="$tf" output -json)"
# out NAME[.FIELD...]: a Terraform output, or a field of an object output.
out() { jq -er --arg p "$1" '($p | split(".")) as $k | .[$k[0]].value | getpath($k[1:])' <<<"$outputs" || fail "no output $1"; }
[[ "$(jq -r '.state_sync.value // false' <<<"$outputs")" == true ]] ||
	fail "test/eks was applied without state sync; apply it with TF_VAR_state_sync=true"
mode="$(out route_mode)"
cluster="$(out cluster_name)"
region="$(out region)"
registry="$(out registry)"
registry_host="${registry%%/*}"
outside_ip="$(out outside.public_ip)"
attacker_id="$(out attacker.instance_id)"
outside_id="$(out outside.instance_id)"
pool_route="$(out egress_pool_route)"
grep -qx 'stateSync: Enabled' <<<"$pool_route" || fail "the module's egress_pool_route does not turn stateSync on: $pool_route"
read -r -a zones <<<"$(jq -r '.zones.value | join(" ")' <<<"$outputs")"
z="${zones[0]}"
v6=false
[[ "$(jq -r '.ip_family.value // "ipv4"' <<<"$outputs")" == ipv6 ]] && v6=true
export AWS_REGION="$region"
lb=false
[[ "$mode" == GatewayLoadBalancer ]] && lb=true
# The path's longest gap (the UDP flow's, one message every 100 ms), from
# the runs on b03ca3b: Direct 1.1 and 1.3 s (terminate, stop), the ENI's
# route and egress address moving with the stand-in; behind the load
# balancer 13.9 s (terminate), the load balancer reaching the moved target
# address later (docs/design, connection state sync, As built). The
# bounds leave room over those (Direct about 4x; the load balancer, one
# sample so far, about 1.4x) without hiding a takeover that waited for the
# 30-second takeover timeout.
if [[ -z "$max_gap_ms" ]]; then
	max_gap_ms=5000
	$lb && max_gap_ms=20000
fi
# Steered flows never pass the load balancer: the source node tunnels them
# to a gateway, which sends them out of its slot. Their path is back once
# the stand-in holds the address, in either route mode, so their UDP gap
# has the Direct bound in both (MAX_STEERED_GAP_MS, 5000 by default); their
# TCP gap, as the routed one's, follows from it.
# Where the flows go: outside's stream port, over NAT64 on the IPv6 variant,
# and which route a Direct zone sends them by.
target="$outside_ip:7000"
dest=0.0.0.0/0
nat64_spec=""
if $v6; then
	nat64_prefix="$(out nat64_prefix)"
	nat64_base="${nat64_prefix%/96}"
	[[ "$nat64_base" == *:: ]] || fail "the suite needs a NAT64 prefix ending in ::, not $nat64_prefix"
	IFS=. read -r a b c d <<<"$outside_ip"
	target="[$(printf '%s%x:%x' "$nat64_base" $((a << 8 | b)) $((c << 8 | d)))]:7000"
	dest="$nat64_prefix"
	nat64_spec="nat64: {enabled: true, prefix: \"$nat64_prefix\"}"
fi

# The slots as Terraform made them: ENI, zone, Elastic IP, egress address
# and (load balancer) target address.
slot_ids() { jq -r '.slots.value[].network_interface_id' <<<"$outputs"; }
zone_slots() { jq -r --arg z "$1" '.slots.value[] | select(.availability_zone == $z) | .network_interface_id' <<<"$outputs"; }
sfield() { jq -er --arg e "$1" --arg f "$2" '.slots.value[] | select(.network_interface_id == $e) | .[$f]' <<<"$outputs"; }
slot_of_ip() { jq -r --arg ip "$1" '.slots.value[] | select(.public_ip == $ip) | .network_interface_id' <<<"$outputs"; }

# --- EC2's view ---------------------------------------------------------------
vpc=""
# holder IP: the interface in the cluster VPC that holds private address IP.
holder() {
	aws ec2 describe-network-interfaces --filters "Name=vpc-id,Values=$vpc" "Name=addresses.private-ip-address,Values=$1" \
		--query 'NetworkInterfaces[].NetworkInterfaceId' --output text
}
holder_is() { [[ "$(holder "$1")" == "$2" ]]; }
# eip_on PUBLIC: "ENI PRIVATE-IP" the Elastic IP is associated with.
eip_on() {
	aws ec2 describe-addresses --public-ips "$1" --query 'Addresses[0].[NetworkInterfaceId, PrivateIpAddress]' --output text | tr '\t' ' '
}
eip_is() { [[ "$(eip_on "$1")" == "$2 $3" ]]; }
# route_eni: the slot zone z's private route table sends the flows to.
route_eni() {
	aws ec2 describe-route-tables --filters "Name=tag:Name,Values=$cluster-private-$z" \
		--query "RouteTables[0].Routes[?DestinationCidrBlock=='$dest' || DestinationIpv6CidrBlock=='$dest'].NetworkInterfaceId | [0]" --output text
}
# path_on SLOT: where SLOT's routed flows reach: the route's slot (Direct), or
# the slot holding SLOT's target address (load balancer).
path_on() { if $lb; then holder "$(sfield "$1" target_ip)"; else route_eni; fi; }
path_is() { [[ "$(path_on "$1")" == "$2" ]]; }
tg=""
$lb && tg="$(out target_group_arn)"
# target_health SLOT: the load balancer's view of SLOT's target address:
# state/reason, or "-" in Direct mode.
target_health() {
	$lb || {
		echo -
		return
	}
	aws elbv2 describe-target-health --target-group-arn "$tg" \
		--query "TargetHealthDescriptions[?Target.Id=='$(sfield "$1" target_ip)'].[TargetHealth.State,TargetHealth.Reason] | [0]" --output text | tr '\t' /
}
target_healthy() {
	[[ "$(aws elbv2 describe-target-health --target-group-arn "$tg" \
		--query "TargetHealthDescriptions[?Target.Id=='$1'].TargetHealth.State" --output text)" == healthy ]]
}
# egress_home SLOT: EC2 shows SLOT holding its egress address, with its
# Elastic IP associated on it, and its tag naming the address.
egress_home() {
	local eg pub
	eg="$(sfield "$1" egress_ip)" pub="$(sfield "$1" public_ip)"
	holder_is "$eg" "$1" && eip_is "$pub" "$1" "$eg" &&
		[[ "$(aws ec2 describe-network-interfaces --network-interface-ids "$1" \
			--query "NetworkInterfaces[0].TagSet[?Key=='natterjack.io/egress-ip'].Value | [0]" --output text)" == "$eg" ]]
}
all_egress_home() {
	local s
	for s in $(slot_ids); do egress_home "$s" || return 1; done
}
# untracked ENI: the ENI carries this cluster's untracked group (tagged
# natterjack.io/untracked=true), which admits all traffic, of every
# protocol, from 0.0.0.0/0 (and ::/0 or not) and nothing else, and lets all
# of it out to 0.0.0.0/0: EC2 then tracks none of its connections, and a
# stand-in gets the replies of a TCP connection it did not see start. The
# controller adds it only while the slot's gateway holds it. tracked ENI:
# the ENI carries no such group.
untracked() {
	local g
	for g in $(aws ec2 describe-network-interfaces --network-interface-ids "$1" --query 'NetworkInterfaces[0].Groups[].GroupId' --output text); do
		[[ "$(aws ec2 describe-security-groups --group-ids "$g" \
			--query "SecurityGroups[0].Tags[?Key=='natterjack.io/untracked'].Value | [0]" --output text)" == true ]] || continue
		aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$g" --output json |
			jq -e '[.SecurityGroupRules[] | select(.IsEgress | not)] as $in | [.SecurityGroupRules[] | select(.IsEgress)] as $out |
				($in | length) > 0 and
				($in | all(.IpProtocol == "-1" and ((.CidrIpv4 // "") == "0.0.0.0/0" or (.CidrIpv6 // "") == "::/0"))) and
				($in | any(.CidrIpv4 == "0.0.0.0/0")) and
				($out | any(.IpProtocol == "-1" and .CidrIpv4 == "0.0.0.0/0"))' >/dev/null && return 0
	done
	return 1
}
tracked() { ! untracked "$1"; }
# untracked_ids: the IDs of this cluster's untracked groups, one per line.
untracked_ids() {
	aws ec2 describe-security-groups \
		--filters "Name=tag:natterjack.io/cluster,Values=$cluster" "Name=tag:natterjack.io/untracked,Values=true" \
		--query 'SecurityGroups[].GroupId' --output text | tr '\t' '\n'
}
# attach_watch SLOT FILE: as fast as EC2 answers, SLOT's attachment and its
# security groups, from one call each sample, so each line shows them as
# they were at one moment: "time status instance groups". Until killed.
attach_watch() {
	set +e
	while :; do
		# shellcheck disable=SC2016 # JMESPath literals, not shell
		printf '%s %s\n' "$(date -u +%H:%M:%S)" "$(aws ec2 describe-network-interfaces --network-interface-ids "$1" \
			--query 'NetworkInterfaces[0].[Attachment.Status || `none`, Attachment.InstanceId || `none`, join(`,`, Groups[].GroupId)]' --output text 2>/dev/null | tr '\t' ' ')" >>"$2"
	done
}
all_untracked() {
	local s
	for s in $(slot_ids); do untracked "$s" || return 1; done
}
none_untracked() {
	local s
	for s in $(slot_ids); do tracked "$s" || return 1; done
}

# --- Kubernetes ---------------------------------------------------------------
nodes_ready() { (($(kubectl get nodes --no-headers | grep -cw Ready) >= 8)); }
node_instance() { kubectl get node "$1" -o jsonpath='{.spec.providerID}' | sed 's|.*/||'; }
declare -A ipv4_of=()
# node_ipv4 NODE: the IPv4 address EC2 gives the node's instance, where its
# agent listens for sync and serves metrics.
node_ipv4() {
	if [[ -z "${ipv4_of[$1]:-}" ]]; then
		ipv4_of[$1]="$(aws ec2 describe-instances --instance-ids "$(node_instance "$1")" \
			--query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
	fi
	echo "${ipv4_of[$1]}"
}
label_gateways() {
	local n
	for n in $(kubectl get nodes -l "!$role" -o jsonpath='{.items[*].metadata.name}'); do
		kubectl label node "$n" "$role=gateway" --overwrite >/dev/null
	done
}
slot() { kubectl get egresspool default -o jsonpath="{.status.slots[?(@.id==\"$1\")].$2}"; }
active() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.id}{"\n"}{end}' | grep -c .; }
all_active() { (($(active) == $(slot_ids | grep -c .))); }
gateways() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.node}{"\n"}{end}'; }
eligible_in() { kubectl get nodes -l "topology.kubernetes.io/zone=$1,$role=gateway" -o jsonpath='{.items[*].metadata.name}'; }
# has_spare ZONE: an eligible, ready node of ZONE that is no gateway, for a
# dead gateway's slot to come home to.
has_spare() {
	local n
	for n in $(eligible_in "$1"); do
		[[ "$(kubectl get node "$n" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" == True ]] || continue
		grep -qxF "$n" <<<"$(gateways)" || return 0
	done
	return 1
}
agent_pod() {
	kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector spec.nodeName="$1" -o jsonpath='{.items[0].metadata.name}'
}
gw_ready() {
	[[ "$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector spec.nodeName="$1" \
		-o jsonpath='{.items[0].status.conditions[?(@.type=="natterjack.io/gateway-ready")].status}')" == True ]]
}
# Metrics, read from a host-network pod on the source node with a token
# allowed /metrics. agent_metric NODE NAME: the agent's samples of NAME.
token() { kubectl create token -n "$ns" e2e-statesync-metrics --duration=10m; }
agent_metrics() {
	kubectl -n e2e exec probe -- curl -fsSk --max-time 5 -H "Authorization: Bearer $(token)" "https://$(node_ipv4 "$1"):9751/metrics"
}
agent_metric() { agent_metrics "$1" | grep "^$2" || true; }
# sync_port NODE: NODE's sync port answers a node. The agent listens on it
# while its gateway syncs, and closes it when the sync stops.
sync_port() { kubectl -n e2e exec probe -- timeout 4 bash -c "exec 3<>/dev/tcp/$(node_ipv4 "$1")/6087" >/dev/null 2>&1; }
sync_running() { [[ "$(agent_metric "$1" natterjack_agent_statesync_running | awk '{print $2}')" == 1 ]] && sync_port "$1"; }
# Not the metric: natterjack_agent_statesync_running keeps its last value
# when a pool stops syncing.
sync_stopped() { ! sync_port "$1"; }
caches() {
	local n
	n="$(agent_metric "$1" natterjack_agent_statesync_cached_flows | awk '{ s += $2 } END { print s + 0 }')"
	((${n%.*} >= $2))
}
controller_metrics() {
	local ip
	for ip in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=controller -o jsonpath='{.items[*].status.podIP}'); do
		[[ "$ip" == *:* ]] && ip="[$ip]"
		kubectl -n e2e exec probe -- curl -gfsSk --max-time 5 -H "Authorization: Bearer $(token)" "https://$ip:8443/metrics" |
			grep -E '^natterjack_egress_(moves|associations)_total' | sed "s|^|$ip |" || true
	done
}
# snapshot WHAT: the takeover metrics of every ready gateway-eligible node
# and the controllers, into $results.
snapshot() {
	local n
	record "-- metrics, $1:"
	for n in $(kubectl get nodes -l "$role=gateway" -o jsonpath='{.items[*].metadata.name}'); do
		[[ "$(kubectl get node "$n" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" == True ]] || continue
		agent_metrics "$n" 2>/dev/null | grep -E '^natterjack_agent_statesync_(running|cached_flows|takeovers_total|committed_flows_total|takeover_seconds_(sum|count))' |
			sed "s|^|   $n |" | tee -a "$results" || true
	done
	controller_metrics 2>/dev/null | sed 's|^|   controller |' | tee -a "$results" || true
}

# gw_conntrack NODE: the gateway namespace's connection tracking on NODE for
# outside's stream port, from a throwaway privileged pod (the agent's image
# has no conntrack tool). Bounded: a pod that cannot run says so.
diag_nodes=()
gw_conntrack() {
	local pod phase="" i
	pod="ct-$(date +%s)-$RANDOM"
	kubectl -n e2e apply -f - >/dev/null <<EOF || return 1
apiVersion: v1
kind: Pod
metadata: {name: $pod}
spec:
  nodeName: $1
  hostNetwork: true
  restartPolicy: Never
  tolerations: [{operator: Exists}]
  containers:
    - name: ct
      image: "$test_image"
      command: [sh, -c, $(jq -Rn --arg s "$ct_script" '$s')]
      securityContext: {privileged: true}
      volumeMounts: [{name: run, mountPath: /run/natterjack, mountPropagation: HostToContainer}]
  volumes: [{name: run, hostPath: {path: /run/natterjack}}]
EOF
	for ((i = 0; i < 45; i++)); do
		phase="$(kubectl -n e2e get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
		[[ "$phase" == Succeeded || "$phase" == Failed ]] && break
		sleep 2
	done
	echo "conntrack on $1 (pod $phase), $(date -u +%H:%M:%S):"
	kubectl -n e2e logs "$pod" 2>&1 || true
	kubectl -n e2e delete pod "$pod" --wait=false >/dev/null 2>&1 || true
}
# shellcheck disable=SC2016 # expanded on the node, not here
ct_script='for f in ipv4 ipv6; do
	echo "-- $f"
	nsenter --net=/run/natterjack/netns/gateway conntrack -L -f "$f" 2>&1 | grep -E "port=7000|conntrack" || true
done'

# The path of the flows across their slot coming home, packet by packet,
# from the stand-in's takeover until path_secs later: where a TCP flow
# stalls longer than its UDP sibling (a run on v1.2.6 had steered TCP stall
# 6.8 s against UDP's 1.4 s at the coming home, and the records could not
# say which hop lost its packets).
#
# path_capture NODE: a throwaway privileged pod on NODE that, for
# path_secs, prints every packet to or from outside's stream port that the
# host namespace sees (the pods' links, the tunnel's inner packets, the
# gateway link) and, from the moment it exists, the gateway namespace (the
# slot), each with its time (tcpdump -tt); counts the packets of those
# flows that each namespace's conntrack finds invalid (counters only, no
# verdict); and ends with conntrack's own statistics in both. Read with
# path_fetch.
path_secs="${PATH_CAPTURE_SECONDS:-180}"
path_pods=()
path_capture() {
	local pod
	pod="path-$(date +%s)-$RANDOM"
	kubectl -n e2e apply -f - >/dev/null <<EOF || return 1
apiVersion: v1
kind: Pod
metadata: {name: $pod, labels: {app: statesync-path}}
spec:
  nodeName: $1
  hostNetwork: true
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
    - name: path
      image: "$test_image"
      command: [bash, -c, $(jq -Rn --arg s "$path_script" '$s'), path, "$path_secs"]
      securityContext: {privileged: true}
      volumeMounts: [{name: run, mountPath: /run/natterjack, mountPropagation: HostToContainer}]
  volumes: [{name: run, hostPath: {path: /run/natterjack}}]
EOF
	path_pods+=("$1=$pod")
}
# shellcheck disable=SC2016 # expanded on the node, not here
path_script='secs="$1" gw=/run/natterjack/netns/gateway
counters() {
	"$@" nft -f - <<NFT
table inet njpath
delete table inet njpath
table inet njpath {
	chain prerouting {
		type filter hook prerouting priority -150; policy accept;
		meta l4proto tcp th sport 7000 ct state invalid counter
		meta l4proto tcp th dport 7000 ct state invalid counter
		meta l4proto udp th sport 7000 ct state invalid counter
		meta l4proto udp th dport 7000 ct state invalid counter
	}
	chain forward {
		type filter hook forward priority -150; policy accept;
		meta l4proto tcp th sport 7000 ct state invalid counter
		meta l4proto tcp th dport 7000 ct state invalid counter
	}
}
NFT
}
capture() {
	local tag="$1"
	shift
	"$@" tcpdump -l -n -tt -i any "port 7000" 2>/dev/null | awk -v t="$tag" "{print t, \$0; fflush()}" &
}
end=$(($(date +%s) + secs))
counters
capture host
in_gw=false
while (($(date +%s) < end)); do
	if ! $in_gw && [[ -e $gw ]] && nsenter --net=$gw true 2>/dev/null; then
		counters nsenter --net=$gw
		capture gw nsenter --net=$gw
		echo "gw namespace watched from $EPOCHREALTIME"
		in_gw=true
	fi
	sleep 0.2
done
pkill tcpdump
sleep 1
echo "-- invalid packets of port 7000, host namespace"
nft list table inet njpath
nft delete table inet njpath
echo "-- conntrack statistics, host namespace"
conntrack -S
if $in_gw; then
	echo "-- invalid packets of port 7000, gateway namespace"
	nsenter --net=$gw nft list table inet njpath
	nsenter --net=$gw nft delete table inet njpath
	echo "-- conntrack statistics, gateway namespace"
	nsenter --net=$gw conntrack -S
fi'
# path_client POD FILE: the steered TCP client's socket, sampled every
# 200 ms for path_secs: its retransmission timer, backoff and counts.
path_client() {
	# shellcheck disable=SC2016 # expanded in the pod
	kubectl -n e2e exec "$1" -- bash -c 'end=$(($(date +%s) + $1)); while (($(date +%s) < end)); do echo "@ $EPOCHREALTIME"; ss -tinH state established "( dport = :7000 )"; sleep 0.2; done' path "$path_secs" >"$2" 2>&1 &
	bg+=("$!")
}
# path_outside PORTS...: on outside, per second, the packets of the given
# ports of the slot's Elastic IP (the steered flows') in and out, so a stall
# shows on which side of the internet it is. Lines are "SECOND PORT:in=N
# PORT:out=N ...".
path_cid=""
# shellcheck disable=SC2016 # expanded on outside, not here
path_awk='{
	for (i = 1; i < NF; i++) if ($i == "IP") { src = $(i + 1); dst = $(i + 3) }
	sub(/:$/, "", dst)
	if (src ~ /\.7000$/) { p = dst; d = "out" } else { p = src; d = "in" }
	sub(/.*\./, "", p)
	s = int($1); k = p ":" d
	if (!(s in seen)) { seen[s] = 1; order[++m] = s }
	n[s, k]++; keys[k] = 1
}
END {
	for (i = 1; i <= m; i++) {
		s = order[i]; line = s
		for (k in keys) if ((s, k) in n) line = line " " k "=" n[s, k]
		print line
	}
}'
path_outside() {
	local f cmd
	f="$(printf ' or port %s' "$@")"
	cmd="command -v tcpdump >/dev/null || dnf -y -q install tcpdump >/dev/null 2>&1
timeout $path_secs tcpdump -l -n -tt 'port 7000 and (${f# or })' 2>/dev/null | awk '$path_awk'"
	path_cid="$(aws ssm send-command --instance-ids "$outside_id" --document-name AWS-RunShellScript \
		--parameters "$(jq -n --arg c "$cmd" --arg t "$((path_secs + 120))" '{commands: [$c], executionTimeout: [$t]}')" \
		--query Command.CommandId --output text 2>/dev/null)" || path_cid=""
}
# path_fetch DIR: every capture into DIR; the pods are deleted.
path_fetch() {
	local e n pod i phase s
	for e in "${path_pods[@]}"; do
		n="${e%%=*}" pod="${e#*=}"
		for ((i = 0; i < 30; i++)); do
			phase="$(kubectl -n e2e get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
			[[ "$phase" == Succeeded || "$phase" == Failed || -z "$phase" ]] && break
			sleep 2
		done
		kubectl -n e2e logs "$pod" >"$1/path-$n.txt" 2>&1 || true
		kubectl -n e2e delete pod "$pod" --wait=false >/dev/null 2>&1 || true
	done
	path_pods=()
	if [[ -n "$path_cid" ]]; then
		for ((i = 0; i < 60; i++)); do
			s="$(aws ssm get-command-invocation --command-id "$path_cid" --instance-id "$outside_id" --query Status --output text 2>/dev/null || echo Pending)"
			[[ "$s" =~ ^(Pending|InProgress|Delayed)$ ]] || break
			sleep 2
		done
		aws ssm get-command-invocation --command-id "$path_cid" --instance-id "$outside_id" \
			--query StandardOutputContent --output text >"$1/path-outside.txt" 2>&1 || true
		path_cid=""
	fi
}

# diag: everything that explains a failure, into $OUT/statesync-diag-*.
diag() {
	local d p s n
	d="$OUT/statesync-diag-$(date -u +%Y%m%dT%H%M%S)"
	mkdir -p "$d"
	echo "diagnostics in $d" >&2
	{
		kubectl get egresspools -o yaml
		kubectl get nodes -o wide -L "topology.kubernetes.io/zone,$role"
		kubectl -n "$ns" get pods -o wide
	} >"$d/cluster.txt" 2>&1 || true
	kubectl get events -A --sort-by=.metadata.creationTimestamp >"$d/events.txt" 2>&1 || true
	for p in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
		kubectl -n "$ns" logs "$p" --since=20m >"$d/${p#pod/}.log" 2>&1 || true
		kubectl -n "$ns" get "$p" -o yaml >"$d/${p#pod/}.yaml" 2>&1 || true
	done
	{
		for s in $(slot_ids); do
			echo "--- $s ($(sfield "$s" public_ip), egress $(sfield "$s" egress_ip))"
			aws ec2 describe-network-interfaces --network-interface-ids "$s" \
				--query 'NetworkInterfaces[0].{status: Status, attachment: Attachment, ips: PrivateIpAddresses}' --output json
			echo "Elastic IP on: $(eip_on "$(sfield "$s" public_ip)")"
		done
		if $lb; then
			aws elbv2 describe-target-health --target-group-arn "$tg" --output json
		else
			# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
			aws ec2 describe-route-tables --filters "Name=tag:Name,Values=$cluster-private-*" \
				--query 'RouteTables[].[Tags[?Key==`Name`].Value | [0], Routes]' --output json
		fi
	} >"$d/ec2.txt" 2>&1 || true
	cp "$work"/*.json "$OUT"/statesync-timeline-* "$d/" 2>/dev/null || true
	# The flows: each pod's state, every record, and what runs in it.
	kubectl -n e2e get pods -o wide >"$d/e2e-pods.txt" 2>&1 || true
	for p in $(kubectl -n e2e get pods -l app=statesync-flow -o name 2>/dev/null); do
		kubectl -n e2e describe "$p" >"$d/${p#pod/}.describe.txt" 2>&1 || true
		kubectl -n e2e logs "$p" >"$d/${p#pod/}.log" 2>&1 || true
		kubectl -n e2e exec "${p#pod/}" -- sh -c 'ps -o pid,stat,etime,args; ls -la /tmp' >"$d/${p#pod/}.ps.txt" 2>&1 || true
	done
	progress >"$d/flows-progress.txt" 2>&1 || true
	# The flows' connection tracking on the case's gateways, as their
	# kernels have it now.
	for n in "${diag_nodes[@]}"; do
		[[ -n "$n" ]] || continue
		gw_conntrack "$n" >"$d/conntrack-$n.txt" 2>&1 || true
	done
	snapshot "at the failure" >"$d/metrics.txt" 2>&1 || true
	path_fetch "$d"
	kubectl get egresspools -o yaml >&2 2>/dev/null || true
	kubectl -n "$ns" get pods -o wide >&2 2>/dev/null || true
	kubectl get events -A --field-selector involvedObject.kind=EgressPool >&2 2>/dev/null || true
	kubectl -n "$ns" get events --field-selector reason=StateSyncTakeover >&2 2>/dev/null || true
}

printf '\n# %s: %s mode, %s, cases %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$mode" "$($v6 && echo "IPv6 (NAT64)" || echo IPv4)" "$cases" >>"$results"

step "cluster $cluster in $region ($mode, $($v6 && echo NAT64 || echo IPv4))"
aws eks update-kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
eventually 900 "eight nodes ready" nodes_ready
vpc="$(aws ec2 describe-network-interfaces --network-interface-ids "$(slot_ids | head -n 1)" --query 'NetworkInterfaces[0].VpcId' --output text)"
src=()
for zz in "${zones[@]}"; do
	s="$(kubectl get nodes -l "topology.kubernetes.io/zone=$zz,kubernetes.io/arch=amd64" -o jsonpath='{.items[0].metadata.name}')"
	src+=("$s")
	kubectl label node "$s" "$role=source" --overwrite >/dev/null
done
label_gateways
src_a="${src[0]}"
src_arch="$(kubectl get node "$src_a" -o jsonpath='{.metadata.labels.kubernetes\.io/arch}')"
[[ "$src_arch" == amd64 || "$src_arch" == arm64 ]] || fail "$src_a's architecture is '$src_arch'"

step "images"
pw="$(aws ecr get-login-password)"
crane auth login "$registry_host" -u AWS -p "$pw" >/dev/null
helm registry login "$registry_host" --username AWS --password-stdin <<<"$pw" >/dev/null 2>&1
crane copy "$netshoot" "$registry/netshoot:test" >/dev/null
test_image="$registry/netshoot@$(crane digest "$registry/netshoot:test")"
version="v0.0.0-statesync.$(date -u +%Y%m%d%H%M%S)"
VERSION="$version" REGISTRY="$registry" OUT="$work/dist" "$root/hack/release.sh" >"$work/release.log" 2>&1 ||
	fail "release failed: $(tail -n 30 "$work/release.log")"
# The stream client, hack/fakecloud's as in the kind suite, in an image of
# its own: each flow runs as its pod's only process, so its end, exit code
# and every progress record are the kubelet's to keep, not a background
# process's under kubectl exec (the first EKS run lost both flows' records
# that way).
mkdir -p "$work/layer/usr/local/bin"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$src_arch" GOWORK=off go build -o "$work/layer/usr/local/bin/stream" ./hack/fakecloud) ||
	fail "could not build the stream client"
tar -C "$work/layer" -cf "$work/stream.tar" usr
crane append --platform "linux/$src_arch" -b "$test_image" -f "$work/stream.tar" -t "$registry/netshoot:stream-${version#v0.0.0-}" >/dev/null ||
	fail "could not push the stream client's image"
stream_image="$registry/netshoot@$(crane digest "$registry/netshoot:stream-${version#v0.0.0-}")"

step "install"
helm upgrade --install "$release" "oci://$registry/charts/natterjack" --version "${version#v}" -n "$ns" --create-namespace \
	--set clusterName="$cluster" --set controller.aws.region="$region" >/dev/null
kubectl -n "$ns" rollout status deploy/natterjack-controller --timeout=300s >/dev/null || fail "controller did not roll out"
kubectl -n "$ns" rollout status ds/natterjack-agent --timeout=600s >/dev/null || fail "agents did not become ready"
# Only the suite's own policy may steer: another could steer the routed
# flows, or steer the steered ones to another pool.
# A run's own policy, left by a run before (its namespace is deleted
# without waiting), is not another.
kubectl -n e2e delete egresspolicy statesync-steered --ignore-not-found >/dev/null 2>&1 || true
policies="$(kubectl get egresspolicies -A -o name 2>/dev/null; kubectl get clusteregresspolicies -o name 2>/dev/null)"
[[ -z "$policies" ]] || fail "policies would steer the test's flows; remove them first: $policies"
# The pool's route settings and stateSync come from the module's output.
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata: {name: default}
spec:
  gatewayNodeSelector: {$role: gateway}
  probe: {intervalMilliseconds: 200, failureThreshold: 5}
  drainSeconds: 20
  $nat64_spec
$(sed '/^$/d; s/^/  /' <<<"$pool_route")
EOF
[[ "$(kubectl get egresspool default -o jsonpath='{.spec.stateSync}')" == Enabled ]] || fail "the pool did not take stateSync: Enabled"
eventually 600 "every slot active" all_active
for n in $(gateways); do eventually 120 "$n passes its self-tests" gw_ready "$n"; done
missing() { [[ "$(kubectl get egresspool default -o jsonpath='{.status.conditions[?(@.type=="EgressAddressMissing")].status}')" != True ]]; }
missing || fail "the pool reports slots without an egress address: $(kubectl get egresspool default -o jsonpath='{.status.conditions[?(@.type=="EgressAddressMissing")].message}')"
kubectl get egresspool default -o wide
record "install: $(slot_ids | grep -c .) slots active in $mode mode; pool route settings from the module: $(tr '\n' ' ' <<<"$pool_route")"

step "egress addresses and Elastic IPs, as EC2 reports them"
eventually 300 "every slot holds its egress address with its Elastic IP associated on it (EC2)" all_egress_home
eventually 120 "every slot, held by its gateway, carries the untracked group that keeps EC2 from tracking its connections (EC2)" all_untracked
record "every held slot carries the untracked security group (EC2)"
for s in $(slot_ids); do
	record "ec2: $s ($(sfield "$s" availability_zone)) holds egress $(sfield "$s" egress_ip); $(sfield "$s" public_ip) associated with $(eip_on "$(sfield "$s" public_ip)")"
done
if $lb; then
	for s in $(slot_ids); do eventually 600 "$(sfield "$s" target_ip) registered and healthy" target_healthy "$(sfield "$s" target_ip)"; done
	record "ec2: every target address registered and healthy"
fi

step "test pods and metrics access"
kubectl create namespace e2e --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sa_ready() { kubectl -n e2e get serviceaccount default >/dev/null 2>&1; }
# The steered flows' pods, and no others, are selected: the routed ones
# carry steer: "off".
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata: {name: statesync-steered, namespace: e2e}
spec:
  poolName: default
  podSelector: {matchLabels: {steer: "on"}}
EOF
eventually 60 "namespace e2e has its default service account" sa_ready
kubectl -n "$ns" create serviceaccount e2e-statesync-metrics --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create clusterrole e2e-statesync-metrics --verb=get --non-resource-url=/metrics --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create clusterrolebinding e2e-statesync-metrics --clusterrole=e2e-statesync-metrics \
	--serviceaccount="$ns:e2e-statesync-metrics" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# probe: host network, for metrics and the sync port's positive control.
# The flows run in pods of their own (start_flow).
kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: probe}
spec:
  nodeName: $src_a
  hostNetwork: true
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
kubectl -n e2e wait pod/probe --for=condition=Ready --timeout=300s >/dev/null || fail "the probe pod did not start"
for n in $(gateways); do eventually 120 "$n's agent metrics are readable" agent_metrics "$n"; done

step "the sync port"
# The module opens TCP 6087 between the node security groups (the cluster
# security group here, referencing itself).
cluster_sg="$(aws eks describe-cluster --name "$cluster" --query cluster.resourcesVpcConfig.clusterSecurityGroupId --output text)"
# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
rule="$(aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$cluster_sg" \
	--query 'SecurityGroupRules[?!IsEgress && IpProtocol==`tcp` && FromPort==`6087` && ToPort==`6087`].ReferencedGroupInfo.GroupId' --output text)"
[[ "$rule" == "$cluster_sg" ]] || fail "the node security group $cluster_sg has no TCP 6087 rule from itself: '$rule'"
record "sync port: $cluster_sg admits TCP 6087 from itself (the module's rule)"
# Positive control: a node reaches every gateway's sync port.
gw_ips=()
for n in $(gateways); do
	gw_ips+=("$(node_ipv4 "$n")")
	eventually 60 "$n's sync port answers a node" sync_port "$n"
done
# Nothing outside the nodes reaches it: not the attacker in a slot subnet,
# on the gateways' own addresses or on any slot address. The addresses are
# probed at once, each for 4 s: one after another they took over a minute.
probe_ips=("${gw_ips[@]}")
for s in $(slot_ids); do
	probe_ips+=("$(sfield "$s" egress_ip)")
	$lb && probe_ips+=("$(sfield "$s" target_ip)")
	probe_ips+=("$(aws ec2 describe-network-interfaces --network-interface-ids "$s" --query 'NetworkInterfaces[0].PrivateIpAddress' --output text)")
done
cid="$(aws ssm send-command --instance-ids "$attacker_id" --document-name AWS-RunShellScript \
	--parameters "$(jq -n --arg c "for ip in ${probe_ips[*]}; do (if timeout 4 bash -c \"exec 3<>/dev/tcp/\$ip/6087\" 2>/dev/null; then echo \"\$ip open\"; else echo \"\$ip closed\"; fi) & done; wait" '{commands: [$c]}')" \
	--query Command.CommandId --output text)" || fail "could not run the attacker's probe"
ssm_done() { [[ "$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$attacker_id" --query Status --output text 2>/dev/null)" =~ ^(Success|Failed|TimedOut|Cancelled)$ ]]; }
eventually 300 "the attacker's probe of the sync port finished" ssm_done
probed="$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$attacker_id" --query StandardOutputContent --output text)"
[[ "$(grep -c ' closed$' <<<"$probed")" == "${#probe_ips[@]}" ]] ||
	fail "the attacker reached the sync port, or its probe did not run: $(tr '\n' ' ' <<<"$probed")"
record "sync port: every gateway's is open to a node; from the attacker in the slot subnet, all ${#probe_ips[@]} gateway and slot addresses were closed"

# --- The flows ----------------------------------------------------------------
# start_flow PROTO SECONDS WANT [steered]: a PROTO flow to outside's stream
# port for SECONDS, from a pod of its own on the source node that no policy
# selects (its flows follow the route) or, with "steered", that the suite's
# policy selects (its node's agent steers them; the client waits 5 seconds
# first, so the agent steers it from its first packet), through the
# gateway whose public address is WANT (any of zone z's when WANT is
# empty): a flow the load balancer or the node's ring gives another gateway
# is ended and opened again, from another port. Where a flow may land on
# another gateway (steered, or routed behind the load balancer, with a
# WANT), candidates are opened four at a time and the first through WANT is
# kept, the others ended: one at a time, the tries before a hit (seven in
# one case of a release run, 11s each) delayed the flows, so the failure,
# and the end of every flow, by over a minute. The pod's log is the
# client's: a partial record as soon as the first answer comes and every
# 5s, and the final record when it ends. Sets flow_pod and flow_first, the
# first source outside saw (not printed: a failure inside a command
# substitution would not end the run).
flow_pod="" flow_first="" tcp_pod="" udp_pod="" case_name=""
# first_source POD: the first source in POD's records, if any yet.
# Never fails: a pod still starting has no log yet.
first_source() { kubectl -n e2e logs "$1" 2>/dev/null | jq -Rr 'fromjson? | select(.sources | length > 0) | .sources[0]' | head -n 1 || true; }
# flow_through FIRST WANT: FIRST, a flow's first source, is through WANT
# (any of zone z's slots when WANT is empty).
flow_through() { [[ -n "$1" ]] && { [[ -n "$2" && "$1" == "$2:"* ]] || [[ -z "$2" && -n "$(slot_of_ip "${1%:*}")" ]]; }; }
start_flow() {
	local p="$1" secs="$2" want="$3" kind="${4:-routed}" i=0 k=1 j pod phase ips steer="off" cmd pending kept
	local -a batch
	local -A first=()
	cmd="exec /usr/local/bin/stream stream -proto $p -target '$target' -duration ${secs}s -progress 5s"
	if [[ "$kind" == steered ]]; then
		steer=on cmd="sleep 5; $cmd"
	fi
	if [[ -n "$want" ]] && { [[ "$kind" == steered ]] || $lb; }; then k=4; fi
	while ((i < 20)); do
		batch=()
		for ((j = 0; j < k && i < 20; j++, i++)); do
			pod="flow-$p-$case_name-$i"
			[[ "$kind" == steered ]] && pod="steered-$p-$case_name-$i"
			kubectl -n e2e delete pod "$pod" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
			kubectl -n e2e apply -f - >/dev/null <<EOF || fail "could not create $pod"
apiVersion: v1
kind: Pod
metadata: {name: $pod, labels: {app: statesync-flow, case: $case_name, proto: $p, steer: "$steer"}}
spec:
  nodeName: $src_a
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  containers:
    - name: stream
      image: "$stream_image"
      command: [sh, -c, "$cmd"]
EOF
			batch+=("$pod")
			first[$pod]=""
		done
		# Until a candidate is through WANT, or every one has a first source
		# or has ended ("-": ended without one).
		kept=""
		for _ in $(seq 90); do
			pending=0
			for pod in "${batch[@]}"; do
				if [[ -z "${first[$pod]}" ]]; then
					first[$pod]="$(first_source "$pod")"
					if [[ -z "${first[$pod]}" ]]; then
						phase="$(kubectl -n e2e get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
						if [[ "$phase" == Succeeded || "$phase" == Failed ]]; then first[$pod]="-"; else pending=$((pending + 1)); fi
					fi
				fi
				if flow_through "${first[$pod]}" "$want"; then
					kept="$pod"
					break 2
				fi
			done
			((pending == 0)) && break
			sleep 1
		done
		for pod in "${batch[@]}"; do
			[[ "$pod" == "$kept" ]] && continue
			[[ -n "$kept" ]] || echo "the $kind $p flow of $pod left from \"${first[$pod]#-}\", not ${want:-a slot}; again: $(kubectl -n e2e logs "$pod" 2>&1 | tail -n 2 | tr '\n' ' ')" >&2
			kubectl -n e2e delete pod "$pod" --grace-period=0 --wait=false >/dev/null 2>&1 || true
		done
		if [[ -n "$kept" ]]; then
			flow_pod="$kept" flow_first="${first[$kept]}"
			if $v6; then
				ips="$(kubectl -n e2e get pod "$kept" -o jsonpath='{.status.podIPs[*].ip}')"
				[[ "$ips" == *:* && "$ips" != *.* ]] || fail "$kept has addresses $ips, not IPv6 alone"
			fi
			return 0
		fi
	done
	fail "no $kind $p flow left through ${want:-a slot} in 20 tries"
}
# The flows by name: the routed pair, then the steered one.
flow_names=(tcp udp steered-tcp steered-udp)
pod_phase() { kubectl -n e2e get pod "$1" -o jsonpath='{.status.phase}'; }
flows_done() {
	local p pod
	for p in "${flow_names[@]}"; do
		pod="${p//-/_}_pod"
		[[ "$(pod_phase "${!pod}")" =~ ^(Succeeded|Failed)$ ]] || return 1
	done
}
# fetch_flows CASE: every record of both flows into $OUT, and each final
# record into $work. A client that did not end well is a failure that says
# how far its flow got.
fetch_flows() {
	local p pod
	for p in "${flow_names[@]}"; do
		pod="${p//-/_}_pod"
		pod="${!pod}"
		kubectl -n e2e logs "$pod" >"$OUT/statesync-$1-$p.log" 2>&1 || fail "could not read $pod's records"
		jq -Rc 'fromjson? | select(.partial != true)' "$OUT/statesync-$1-$p.log" | tail -n 1 >"$work/$1-$p.json"
		[[ "$(pod_phase "$pod")" == Succeeded && -s "$work/$1-$p.json" ]] ||
			fail "$1: the $p client ($pod) did not end with a record: $(kubectl -n e2e get pod "$pod" -o jsonpath='{.status.containerStatuses[0].state}' 2>&1); last: $(tail -n 1 "$OUT/statesync-$1-$p.log")"
		cp "$work/$1-$p.json" "$OUT/statesync-$1-$p.json"
	done
}
# progress: how far each flow has got, from its last record.
progress() {
	local p pod
	for p in "${flow_names[@]}"; do
		pod="${p//-/_}_pod"
		pod="${!pod}"
		[[ -n "$pod" ]] || continue
		echo "   $p ($pod): $(kubectl -n e2e logs "$pod" 2>/dev/null | tail -n 1)"
	done
}
# survived CASE PUBLIC SECONDS: both flows kept one source, on PUBLIC, and
# were answered to their end; the TCP one saw no error (a reset, or the
# server closing it) and had every message answered. The UDP flow's
# longest gap, the path's, is under MAX_GAP_MS. TCP's is longer: lost
# segments are retransmitted after RTO, 2·RTO, 4·RTO, ... (Linux: RTO at
# least 200 ms, and up to about 1 s on an internet path with jitter), so
# it resumes at the first retransmission after the path is back: before
# twice the path's gap plus the first RTO, counted from when the first
# lost segment left. The bound allows an RTO of up to 1 s on both ends,
# 2 x (UDP gap + 1000) + 1000 ms, the last second covering the 100 ms
# message spacing and the backlog flushing. Observed: on b03ca3b Direct
# TCP 1.78 and 1.74 s against UDP 1.3 and 1.1 s, load balancer 27.7 s
# against 13.9 s; on 21aa943 load balancer 9.2 s against 4.0 s.
survived() {
	local p r udp_gap gap
	for p in udp tcp steered-udp steered-tcp; do
		# Each TCP flow's bound is its own UDP twin's gap: the routed and
		# the steered path are back at different moments.
		[[ "$p" == *udp ]] && udp_gap="$(jq -r '.maxGapMs' "$work/$1-$p.json")"
		r="$(cat "$work/$1-$p.json")"
		gap="$max_gap_ms"
		[[ "$p" == steered-* ]] && gap="$steered_gap_ms"
		record "$1: $p's longest gap: $(gap_when "$r" "$start")"
		jq -e --arg pub "$2:" --argjson end $((($3 - 3) * 1000)) --argjson gap "$gap" --argjson udpgap "$udp_gap" \
			'(.sources | length) == 1 and (.sources[0] | startswith($pub)) and .lastMs >= $end and
				(if .proto == "udp" then .maxGapMs < $gap else .err == null and .received == .sent and .maxGapMs < 2 * ($udpgap + 1000) + 1000 end)' <<<"$r" >/dev/null ||
			fail "$1: the $p flow did not survive its gateway's death (UDP gap bound $gap ms; TCP gap bound 2 x (UDP gap $udp_gap ms + 1000) + 1000): $r"
		record "$1: $p kept one source, $(jq -r '.sources[0]' <<<"$r"); $(jq -r '.received' <<<"$r") of $(jq -r '.sent' <<<"$r") answered; longest gap $(jq -r '.maxGapMs' <<<"$r") ms; last answer at $(jq -r '.lastMs' <<<"$r") ms of ${3}s; error: $(jq -r '.err // "none"' <<<"$r")"
	done
}
# gap_when RECORD DIED: when RECORD's longest gap began, on the wall clock
# and from DIED (the failure, in epoch seconds), and how long it was, so
# each flow's gap can be set beside the timeline and the other flow's.
gap_when() {
	jq -r --argjson died "$2" '
		if (.startedAt // "") == "" then "\(.maxGapMs) ms, from \(.maxGapAtMs // "?") ms into the flow"
		else
			((.startedAt | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) * 1000
				+ ((.startedAt | capture("\\.(?<f>[0-9]+)Z$").f // "0") | ("0." + .) | tonumber * 1000 | floor)
				+ (.maxGapAtMs // 0)) as $at
			| "\(.maxGapMs) ms, from \(($at / 1000 | floor) | strftime("%H:%M:%S")) (\(.maxGapAtMs) ms into the flow; \((($at / 1000) - $died) * 10 | round / 10)s after the failure)"
		end' <<<"$1"
}
# broke CASE SECONDS: both flows lost their source or their answers, or the
# TCP one was reset.
broke() {
	local p r
	for p in "${flow_names[@]}"; do
		r="$(cat "$work/$1-$p.json")"
		jq -e --argjson end $((($2 - 3) * 1000)) '(.sources | length) > 1 or .lastMs < $end or (.proto == "tcp" and .err != null)' <<<"$r" >/dev/null ||
			fail "$1: the $p flow survived its gateway's death without state sync, so the suite cannot tell: $r"
		record "$1: $p broke, as without state sync: $r"
	done
}
# took_over ADDRESS N SINCE: gateways recorded committing ADDRESS's flows,
# creating some, at least N times since SINCE (RFC 3339).
took_over() {
	local evs n
	evs="$(kubectl -n "$ns" get events -o json |
		jq -r --arg since "$3" '.items[] | select(.reason == "StateSyncTakeover" and ((.series.lastObservedTime // .lastTimestamp // .eventTime // .metadata.creationTimestamp // "") >= $since)) | "\(.involvedObject.name): \(.message)"')"
	n="$(grep -cE "egress address $1: [1-9][0-9]* flows created" <<<"$evs" || true)"
	((n >= $2)) || fail "gateways recorded committing $1's flows $n times since $3, not $2: $evs"
	grep -E "egress address $1:" <<<"$evs" | sed 's|^|   |' | tee -a "$results"
}
# timeline SLOT FILE: as often as its calls allow (a few seconds), where EC2 has SLOT's egress
# address, its Elastic IP and its route or target address, and the pool's
# view of SLOT, until killed.
timeline() {
	set +e
	local s="$1" f="$2" eg pub at state
	eg="$(sfield "$s" egress_ip)" pub="$(sfield "$s" public_ip)"
	while :; do
		# The pool's view first, EC2's untracked group after it: the
		# controller takes the group off before it detaches the slot and
		# writes the status after both, so a sample that shows the slot on
		# no node read the group after it came off.
		at="$(date -u +%H:%M:%S)"
		state="$(kubectl get egresspool default -o jsonpath="{.status.slots[?(@.id==\"$s\")].state}@{.status.slots[?(@.id==\"$s\")].node}" 2>/dev/null)"
		printf '%s egress-on=%s eip-on=%s path-on=%s target-health=%s untracked=%s slot=%s\n' "$at" \
			"$(holder "$eg" 2>/dev/null)" "$(eip_on "$pub" 2>/dev/null | tr ' ' /)" "$(path_on "$s" 2>/dev/null)" "$(target_health "$s" 2>/dev/null)" "$(untracked "$s" && echo yes || echo no)" \
			"$state" >>"$f"
		sleep 1
	done
}

# run_case CASE: one gateway failure, as described at the top.
run_case() {
	local c="$1" synced=true secs="$stream_secs" first_tcp victim_pub victim taker victim_node taker_node victim_instance eg start since tl wd mv n leader leader_node held home_node
	[[ "$c" == control ]] && synced=false secs="$control_secs"
	case_name="$c" tcp_pod="" udp_pod="" steered_tcp_pod="" steered_udp_pod="" diag_nodes=()
	step "case $c: preconditions"
	eventually 1500 "every slot active" all_active
	eventually 300 "every slot holds its egress address with its Elastic IP (EC2)" all_egress_home
	eventually 900 "$z has a spare node for a slot to come home to" has_spare "$z"
	for n in $(gateways); do eventually 120 "$n passes its self-tests" gw_ready "$n"; done
	if $synced; then
		for n in $(gateways); do eventually 120 "$n syncs" sync_running "$n"; done
	else
		kubectl patch egresspool default --type merge -p '{"spec":{"stateSync":"Disabled"}}' >/dev/null || fail "could not turn stateSync off"
		for n in $(gateways); do eventually 120 "$n stops syncing" sync_stopped "$n"; done
		eventually 120 "no slot carries the untracked group once the pool stops syncing (EC2)" none_untracked
		record "$c: no slot carries the untracked group with stateSync Disabled (EC2)"
		record "$c: the pool's stateSync is Disabled; no gateway syncs"
	fi

	step "case $c: flows"
	# Each flow runs $secs from its own start, and a flow that needs tries
	# to leave through its slot eats into the others' time: if too little
	# is left for the flows to outlast the death (the control's must still
	# run when its gateway dies; a synced case's must outlast coming home),
	# start them all again.
	local need=45 attempt flows_start
	$synced && need=100
	for attempt in 1 2 3; do
	flows_start=$(date +%s)
	start_flow tcp "$secs" ""
	# shellcheck disable=SC2034 # each *_pod is read by name (flows_done)
	first_tcp="$flow_first" tcp_pod="$flow_pod"
	victim_pub="${first_tcp%:*}"
	victim="$(slot_of_ip "$victim_pub")"
	[[ "$(sfield "$victim" availability_zone)" == "$z" ]] || fail "the flow left from $victim_pub, a slot outside $z"
	start_flow udp "$secs" "$victim_pub"
	udp_pod="$flow_pod"
	start_flow tcp "$secs" "$victim_pub" steered
	steered_tcp_pod="$flow_pod"
	start_flow udp "$secs" "$victim_pub" steered
	# shellcheck disable=SC2034 # read by name (flows_done)
	steered_udp_pod="$flow_pod"
	taker="$(zone_slots "$z" | grep -vxF "$victim")"
	[[ "$(grep -c . <<<"$taker")" == 1 ]] || fail "$z has slots $(zone_slots "$z" | tr '\n' ' '); the suite needs two"
	victim_node="$(slot "$victim" node)" taker_node="$(slot "$taker" node)"
	[[ -n "$victim_node" && -n "$taker_node" ]] || fail "$victim or $taker is on no node"
	victim_instance="$(node_instance "$victim_node")"
	diag_nodes=("$taker_node")
	eg="$(sfield "$victim" egress_ip)"
	path_is "$victim" "$victim" || fail "the flows leave from $victim_pub, but $victim's route or target address is on $(path_on "$victim")"
	record "$c: TCP from $first_tcp and UDP from $(first_source "$udp_pod"), routed, and steered TCP from $(first_source "$steered_tcp_pod") and UDP from $flow_first, through $victim (egress $eg) on $victim_node ($victim_instance); its stand-in is $taker on $taker_node"
	leader="$(kubectl -n "$ns" get lease natterjack-controller -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
	leader_node="$(kubectl -n "$ns" get pod "${leader%%_*}" -o jsonpath='{.spec.nodeName}' 2>/dev/null || true)"
	record "$c: controller leader ${leader%%_*} on ${leader_node:-?}$([[ "$leader_node" == "$victim_node" ]] && echo ", which dies with the gateway")"
	if $synced; then
		eventually 90 "$taker_node caches the flows of $victim's egress address" caches "$taker_node" 4
	fi
	(($(date +%s) - flows_start <= secs - need)) && break
	echo "$c: starting the flows took $(($(date +%s) - flows_start))s of their ${secs}s; they need ${need}s left when the gateway dies: again" >&2
	((attempt < 3)) || fail "$c: three tries to start the flows left them under ${need}s of their ${secs}s"
	kubectl -n e2e delete pod -l "app=statesync-flow,case=$c" --grace-period=0 --wait=true >/dev/null 2>&1 || true
	done
	snapshot "$c, before"
	# The timeline goes straight to $OUT, so a failure keeps it as it was.
	tl="$OUT/statesync-timeline-$c.txt"
	: >"$tl"
	timeline "$victim" "$tl" &
	wd=$!
	bg+=("$wd")
	sleep 5

	step "case $c: $victim_node dies"
	since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	start=$(date +%s)
	case "$c" in
	stop)
		aws ec2 stop-instances --instance-ids "$victim_instance" --force >/dev/null || fail "could not stop $victim_instance"
		stopped+=("$victim_instance")
		;;
	*) aws ec2 terminate-instances --instance-ids "$victim_instance" >/dev/null || fail "could not terminate $victim_instance" ;;
	esac
	t() { echo "$(($(date +%s) - start))s"; }
	# The move, sampled as fast as EC2 answers for a minute: where the
	# egress address and the Elastic IP are, in that order, each sample.
	(
		set +e
		for _ in $(seq 60); do
			printf '%s egress-on=%s eip-on=%s\n' "$(date -u +%H:%M:%S)" "$(holder "$eg" 2>/dev/null)" "$(eip_on "$victim_pub" 2>/dev/null | tr ' ' /)"
		done >"$OUT/statesync-move-$c.txt"
	) &
	mv=$!
	bg+=("$mv")
	# Where the slot is attached and what groups it carries, sampled
	# together, until it is home: the controller must never attach it
	# carrying the untracked group.
	aw_file="$OUT/statesync-attach-$c.txt"
	: >"$aw_file"
	attach_watch "$victim" "$aw_file" &
	aw=$!
	bg+=("$aw")
	if $synced; then
		eventually 60 "$victim's untracked group comes off while its node is dead (EC2)" tracked "$victim"
		record "$c: $victim's untracked group off after $(t)"
		untracked "$taker" || fail "$c: the stand-in $taker does not carry the untracked group (EC2)"
		eventually 180 "$victim's egress address $eg moves to $taker (EC2)" holder_is "$eg" "$taker"
		record "$c: egress address $eg on $taker after $(t)"
		# The design's assumption 2: the Elastic IP does not follow its
		# private address by itself (the timeline has every reading).
		record "$c: AWS-EVIDENCE eip-after-move: as $eg reached $taker, EC2 reported $victim_pub on $(eip_on "$victim_pub")"
		eventually 120 "$victim_pub is associated with $eg on $taker (EC2)" eip_is "$victim_pub" "$taker" "$eg"
		record "$c: $victim_pub associated with $eg on $taker after $(t)"
		eventually 120 "$victim's $($lb && echo "target address" || echo route) follows to $taker" path_is "$victim" "$taker"
		record "$c: $($lb && echo "target address $(sfield "$victim" target_ip)" || echo "route $dest") on $taker after $(t)"
		held="$(kubectl -n "$ns" get pod "$(agent_pod "$taker_node")" \
			-o jsonpath='{.status.conditions[?(@.type=="natterjack.io/egress-held")].status} {.status.conditions[?(@.type=="natterjack.io/egress-held")].message}' 2>/dev/null || true)"
		record "$c: $taker_node's egress-held condition: ${held:-none}"
		gw_conntrack "$taker_node" >"$OUT/statesync-conntrack-$c-standin.txt" 2>&1 || true
		record "$c: the stand-in's connection tracking for port 7000 in statesync-conntrack-$c-standin.txt; flows so far:"
		progress | tee -a "$results"
		# From here to well past the coming home: the packets at the source,
		# the stand-in, every node the slot may come home to, and outside,
		# and the steered TCP client's socket.
		local pn st su
		for pn in "$src_a" "$taker_node" $(eligible_in "$z"); do
			[[ "$pn" == "$victim_node" || " ${path_pods[*]} " == *" $pn="* ]] && continue
			path_capture "$pn" || echo "$c: could not capture on $pn" >&2
		done
		st="$(first_source "$steered_tcp_pod")" su="$(first_source "$steered_udp_pod")"
		path_outside "${st##*:}" "${su##*:}"
		path_client "$steered_tcp_pod" "$OUT/statesync-path-$c-client.txt"
		record "$c: capturing the flows' path for ${path_secs}s on ${#path_pods[@]} nodes and outside (statesync-path-$c-*)"
	else
		# Without state sync the address stays with its slot; only the
		# route or target address fails over.
		eventually 180 "$victim's $($lb && echo "target address" || echo route) fails over to $taker" path_is "$victim" "$taker"
		record "$c: $($lb && echo "target address" || echo route) on $taker after $(t)"
	fi
	elsewhere() { [[ -n "$(slot "$victim" node)" && "$(slot "$victim" node)" != "$victim_node" ]]; }
	eventually 900 "$victim moves to another node" elsewhere
	record "$c: $victim assigned to $(slot "$victim" node) after $(t); untracked group on it now: $(untracked "$victim" && echo yes || echo no)"
	if $synced; then
		home() { egress_home "$victim" && [[ "$(slot "$victim" state)" == Active ]] && path_is "$victim" "$victim"; }
		eventually 900 "$victim serves again with its egress address, Elastic IP and $($lb && echo "target address" || echo route) home" home
		home_node="$(slot "$victim" node)"
		diag_nodes+=("$home_node")
		eventually 120 "$victim carries the untracked group again, held on $home_node (EC2)" untracked "$victim"
		# Off once the death is known, and never on again while the slot is
		# on no instance or its dead one. Judged from the attachment samples
		# alone: each reads the slot's attachment and its groups in one EC2
		# call, so it shows them as they were at one moment (the timeline
		# reads the pool's status and EC2's groups seconds apart, and a
		# status from before an attach beside groups read after it looked
		# like the group on a slot on no node). From the death on, the group
		# shows only while the slot is still on its dead instance, until the
		# first sample without it, within untracked_off_s; from then on, no
		# sample on no instance, or on the dead one (unless the slot comes
		# home to it), shows it. Its new instance is judged below.
		kill "$aw" 2>/dev/null || true
		local ugs died off off_line bad home_instance untracked_off_s=30
		ugs="$(untracked_ids | paste -sd'|' -)"
		[[ -n "$ugs" ]] || fail "$c: found none of the cluster's untracked groups (EC2)"
		died="$(date -u -d "@$start" +%H:%M:%S 2>/dev/null || date -u -r "$start" +%H:%M:%S)"
		home_instance="$(node_instance "$home_node")"
		# The samples are in order, and more than one can share a second: the
		# first sample without the group is found by its line, and "again"
		# means a later line, not a later second.
		read -r off off_line < <(awk -v d="$died" -v dead="$victim_instance" -v ugs="$ugs" '$1 >= d && ($3 == dead || $3 == "none") && $4 !~ ugs {print $1, NR; exit}' "$aw_file")
		[[ -n "$off" ]] || fail "$c: $victim's untracked group never came off after its node died (see $aw_file)"
		(($(date -u -d "1970-01-01T$off" +%s 2>/dev/null || date -u -j -f %H:%M:%S "$off" +%s) - $(date -u -d "1970-01-01T$died" +%s 2>/dev/null || date -u -j -f %H:%M:%S "$died" +%s) <= untracked_off_s)) ||
			fail "$c: $victim's untracked group came off at $off, more than ${untracked_off_s}s after its node died at $died (see $aw_file)"
		bad="$(awk -v d="$died" -v ugs="$ugs" '$1 >= d && $3 == "none" && $4 ~ ugs' "$aw_file")"
		[[ -z "$bad" ]] || fail "$c: $victim carried the untracked group on no instance after its node died: $bad (see $aw_file)"
		bad="$(awk -v o="$off_line" -v dead="$victim_instance" -v home="$home_instance" -v ugs="$ugs" 'NR > o && $3 == dead && dead != home && $4 ~ ugs' "$aw_file")"
		[[ -z "$bad" ]] || fail "$c: $victim carried the untracked group again on its dead instance: $bad (see $aw_file)"
		record "$c: $victim's untracked group off by the sample at $off (died $died), and not on again on no instance or its dead one"
		# Attached to its new node without the group: the first sample on
		# that instance, and every sample still attaching, carry none of the
		# cluster's untracked groups; it comes on only once the gateway holds
		# the slot.
		local first_new on_new
		first_new="$(awk -v dead="$victim_instance" '$3 != "none" && $3 != dead' "$aw_file" | head -n 1)"
		[[ -n "$first_new" ]] || fail "$c: $aw_file never shows $victim attached to another instance"
		! grep -qE "($ugs)" <<<"$first_new" || fail "$c: $victim was attached to its new node carrying the untracked group: $first_new (see $aw_file)"
		bad="$(awk -v dead="$victim_instance" '$3 != "none" && $3 != dead && $2 == "attaching"' "$aw_file" | grep -E "($ugs)" || true)"
		[[ -z "$bad" ]] || fail "$c: $victim carried the untracked group while attaching: $bad (see $aw_file)"
		on_new="$(awk -v dead="$victim_instance" '$3 != "none" && $3 != dead' "$aw_file" | grep -E "($ugs)" | head -n 1 || true)"
		record "$c: $victim attached to its new instance at ${first_new%% *} without the untracked group; the group on at ${on_new%% *} (samples in statesync-attach-$c.txt)"
		record "$c: $victim home on $home_node, with $eg, $victim_pub and its $($lb && echo "target address" || echo route), after $(t)"
		gw_conntrack "$home_node" >"$OUT/statesync-conntrack-$c-home.txt" 2>&1 || true
		record "$c: the home gateway's connection tracking in statesync-conntrack-$c-home.txt; flows so far:"
		progress | tee -a "$results"
		! flows_done || fail "$c: the flows ended before $victim came home: raise STREAM_SECONDS (now $secs)"
		if $lb; then
			eventually 300 "$(sfield "$victim" target_ip) healthy again" target_healthy "$(sfield "$victim" target_ip)"
		fi
		eventually $((secs + 120)) "the flows finish" flows_done
		kill "$wd" 2>/dev/null || true
		fetch_flows "$c"
		mkdir -p "$OUT/statesync-path-$c"
		path_fetch "$OUT/statesync-path-$c"
		survived "$c" "$victim_pub" "$secs"
		took_over "$eg" 2 "$since"
		# The order EC2 and the controller moved things in: the fast samples
		# (statesync-move-*) against the controller's own events.
		record "$c: first sample with $eg on $taker: $(grep -m 1 "egress-on=$taker " "$OUT/statesync-move-$c.txt" || echo none)"
		kubectl get events -o json | jq -r --arg ip "$eg" --arg since "$since" '.items[]
			| select((.reason == "EgressMoved" or .reason == "ElasticIPAssociated") and (.message | contains($ip))
				and ((.series.lastObservedTime // .lastTimestamp // .eventTime // .metadata.creationTimestamp // "") >= $since))
			| "   \(.eventTime // .lastTimestamp // .metadata.creationTimestamp) \(.reason): \(.message)"' | tee -a "$results" || true
		if ! $lb; then
			[[ -z "$(kubectl get egresspool default -o jsonpath='{.metadata.annotations.natterjack\.io/moved-routes}')" ]] ||
				fail "$c: the pool still remembers moved routes once they are home"
		fi
	else
		eventually $((secs + 120)) "the flows finish" flows_done
		kill "$wd" 2>/dev/null || true
		fetch_flows "$c"
		kill "$aw" 2>/dev/null || true
		broke "$c" "$secs"
		! grep -q "egress-on=$taker " "$tl" || fail "$c: $eg moved to $taker with stateSync Disabled"
		record "$c: $eg never left $victim"
	fi
	kill "$mv" 2>/dev/null || true
	record "$c: EC2 timeline in statesync-timeline-$c.txt, the move sampled in statesync-move-$c.txt"
	snapshot "$c, after"
	kubectl get events -A --field-selector involvedObject.kind=EgressPool --sort-by=.metadata.creationTimestamp >"$OUT/statesync-events-$c.txt" 2>&1 || true
	kubectl -n "$ns" get events --sort-by=.metadata.creationTimestamp >>"$OUT/statesync-events-$c.txt" 2>&1 || true

	step "case $c: the node group replaces $victim_instance"
	if [[ "$c" == stop ]]; then
		aws ec2 terminate-instances --instance-ids "$victim_instance" >/dev/null || fail "could not terminate the stopped $victim_instance"
	fi
	eventually 1500 "the node group replaces $victim_instance" nodes_ready
	label_gateways
	if ! $synced; then
		kubectl patch egresspool default --type merge -p '{"spec":{"stateSync":"Enabled"}}' >/dev/null || fail "could not turn stateSync on again"
	fi
	eventually 900 "every slot active again" all_active
	eventually 120 "every held slot carries the untracked group again (EC2)" all_untracked
}

for c in "${case_list[@]}"; do run_case "$c"; done

step "uninstall"
kubectl delete egresspool default --timeout=300s >/dev/null || fail "the pool was not deleted"
helm uninstall "$release" -n "$ns" --wait --timeout 300s >/dev/null || fail "uninstall failed"
record "PASS: $mode, $($v6 && echo NAT64 || echo IPv4), cases $cases"
exit
}
