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
# Usage: OUT=dir TF_VAR_run_id=... TF_VAR_api_allowed_cidrs=... hack/eks-gwlb.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tf="$root/test/eks"
: "${OUT:?OUT is required: where results are written}"
: "${TF_VAR_run_id:?TF_VAR_run_id is required, as when test/eks was applied}"
mkdir -p "$OUT"
ns=natterjack
release=natterjack
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
trap 'rm -rf "$work"' EXIT
netshoot=docker.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70

step() { printf '\n== %s (%s)\n' "$*" "$(date -u +%H:%M:%S)"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	kubectl get egresspools -o yaml >&2 || true
	kubectl -n "$ns" get pods -o wide >&2 || true
	kubectl get events -A --field-selector involvedObject.kind=EgressPool >&2 || true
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
