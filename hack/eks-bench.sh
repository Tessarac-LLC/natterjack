#!/usr/bin/env bash
# Measures how much pod egress Natterjack's gateways carry on EKS, at the
# scale of a NAT gateway's 100 Gbps: test/eks applied with TF_VAR_bench=true
# gives gateway nodes and one source node of a large Graviton type in one
# zone, and receivers outside the VPC that run iperf3 servers on 5201-5232.
#
# Pods on the source node, steered through the zone's gateways, send to the
# receivers' public addresses with many parallel iperf3 streams. The result
# is what the gateways' slots sent, read from their interface counters over
# a window inside the run (after a warm-up, before any client finishes), so
# clients starting a second or two apart cannot inflate it. What iperf3
# received is reported beside it. Results go to $OUT/bench-100g.json.
# Re-running against a cluster that already has the release reuses it.
#
# This script destroys nothing, and the release it installs attaches slot
# interfaces to the gateway nodes, which Terraform cannot delete while they
# are attached. Tear the bench down in the same workspace and TF_VAR_*
# settings it was applied with: run `REGION=$TF_VAR_region
# hack/eks-e2e-sweep.sh` (it detaches the slots; it reads REGION, not the
# Terraform variable), then `terraform -chdir=test/eks destroy`; if that
# fails, sweep again and retry, as CI does up to three times. Then
# confirm through the API that no cluster `natterjack-e2e-$TF_VAR_run_id`
# and no instance tagged natterjack.io/e2e=$TF_VAR_run_id remains: the
# gateway, source and receiver hosts are large and billed by the hour.
#
# Usage: OUT=dir TF_VAR_run_id=... [SECONDS_PER_TEST=60] [CLIENTS=32]
#        [STREAMS=8] [REPEATS=3] hack/eks-bench.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tf="$root/test/eks"
: "${OUT:?OUT is required: where results are written}"
: "${TF_VAR_run_id:?TF_VAR_run_id is required, as when test/eks was applied}"
seconds="${SECONDS_PER_TEST:-60}"
clients="${CLIENTS:-32}"
streams="${STREAMS:-8}"
repeats="${REPEATS:-3}"
mkdir -p "$OUT"
ns=natterjack
release=natterjack
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
trap 'rm -rf "$work"' EXIT
# The test image (iperf3), as the EKS suite pins it.
netshoot=docker.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70

step() { printf '\n== %s (%s)\n' "$*" "$(date -u +%H:%M:%S)"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	kubectl get egresspools -o yaml >&2 || true
	kubectl -n "$ns" get pods -o wide >&2 || true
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
record() { printf '%s\n' "$*" | tee -a "$OUT/bench.txt"; }

outputs="$(terraform -chdir="$tf" output -json)"
out() { jq -er ".$1.value" <<<"$outputs" || fail "no output $1"; }
cluster="$(out cluster_name)"
region="$(out region)"
registry="$(out registry)"
registry_host="${registry%%/*}"
read -r -a zones <<<"$(jq -r '.zones.value | join(" ")' <<<"$outputs")"
mapfile -t receivers < <(jq -r '.receivers.value[].public_ip' <<<"$outputs")
((${#receivers[@]} > 0)) || fail "no receivers: apply test/eks with TF_VAR_bench=true"
bench_gateways="$(out bench_gateways)"
# Each receiver serves 32 ports, one client each.
((clients <= 32 * ${#receivers[@]})) || fail "CLIENTS=$clients exceeds the ${#receivers[@]} receivers' $((32 * ${#receivers[@]})) iperf3 ports"
export AWS_REGION="$region"

step "cluster $cluster in $region"
aws eks update-kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
ready_role() { kubectl get nodes -l "natterjack-bench/role=$1" --no-headers | grep -cw Ready || true; }
bench_ready() { (($(ready_role gateway) == bench_gateways && $(ready_role source) == 1)); }
eventually 900 "$bench_gateways gateway nodes and the source node ready" bench_ready
kubectl get nodes -L natterjack-bench/role,node.kubernetes.io/instance-type,topology.kubernetes.io/zone
source_node="$(kubectl get nodes -l natterjack-bench/role=source -o jsonpath='{.items[0].metadata.name}')"
read -r -a gateways <<<"$(kubectl get nodes -l natterjack-bench/role=gateway -o jsonpath='{.items[*].metadata.name}')"

step "images"
pw="$(aws ecr get-login-password)"
crane auth login "$registry_host" -u AWS -p "$pw" >/dev/null
helm registry login "$registry_host" --username AWS --password-stdin <<<"$pw" >/dev/null 2>&1
crane copy "$netshoot" "$registry/netshoot:test" >/dev/null
test_image="$registry/netshoot@$(crane digest "$registry/netshoot:test")"
version="v0.0.0-bench.$(date -u +%Y%m%d%H%M%S)"
VERSION="$version" REGISTRY="$registry" OUT="$work/dist" "$root/hack/release.sh" >"$work/release.log" 2>&1 ||
	fail "release failed: $(tail -n 30 "$work/release.log")"

step "install"
helm upgrade --install "$release" "oci://$registry/charts/natterjack" --version "${version#v}" -n "$ns" --create-namespace \
	--set clusterName="$cluster" --set controller.aws.region="$region" >/dev/null
kubectl -n "$ns" rollout status deploy/natterjack-controller --timeout=300s >/dev/null || fail "controller did not roll out"
kubectl -n "$ns" rollout status ds/natterjack-agent --timeout=600s >/dev/null || fail "agents did not become ready"
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata: {name: default}
spec:
  gatewayNodeSelector: {natterjack-bench/role: gateway}
EOF
kubectl create namespace bench --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata: {name: egress, namespace: bench}
spec:
  poolName: default
  podSelector: {matchLabels: {egress: "yes"}}
EOF
active() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.id}{"\n"}{end}' | grep -c .; }
enough() { (($(active) >= ${#gateways[@]})); }
eventually 600 "${#gateways[@]} slots active in ${zones[0]}" enough
record "install: ${#gateways[@]} gateways active in ${zones[0]}: $(kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.id}@{.node} {end}')"

step "clients"
for ((i = 0; i < clients; i++)); do
	kubectl -n bench apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: client-$i, labels: {egress: "yes"}}
spec:
  nodeName: $source_node
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
done
kubectl -n bench wait pod -l egress=yes --for=condition=Ready --timeout=600s >/dev/null || fail "client pods did not start"
# A request from a client leaves through a gateway: the receivers answer
# only the slots' Elastic IPs.
steered() { kubectl -n bench exec client-0 -- iperf3 -c "${receivers[0]}" -p 5201 -t 1 >/dev/null; }
eventually 120 "client-0 reaches a receiver through a gateway" steered

# slot_tx NODE: bytes the gateway's slot has sent.
# One privileged reader pod per gateway node, started once, so a counter
# read is a quick exec rather than a pod start. The gateway netns is pinned
# in the host's mount namespace, so the read enters that first.
for g in "${gateways[@]}"; do
	kubectl -n bench apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: reader-${g%%.*}, labels: {bench: reader}}
spec:
  nodeName: $g
  hostPID: true
  terminationGracePeriodSeconds: 0
  tolerations: [{operator: Exists}]
  containers:
    - name: r
      image: $test_image
      command: [sleep, infinity]
      securityContext: {privileged: true}
EOF
done
kubectl -n bench wait pod -l bench=reader --for=condition=Ready --timeout=300s >/dev/null || fail "reader pods did not start"
# slot_tx NODE: bytes the gateway's slot has sent.
slot_tx() {
	local v
	# ip, not /sys: sysfs shows the namespace it was mounted in, not the
	# one entered.
	v="$(kubectl -n bench exec "reader-${1%%.*}" -- nsenter -t 1 -m -- nsenter --net=/run/natterjack/netns/gateway \
		ip -j -s link show dev egress0 | jq -r '.[0].stats64.tx.bytes')"
	[[ "$v" =~ ^[0-9]+$ ]] || fail "no tx counter from $1's slot: $v"
	echo "$v"
}
# read_all NAME: every gateway's counter, read at once, into $work/NAME-<node>.
read_all() {
	local g
	for g in "${gateways[@]}"; do slot_tx "$g" >"$work/$1-${g%%.*}" & done
	wait
}
slot_tx "${gateways[0]}" >/dev/null

# run_test NAME PARALLEL_PER_CLIENT: every client sends to its receiver and
# port at once; the gateways' counters are read $warmup seconds in and again
# $seconds later, while every client is still sending. Prints a JSON line.
warmup=15
run_test() {
	local name="$1" parallel="$2" i r port g
	local runfor=$((warmup + seconds + 20))
	local pids=()
	for ((i = 0; i < clients; i++)); do
		r="${receivers[$((i % ${#receivers[@]}))]}"
		port=$((5201 + i / ${#receivers[@]}))
		kubectl -n bench exec "client-$i" -- bash -c \
			"rm -f /tmp/$name.json; nohup iperf3 -c $r -p $port -P $parallel -t $runfor -J --logfile /tmp/$name.json </dev/null >/dev/null 2>&1 &" >/dev/null &
		pids+=($!)
	done
	# A bare wait returns 0 whatever the launches did.
	for i in "${!pids[@]}"; do
		wait "${pids[$i]}" || fail "could not start iperf3 on client-$i"
	done
	sleep "$warmup"
	local t0 t1
	t0="$(date +%s)"
	read_all before
	sleep "$seconds"
	read_all after
	t1="$(date +%s)"
	sleep $((runfor - warmup - (t1 - t0) + 10))
	local total=0 got per=()
	for ((i = 0; i < clients; i++)); do
		# A client that failed (an error, a busy port, no result) fails the
		# test rather than counting as zero.
		got="$(kubectl -n bench exec "client-$i" -- cat "/tmp/$name.json" |
			jq -er 'if .error then error(.error) else .end.sum_received.bits_per_second end | select(. > 0)')" ||
			fail "client-$i's iperf3 run in $name failed or carried nothing"
		total="$(jq -n --argjson a "$total" --argjson b "$got" '$a + $b')"
	done
	for g in "${gateways[@]}"; do
		per+=("$(jq -n --arg g "$g" --argjson a "$(<"$work/before-${g%%.*}")" --argjson b "$(<"$work/after-${g%%.*}")" --argjson s "$((t1 - t0))" \
			'{gateway: $g, gbps: ((($b - $a) * 8 / $s / 1e9) * 100 | round / 100)}')")
	done
	jq -nc --arg name "$name" --argjson total "$total" --argjson c "$clients" --argjson p "$parallel" --argjson s "$((t1 - t0))" \
		--argjson per "$(printf '%s\n' "${per[@]}" | jq -s .)" \
		'{test: $name, clients: $c, streams_per_client: $p, window_seconds: $s, gateways: $per,
		  gateways_gbps: ([$per[].gbps] | add * 100 | round / 100),
		  iperf_received_gbps: ($total / 1e9 * 100 | round / 100)}'
}

step "throughput"
: >"$OUT/bench-100g.json.tmp"
one="$(clients=1 run_test single-flow 1)"
echo "$one" >>"$OUT/bench-100g.json.tmp"
record "one TCP flow: $(jq -r .gateways_gbps <<<"$one") Gbps (AWS caps one flow through an internet gateway at 5 Gbps)"
for ((n = 1; n <= repeats; n++)); do
	res="$(run_test "full-$n" "$streams")"
	echo "$res" >>"$OUT/bench-100g.json.tmp"
	record "full load $n: $(jq -r .gateways_gbps <<<"$res") Gbps through the gateways (iperf3 received $(jq -r .iperf_received_gbps <<<"$res")) from $clients clients x $streams streams; per gateway slot: $(jq -c '[.gateways[] | {(.gateway): .gbps}] | add' <<<"$res")"
done
jq -s --arg type "$(kubectl get node "$source_node" -o jsonpath='{.metadata.labels.node\.kubernetes\.io/instance-type}')" \
	--arg version "$version" '{instance_type: $type, version: $version, tests: .}' "$OUT/bench-100g.json.tmp" >"$OUT/bench-100g.json"
rm -f "$OUT/bench-100g.json.tmp"
record "results in $OUT/bench-100g.json"
