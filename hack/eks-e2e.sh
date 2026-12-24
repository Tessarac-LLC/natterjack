#!/usr/bin/env bash
# Runs Natterjack on a real EKS cluster built by test/eks, whose VPC has no
# NAT gateway, and proves:
#   1. nodes have no way out but Natterjack: they join, and pull images,
#      through VPC endpoints only;
#   2. a release pushed to the cluster's own ECR installs, every slot is
#      attached in its own zone and every gateway passes its self-test
#      through its slot;
#   3. node traffic leaves through the bootstrap route, and once a policy
#      selects it, through its zone's gateways; images pull from the
#      internet; a selected pod leaves from its zone's Elastic IPs;
#   4. restarting every agent moves no slot and ends no connection;
#   5. draining a gateway node moves its slot to another node in the zone
#      without a failed request;
#   6. a node at its interface limit is refused and avoided, and used again
#      once it has room;
#   7. terminating a gateway instance moves new flows to the zone's other
#      gateway within the probe window, then moves its slot (both timed);
#      rebooting one does the same, and the VPC CNI leaves every slot
#      interface unmanaged across the reboot;
#   8. a deleted slot drops out of the pool, and comes back when Terraform
#      recreates it;
#   9. a broken workload identity is reported as CloudAccess with the
#      failing call, without disturbing traffic, and clears once restored;
#  10. after all of that, `terraform plan` shows no changes, and the route
#      tables keep the tags that let the controller repoint them;
#  11. attacks are dropped: an opened slot security group quarantines every
#      slot (Enforce), and with the slots kept in use (Warn), scans of every
#      Elastic IP find nothing open, and packets for private addresses or
#      with spoofed sources sent to a slot go nowhere;
#  12. throughput through a gateway, per instance type (written to $OUT);
#  13. uninstalling detaches every slot and leaves no kernel objects.
#
# On the IPv6 variant of test/eks (TF_VAR_ip_family=ipv6: an EKS IPv6
# cluster, DNS64, 64:ff9b::/96 routed to the slots) the pool translates
# NAT64 and every pod request above goes to outside's address in the NAT64
# prefix, so restarts, drains, failovers and throughput are measured for
# NAT64 flows (node traffic stays IPv4). It also proves:
#  14. every agent publishes its node's IPv4 address; every gateway passes
#      its NAT64 self-test; DNS64 names lead through the slots; a pod no
#      policy selects reaches IPv4-only hosts through the NAT64 route;
#  15. what AWS does not document, logged as AWS-EVIDENCE lines: a VPC route
#      for an IPv6 prefix to an ENI, whether the ENI needs an IPv6 address,
#      whether its security groups filter routed IPv6;
#  16. NAT64 attacks are dropped: IPv6 from the internet to the slots (also
#      with their security group opened), NAT64 to embedded private IPv4
#      addresses, spoofed IPv6 sources, router advertisements on the slot;
#      no IPv6 kernel object is left after uninstalling;
# and throughput is reported for IPv4 NAT and NAT64 separately.
#
# The cluster must already exist: apply test/eks with TF_VAR_run_id and
# TF_VAR_api_allowed_cidrs (and TF_VAR_ip_family) set, and keep them set here
# (steps 8 to 10 apply and plan the same configuration). Destroy it
# afterwards.
#
# Usage: OUT=dir hack/eks-e2e.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tf="$root/test/eks"
: "${OUT:?OUT is required: where results and benchmarks are written}"
: "${TF_VAR_run_id:?TF_VAR_run_id is required, as when test/eks was applied}"
: "${TF_VAR_api_allowed_cidrs:?TF_VAR_api_allowed_cidrs is required, as when test/eks was applied}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ns=natterjack
release=natterjack
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
# Pinned: the test pods' image (curl, iperf3), copied into the run's ECR
# because nodes cannot reach the internet before Natterjack runs. From
# GHCR, the same digest as Docker Hub's: on 2026-12-16 Docker Hub refused
# the runners' anonymous pulls for over an hour (429, "too many failed login
# attempts for username or IP address"), in every region.
netshoot=ghcr.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
# Pulled from Docker Hub by a node once Natterjack runs.
pullable=docker.io/library/busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4

# What a failed step leaves behind is undone on exit, so the cluster can
# run the suite again: filler interfaces, cordoned nodes and the attack's
# inbound rule. Terraform does not see a rule added outside it.
fillers=()
cordoned=()
revoke_attack_rules() {
	local ids
	[[ -n "${slot_sg:-}" ]] || return 0
	ids="$(aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$slot_sg" \
		--query "SecurityGroupRules[?Description=='natterjack e2e attack'].SecurityGroupRuleId" --output text 2>/dev/null)" || return 0
	[[ -z "$ids" || "$ids" == None ]] && return 0
	# shellcheck disable=SC2086 # one ID per word
	aws ec2 revoke-security-group-ingress --group-id "$slot_sg" --security-group-rule-ids $ids >/dev/null 2>&1 || true
}
cleanup() {
	local eni att node
	revoke_attack_rules
	for eni in "${fillers[@]}"; do
		att="$(aws ec2 describe-network-interfaces --network-interface-ids "$eni" --query 'NetworkInterfaces[0].Attachment.AttachmentId' --output text 2>/dev/null)" || continue
		[[ "$att" == None ]] || aws ec2 detach-network-interface --attachment-id "$att" --force >/dev/null 2>&1 || true
	done
	for eni in "${fillers[@]}"; do
		aws ec2 wait network-interface-available --network-interface-ids "$eni" 2>/dev/null &&
			aws ec2 delete-network-interface --network-interface-id "$eni" 2>/dev/null || true
	done
	for node in "${cordoned[@]}"; do
		kubectl uncordon "$node" >/dev/null 2>&1 || true
	done
	rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s (%s)\n' "$*" "$(date -u +%H:%M:%S)"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	kubectl get egresspools -o yaml >&2 || true
	kubectl -n "$ns" get pods -o wide >&2 || true
	for p in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
		printf -- '--- %s\n' "$p" >&2
		kubectl -n "$ns" logs "$p" --tail=80 >&2 || true
	done
	exit 1
}
eventually() {
	local secs="$1" what="$2" end
	shift 2
	end=$(($(date +%s) + secs))
	while (($(date +%s) < end)); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 1
	done
	fail "$what (after ${secs}s)"
}
record() { printf '%s\n' "$*" | tee -a "$OUT/results.txt"; }

outputs="$(terraform -chdir="$tf" output -json)"
# out NAME[.FIELD]: an output, or a field of an object output; fails on null.
out() {
	local path=".${1%%.*}.value"
	[[ "$1" == *.* ]] && path+=".${1#*.}"
	jq -er "$path" <<<"$outputs" || fail "no output $1"
}
cluster="$(out cluster_name)"
region="$(out region)"
registry="$(out registry)"
registry_host="${registry%%/*}"
outside_ip="$(out outside.public_ip)"
outside_id="$(out outside.instance_id)"
outside_eni="$(out outside.network_interface_id)"
flow_group="$(out flow_log_group)"
attacker_id="$(out attacker.instance_id)"
slot_sg="$(out slot_security_group_id)"
read -r -a zones <<<"$(jq -r '.zones.value | join(" ")' <<<"$outputs")"
# The IPv6 variant: the steps below apply test/eks again, and an apply
# without TF_VAR_ip_family would rebuild the cluster as IPv4.
ip_family="$(jq -r '.ip_family.value // "ipv4"' <<<"$outputs")"
[[ "${TF_VAR_ip_family:-ipv4}" == "$ip_family" ]] ||
	fail "test/eks was applied with ip_family $ip_family; set TF_VAR_ip_family=$ip_family"
v6=false
[[ "$ip_family" == ipv6 ]] && v6=true
# nat64 IPV4: the address DNS64 synthesizes for IPV4 in the routed prefix.
nat64() {
	local a b c d
	IFS=. read -r a b c d <<<"$1"
	printf '%s%x:%x' "$nat64_base" $((a << 8 | b)) $((c << 8 | d))
}
if $v6; then
	nat64_prefix="$(out nat64_prefix)"
	nat64_base="${nat64_prefix%/96}"
	[[ "$nat64_base" == *:: ]] || fail "the suite needs a NAT64 prefix ending in ::, not $nat64_prefix"
	outside6="$(nat64 "$outside_ip")"
	outside_name="$(out outside.name)"
	outside_v6_src="$(out outside.ipv6_address)"
	attacker_private="$(out attacker.private_ip)"
	attacker6="$(out attacker.ipv6_address)"
fi
# Where a pod's test requests go: outside's IPv4 address, or, for a pod (not
# a host-network pod) of the IPv6 variant, its address in the NAT64 prefix.
# url_host is for URLs (curl needs -g for the brackets), dest for iperf3.
declare -A hostnet=()
dest() { if $v6 && [[ -z "${hostnet[$1]:-}" ]]; then echo "$outside6"; else echo "$outside_ip"; fi; }
url_host() { if $v6 && [[ -z "${hostnet[$1]:-}" ]]; then echo "[$outside6]"; else echo "$outside_ip"; fi; }
export AWS_REGION="$region"
# slot_ips ZONE: the zone's Elastic IPs.
slot_ips() { jq -r --arg z "$1" '.slots.value | to_entries[] | select(.value.availability_zone == $z) | .value.public_ip' <<<"$outputs"; }
all_ips="$(jq -r '.public_ips.value[]' <<<"$outputs")"
in_zone() { grep -qxF "$2" <<<"$(slot_ips "$1")"; }
refresh_outputs() { outputs="$(terraform -chdir="$tf" output -json)"; }
tf_apply() { terraform -chdir="$tf" apply -input=false -auto-approve >"$work/apply.log" 2>&1 || fail "terraform apply failed: $(tail -n 30 "$work/apply.log")"; }

# ssm INSTANCE SCRIPT: runs SCRIPT as root on an instance and prints its
# output; fails with the script.
ssm() {
	local id="$1" script="$2" timeout="${3:-900}" cid status
	cid="$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
		--parameters "$(jq -n --arg c "$script" --arg t "$timeout" '{commands: [$c], executionTimeout: [$t]}')" \
		--query Command.CommandId --output text)"
	# Polls every 2s for as long as the command may run, and a minute more.
	for _ in $(seq $((timeout / 2 + 30))); do
		status="$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query Status --output text 2>/dev/null || echo Pending)"
		case "$status" in Pending | InProgress | Delayed) sleep 2 ;; *) break ;; esac
	done
	aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query StandardOutputContent --output text
	[[ "$status" == Success ]] || {
		aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query StandardErrorContent --output text >&2
		return 1
	}
}
ssm_start() {
	aws ssm send-command --instance-ids "$1" --document-name AWS-RunShellScript \
		--parameters "$(jq -n --arg c "$2" '{commands: [$c], executionTimeout: ["900"]}')" \
		--query Command.CommandId --output text
}
ssm_result() {
	local status
	for _ in $(seq 600); do
		status="$(aws ssm get-command-invocation --command-id "$1" --instance-id "$2" --query Status --output text 2>/dev/null || echo Pending)"
		case "$status" in Pending | InProgress | Delayed) sleep 2 ;; *) break ;; esac
	done
	aws ssm get-command-invocation --command-id "$1" --instance-id "$2" --query StandardOutputContent --output text
}

# Connection tracking on outside: AWS tracks every flow outside's security
# group sees, up to an allowance per interface (about 137,000 on its
# instance type), and drops new flows beyond it. A full port scan of one
# address takes nearly all of it, so scans of several addresses in a row
# would drop their own probes, and anything else outside expects, and
# report silence where nothing was tested. Every script outside runs for
# the attack steps starts with tracked(): settle waits until the allowance
# has room again, and dropped prints how many flows it has refused so far.
tracked() {
	cat <<'EOS'
dnf -y -q install nmap ethtool >/dev/null 2>&1
dev=$(ip -o route show default | awk '{print $5; exit}')
ct() { ethtool -S "$dev" | awk -v k="conntrack_allowance_$1:" '$1 == k {print $2}'; }
settle() {
	for _ in $(seq 60); do [ "$(ct available)" -ge 100000 ] && return 0; sleep 5; done
	echo "INVALID: the connection tracking allowance did not recover in 5 minutes"
}
dropped() { ct exceeded; }
EOS
}
# scan_script FAMILY TARGETS: outside's script that scans every TCP port and
# the UDP ports a node listens on, on each of TARGETS, in halves that fit
# the allowance; prints nmap's port lines, and an INVALID line for any
# part of a scan that lost probes to the allowance.
scan_script() {
	tracked
	printf 'fam=%q; targets=%q\n' "$1" "$2"
	cat <<'EOS'
for t in $targets; do
	for range in 1-32767 32768-65535; do
		settle
		before=$(dropped)
		nmap $fam -Pn -n -sS -p "$range" --min-rate 3000 --max-retries 1 -oG - "$t" | grep -E 'Ports:' || true
		[ "$(dropped)" = "$before" ] || echo "INVALID: TCP $range on $t lost $(($(dropped) - before)) probes to the connection tracking allowance"
	done
done
settle
before=$(dropped)
nmap $fam -Pn -n -sU -p 53,123,4789,6081,6181,8472,10250,51820,51871 --max-retries 1 -oG - $targets | grep -E 'Ports:' || true
[ "$(dropped)" = "$before" ] || echo "INVALID: the UDP scan lost $(($(dropped) - before)) probes to the connection tracking allowance"
EOS
}
# scan_valid OUTPUT WHAT: fails unless every part of a scan ran whole.
scan_valid() {
	! grep -q INVALID <<<"$1" || fail "$2 proves nothing: $(grep INVALID <<<"$1" | head -n 3 | tr '\n' ' ')"
}

# node_exec NODE SCRIPT: runs SCRIPT as root in NODE's host network and
# process namespaces, from a throwaway privileged pod of the test image, and
# prints its output. It works the same on Amazon Linux and on Bottlerocket,
# whose SSM agent lands in a control container instead of the host.
node_exec() {
	local pod
	pod="node-exec-$(date +%s)-$RANDOM"
	kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $pod}
spec:
  nodeName: $1
  hostNetwork: true
  hostPID: true
  restartPolicy: Never
  tolerations: [{operator: Exists}]
  containers:
    - name: exec
      image: $test_image
      command: [sh, -c, $(jq -Rn --arg s "$2" '$s')]
      securityContext: {privileged: true}
EOF
	# Done either way as soon as the pod ends; only success counts.
	local phase="" i
	for ((i = 0; i < 150; i++)); do
		phase="$(kubectl -n e2e get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
		[[ "$phase" == Succeeded || "$phase" == Failed ]] && break
		sleep 2
	done
	if [[ "$phase" != Succeeded ]]; then
		kubectl -n e2e logs "$pod" >&2 || true
		kubectl -n e2e delete pod "$pod" --wait=false >/dev/null 2>&1 || true
		return 1
	fi
	kubectl -n e2e logs "$pod"
	kubectl -n e2e delete pod "$pod" --wait=false >/dev/null
}
# What the kernel says about the running agent, not what the chart asks for:
# exactly NET_ADMIN, SYS_ADMIN, PERFMON and BPF (bits 12, 21, 38, 39),
# seccomp filtering, and no way to gain privileges.
# shellcheck disable=SC2016 # expanded on the node, not here
agent_caps='for d in /proc/[0-9]*; do
	cmd="$(tr "\0" " " 2>/dev/null <"$d/cmdline")" || continue
	case "$cmd" in *ko-app/agent*--prepare*) ;; */ko-app/agent*) grep -E "^(CapEff|CapBnd|Seccomp|NoNewPrivs):" "$d/status"; exit 0 ;; esac
done
exit 1'
want_caps="CapEff:000000c000201000 CapBnd:000000c000201000 NoNewPrivs:1 Seccomp:2 "

step "cluster $cluster in $region"
# A run that failed part-way may have left the infrastructure changed (a
# deleted identity association, a deleted slot); start from what Terraform
# declares.
tf_apply
refresh_outputs
revoke_attack_rules
aws eks update-kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
kubectl get nodes -L topology.kubernetes.io/zone,kubernetes.io/arch,node.kubernetes.io/instance-type
nodes_ready() { (($(kubectl get nodes --no-headers | grep -cw Ready) >= 8)); }
eventually 900 "eight nodes ready" nodes_ready
node_zone() { kubectl get node "$1" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}'; }
node_instance() { kubectl get node "$1" -o jsonpath='{.spec.providerID}' | sed 's|.*/||'; }
node_ip() { kubectl get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'; }
nodes_in() { kubectl get nodes -l "topology.kubernetes.io/zone=$1" -o jsonpath='{.items[*].metadata.name}'; }
# Per zone, one amd64 node is the test pods' source and never a gateway;
# the others (at least three: two gateways and a spare) may be gateways.
role=natterjack-e2e/role
src=()
for z in "${zones[@]}"; do
	read -r -a in <<<"$(nodes_in "$z")"
	((${#in[@]} >= 4)) || fail "zone $z has ${#in[@]} nodes; the suite needs four (a source, two gateways and a spare)"
	s="$(kubectl get nodes -l "topology.kubernetes.io/zone=$z,kubernetes.io/arch=amd64" -o jsonpath='{.items[0].metadata.name}')"
	src+=("$s")
	kubectl label node "$s" "$role=source" --overwrite >/dev/null
done
label_gateways() {
	local n
	for n in $(kubectl get nodes -l "!$role" -o jsonpath='{.items[*].metadata.name}'); do
		kubectl label node "$n" "$role=gateway" --overwrite >/dev/null
	done
}
label_gateways
src_a="${src[0]}"
src_b="${src[1]}"

step "images"
pw="$(aws ecr get-login-password)"
crane auth login "$registry_host" -u AWS -p "$pw" >/dev/null
helm registry login "$registry_host" --username AWS --password-stdin <<<"$pw" >/dev/null 2>&1
crane copy "$netshoot" "$registry/netshoot:test" >/dev/null
test_image="$registry/netshoot@$(crane digest "$registry/netshoot:test")"
version="v0.0.0-e2e.$(date -u +%Y%m%d%H%M%S)"
VERSION="$version" REGISTRY="$registry" OUT="$work/dist" "$root/hack/release.sh" >"$work/release.log" 2>&1 ||
	fail "release failed: $(tail -n 30 "$work/release.log")"
jq . "$work/dist/release.json"

step "no way out but Natterjack"
# host_pod NAME NODE: a host-network pod, as node traffic.
host_pod() {
	hostnet[$1]=1
	kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  nodeName: $2
  hostNetwork: true
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
}
pod() {
	kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, labels: {egress: "$3"}}
spec:
  nodeName: $2
  terminationGracePeriodSeconds: 0
  containers: [{name: c, image: "$test_image", command: [sleep, infinity]}]
EOF
}
http() { kubectl -n e2e exec "$1" -- curl -gfsS --max-time "${3:-5}" "http://$(url_host "$1")/$2"; }
kubectl create namespace e2e >/dev/null
# A new namespace has no default service account until the controller
# manager makes one, and a pod created before then is refused.
sa_ready() { kubectl -n e2e get serviceaccount default >/dev/null 2>&1; }
eventually 60 "namespace e2e has its default service account" sa_ready
host_pod probe-a "$src_a"
kubectl -n e2e wait pod/probe-a --for=condition=Ready --timeout=300s >/dev/null || fail "a pod could not start from the run's ECR"
# The target answers (checked on itself), so a failure from the node is the
# network's: curl must time out (28) or be refused (7), not fail otherwise.
[[ "$(ssm "$outside_id" "curl -fsS --max-time 5 http://127.0.0.1/")" == 127.0.0.1 ]] || fail "the outside server does not answer"
rc=0
http probe-a "" 5 >/dev/null 2>&1 || rc=$?
case "$rc" in
0) fail "a node reached the internet before Natterjack ran" ;;
7 | 28) ;;
*) fail "the pre-install check failed for another reason (curl exit $rc)" ;;
esac
if $v6; then
	# The NAT64 route leads to a slot no node holds yet.
	rc=0
	kubectl -n e2e exec probe-a -- curl -6 -gfsS --max-time 5 "http://[$outside6]/" >/dev/null 2>&1 || rc=$?
	case "$rc" in
	0) fail "a node reached an IPv4-only host over NAT64 before Natterjack ran" ;;
	7 | 28) ;;
	*) fail "the pre-install NAT64 check failed for another reason (curl exit $rc)" ;;
	esac
	record "before install: IPv4-only hosts were unreachable over NAT64 too"
fi
record "before install: nodes joined and pulled from ECR through VPC endpoints; the internet was unreachable"

step "install"
chart_version="${version#v}"
# The interface limit step waits out the controller's skip of a full node;
# its default, 10 minutes, would be most of that step's time. The step
# proves the skip ends and the node is used again, at any length.
full_backoff=2m
helm install "$release" "oci://$registry/charts/natterjack" --version "$chart_version" -n "$ns" --create-namespace \
	--set clusterName="$cluster" --set controller.aws.region="$region" --set controller.fullNodeBackoff="$full_backoff" >/dev/null
ds=natterjack-agent
deploy=natterjack-controller
kubectl -n "$ns" rollout status "deploy/$deploy" --timeout=300s >/dev/null || fail "controllers did not roll out"
kubectl -n "$ns" rollout status "ds/$ds" --timeout=600s >/dev/null || fail "agents did not become ready"
for n in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
	got="$(node_exec "$n" "$agent_caps" | awk '{ printf "%s%s ", $1, $2 }')" || fail "no agent process found on $n"
	[[ "$got" == "$want_caps" ]] || fail "the agent on $n runs with $got; want $want_caps"
done
record "install: every agent runs unprivileged on $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.osImage}'): NET_ADMIN, SYS_ADMIN, PERFMON and BPF only, under seccomp, without new privileges"
# The IPv6 variant's pool translates NAT64 for the prefix the module routes.
nat64_spec=""
$v6 && nat64_spec="nat64: {enabled: true, prefix: \"$nat64_prefix\"}"
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata: {name: default}
spec:
  gatewayNodeSelector: {natterjack-e2e/role: gateway}
  probe: {intervalMilliseconds: 200, failureThreshold: 5}
  drainSeconds: 20
  $nat64_spec
EOF
slot() { kubectl get egresspool default -o jsonpath="{.status.slots[?(@.id==\"$1\")].$2}"; }
slot_ids() { kubectl get egresspool default -o jsonpath='{.status.slots[*].id}'; }
active() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.id}{"\n"}{end}' | grep -c .; }
all_active() { (($(active) == $(jq '.slots.value | length' <<<"$outputs"))); }
gw_ready() {
	[[ "$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector spec.nodeName="$1" \
		-o jsonpath='{.items[0].status.conditions[?(@.type=="natterjack.io/gateway-ready")].status}')" == True ]]
}
eventually 600 "every slot active" all_active
for id in $(slot_ids); do
	gwn="$(slot "$id" node)"
	[[ "$(node_zone "$gwn")" == "$(slot "$id" zone)" ]] || fail "$id is on $gwn, outside its zone $(slot "$id" zone)"
	eventually 120 "$gwn passes its self-test through $id" gw_ready "$gwn"
done
kubectl get egresspool default -o wide
record "install: every slot attached in its zone; every gateway passed its self-test"
gateways() { kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Active")]}{.node}{"\n"}{end}'; }
# spare_in ZONE: an eligible node that is not a gateway. gw_in ZONE: a gateway.
eligible_in() { kubectl get nodes -l "topology.kubernetes.io/zone=$1,$role=gateway" -o jsonpath='{.items[*].metadata.name}'; }
spare_in() { local n; for n in $(eligible_in "$1"); do grep -qxF "$n" <<<"$(gateways)" || { echo "$n"; return; }; done; }
gw_in() { local n; for n in $(eligible_in "$1"); do grep -qxF "$n" <<<"$(gateways)" && { echo "$n"; return; }; done; }

step "node traffic and the bootstrap route"
# Before any policy, a node's traffic follows the private route table to
# the slot its bootstrap route names (the zone's first, unless the controller
# repointed it while the slots attached).
host_pod node-a "$src_a"
host_pod node-b "$src_b"
kubectl -n e2e wait pod/node-a pod/node-b --for=condition=Ready --timeout=300s >/dev/null || fail "host pods did not start"
from() { http "$1" "" "${2:-5}"; }
# leaves_from POD IP: POD's next request leaves from IP. A function, so that
# eventually asks again on every try.
leaves_from() { [[ "$(from "$1")" == "$2" ]]; }
# route_eni ZONE DEST: the slot ENI the zone's private route table sends DEST
# to now. The module points it at the zone's first slot; the controller then
# repoints it at another serving slot of the zone whenever the slot it names
# stops serving, and never moves it back while that one serves.
route_eni() {
	aws ec2 describe-route-tables --filters "Name=tag:Name,Values=$cluster-private-$1" \
		--query "RouteTables[0].Routes[?DestinationCidrBlock=='$2' || DestinationIpv6CidrBlock=='$2'].NetworkInterfaceId | [0]" --output text
}
# eni_ip ENI, eni_ipv6 ENI: a slot's Elastic IP and IPv6 address.
eni_ip() { jq -r --arg e "$1" '.slots.value[] | select(.network_interface_id == $e) | .public_ip' <<<"$outputs"; }
eni_ipv6() { jq -r --arg e "$1" '.slots.value[] | select(.network_interface_id == $e) | .ipv6_address' <<<"$outputs"; }
# leaves_via_route POD ZONE DEST: POD leaves from the slot the zone's DEST
# route names now.
leaves_via_route() { leaves_from "$1" "$(eni_ip "$(route_eni "$2" "$3")")"; }
eventually 120 "node traffic in ${zones[0]} leaves from its bootstrap slot" leaves_via_route node-a "${zones[0]}" 0.0.0.0/0
eventually 60 "node traffic in ${zones[1]} leaves from its bootstrap slot" leaves_via_route node-b "${zones[1]}" 0.0.0.0/0
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: ClusterEgressPolicy
metadata: {name: nodes}
spec:
  poolName: default
  nodeTraffic: true
EOF
node_steered() { in_zone "$2" "$(from "$1")"; }
# spread POD ZONE: POD's new connections are spread over every gateway in
# ZONE. Traffic that something on the node routes past the agent's rules
# still leaves from the zone, through its bootstrap slot, but always from
# that one address.
spread() {
	local got
	got="$(kubectl -n e2e exec "$1" -- bash -c "for i in \$(seq 48); do curl -gfsS --max-time 2 'http://$(url_host "$1")/'; echo; done" 2>/dev/null | grep . | sort -u)"
	[[ "$got" == "$(slot_ips "$2" | sort -u)" ]]
}
eventually 60 "node traffic in ${zones[0]} is steered" node_steered node-a "${zones[0]}"
eventually 60 "node traffic in ${zones[1]} is steered" node_steered node-b "${zones[1]}"
eventually 60 "node traffic in ${zones[0]} uses every gateway in its zone" spread node-a "${zones[0]}"
eventually 60 "node traffic in ${zones[1]} uses every gateway in its zone" spread node-b "${zones[1]}"
kubectl -n e2e run pull --image="$pullable" --restart=Never --overrides="{\"spec\":{\"nodeName\":\"$src_a\"}}" -- true >/dev/null
pulled() { [[ "$(kubectl -n e2e get pod pull -o jsonpath='{.status.phase}')" == Succeeded ]]; }
eventually 300 "a node pulls an image from Docker Hub" pulled
record "node traffic: bootstrap route to $(eni_ip "$(route_eni "${zones[0]}" 0.0.0.0/0)") and $(eni_ip "$(route_eni "${zones[1]}" 0.0.0.0/0)"), then steered within its zone; Docker Hub pull worked"
if $v6; then
	# ghcr.io had only an A record when this was written: a node reaches it
	# over NAT64. Should it gain a real AAAA record, the check says so and
	# the suite goes on; outside, IPv4 only by construction, carries the rest.
	ghcr6=""
	ghcr_aaaa() { ghcr6="$(kubectl -n e2e exec node-a -- dig +short AAAA ghcr.io)" && [[ -n "$ghcr6" ]]; }
	eventually 60 "a node resolves ghcr.io over IPv6" ghcr_aaaa
	ghcr_reached() {
		local code
		code="$(kubectl -n e2e exec "$1" -- curl -6 -sS -o /dev/null -w '%{http_code}' --max-time 10 https://ghcr.io/v2/)" || return 1
		[[ "$code" =~ ^[1-5][0-9][0-9]$ ]]
	}
	if [[ "$ghcr6" == *"$nat64_base"* ]]; then
		eventually 60 "a node reaches ghcr.io (IPv4 only) over NAT64" ghcr_reached node-a
		record "node traffic, NAT64: DNS64 mapped ghcr.io into $nat64_prefix and a node reached it"
	else
		record "node traffic, NAT64: ghcr.io now has its own AAAA record ($(tr '\n' ' ' <<<"$ghcr6")); its NAT64 checks are skipped"
	fi
fi

step "pod traffic"
pod steered-a "$src_a" yes
pod steered-b "$src_b" yes
kubectl -n e2e wait pod/steered-a pod/steered-b --for=condition=Ready --timeout=300s >/dev/null || fail "test pods did not start"
kubectl apply -f - >/dev/null <<EOF
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata: {name: egress, namespace: e2e}
spec:
  poolName: default
  podSelector: {matchLabels: {egress: "yes"}}
EOF
eventually 60 "steered-a leaves from a ${zones[0]} Elastic IP" node_steered steered-a "${zones[0]}"
eventually 60 "steered-b leaves from a ${zones[1]} Elastic IP" node_steered steered-b "${zones[1]}"
eventually 60 "steered-a uses every gateway in ${zones[0]}" spread steered-a "${zones[0]}"
eventually 60 "steered-b uses every gateway in ${zones[1]}" spread steered-b "${zones[1]}"
record "pod traffic: steered-a from $(from steered-a), steered-b from $(from steered-b); new connections of each spread over every gateway in its zone"
$v6 && record "pod traffic was NAT64: IPv6 pods to $outside6 ($outside_ip in $nat64_prefix)"

# node_ipv4 NODE: the IPv4 address EC2 gives the node's instance.
node_ipv4() {
	aws ec2 describe-instances --instance-ids "$(node_instance "$1")" \
		--query 'Reservations[0].Instances[0].PrivateIpAddress' --output text
}
# tries N POD: whether POD gets an answer from outside in N tries; prints it.
tries() {
	local i ip
	for ((i = 0; i < $1; i++)); do
		if ip="$(from "$2")"; then
			echo "$ip"
			return 0
		fi
		sleep 2
	done
	return 1
}

if $v6; then
	step "NAT64"
	# EKS IPv6 nodes publish only an IPv6 InternalIP; every agent publishes
	# its node's IPv4 address, which must be the instance's own.
	published() {
		[[ "$(kubectl -n "$ns" get pod "$1" \
			-o jsonpath='{.status.conditions[?(@.type=="natterjack.io/node-ipv4")].status}/{.status.conditions[?(@.type=="natterjack.io/node-ipv4")].message}')" == "True/$2" ]]
	}
	for p in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.name}'); do
		n="$(kubectl -n "$ns" get pod "$p" -o jsonpath='{.spec.nodeName}')"
		[[ "$(node_ip "$n")" == *:* && "$(node_ip "$n")" != *.* ]] || fail "$n's InternalIP is $(node_ip "$n"); an EKS IPv6 node has only an IPv6 one"
		eventually 60 "$p publishes $n's IPv4 address" published "$p" "$(node_ipv4 "$n")"
	done
	record "NAT64: every node has only an IPv6 InternalIP; every agent published its node's IPv4 address"
	# A gateway of a NAT64 pool is ready only once its NAT64 self-test passes
	# too: over IPv6, through the translator, out of its slot.
	for n in $(gateways); do eventually 120 "$n passes its self-tests, NAT64 included" gw_ready "$n"; done
	record "NAT64: every gateway passed its IPv4 and NAT64 self-tests"

	# DNS64 for a name in a private hosted zone is not documented either way.
	got="$(kubectl -n e2e exec steered-a -- dig +short AAAA "$outside_name")" || fail "steered-a could not query DNS for $outside_name"
	got="$(tail -n 1 <<<"$got")"
	if [[ "$got" == "$outside6" ]]; then
		record "AWS-EVIDENCE dns64-private-zone: Route 53 Resolver synthesized $got for the A-only private-zone name $outside_name"
		by_name() { in_zone "${zones[0]}" "$(kubectl -n e2e exec steered-a -- curl -6 -fsS --max-time 5 "http://$outside_name/")"; }
		eventually 60 "steered-a reaches $outside_name by its DNS64 address through ${zones[0]}" by_name
		record "NAT64: steered-a reached $outside_name by name from a ${zones[0]} Elastic IP"
	else
		record "AWS-EVIDENCE dns64-private-zone: no synthesized AAAA for the private-zone name $outside_name (got '${got:-nothing}'); the suite uses $outside6"
	fi

	# The routed path: pods no policy selects follow the NAT64 route to the
	# slot it names, as node traffic follows the bootstrap route.
	pod routed-a "$src_a" no
	pod routed-b "$src_b" no
	kubectl -n e2e wait pod/routed-a pod/routed-b --for=condition=Ready --timeout=300s >/dev/null || fail "routed pods did not start"
	eventually 120 "routed-a leaves through ${zones[0]}'s NAT64 route" leaves_via_route routed-a "${zones[0]}" "$nat64_prefix"
	eventually 60 "routed-b leaves through ${zones[1]}'s NAT64 route" leaves_via_route routed-b "${zones[1]}" "$nat64_prefix"
	record "NAT64, routed: unselected pods left from $(eni_ip "$(route_eni "${zones[0]}" "$nat64_prefix")") and $(eni_ip "$(route_eni "${zones[1]}" "$nat64_prefix")"), each zone's NAT64 route slot"
	if [[ "$ghcr6" == *"$nat64_base"* ]]; then
		eventually 60 "routed-a reaches ghcr.io (IPv4 only) over the NAT64 route" ghcr_reached routed-a
		record "NAT64, routed: routed-a reached ghcr.io"
	fi

	# What AWS does not document, settled here. 1: a route for an IPv6 prefix
	# may target an ENI.
	for z in "${zones[@]}"; do
		r="$(aws ec2 describe-route-tables --filters "Name=route.network-interface-id,Values=$(route_eni "$z" "$nat64_prefix")" \
			--query "RouteTables[].Routes[?DestinationIpv6CidrBlock=='$nat64_prefix'].[DestinationIpv6CidrBlock, NetworkInterfaceId, State][]" --output text)" ||
			fail "could not read the route tables of $z"
		[[ "$r" == *"$nat64_prefix"*active* ]] || fail "no active $nat64_prefix route in $z: $r"
		record "AWS-EVIDENCE ipv6-route-to-eni: accepted and active in $z: $(tr '\t\n' '  ' <<<"$r")"
	done
	record "AWS-EVIDENCE ipv6-source-dest-check: with the ENI's source/destination check off, routed IPv6 replies left the slot from $nat64_prefix addresses, which are not the ENI's"
	# 2: whether the slot's security group filters routed IPv6, as it does
	# IPv4. The module's IPv6 rule is removed, then restored by Terraform.
	rule6="$(aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$slot_sg" \
		--query 'SecurityGroupRules[?!IsEgress && CidrIpv6].SecurityGroupRuleId' --output text)" ||
		fail "could not read the rules of $slot_sg"
	[[ -n "$rule6" && "$rule6" != None ]] || fail "the slot security group has no IPv6 inbound rule"
	# shellcheck disable=SC2086 # one ID per word
	aws ec2 revoke-security-group-ingress --group-id "$slot_sg" --security-group-rule-ids $rule6 >/dev/null ||
		fail "could not remove $rule6 from $slot_sg"
	sleep 15
	if got="$(tries 3 routed-a)"; then
		record "AWS-EVIDENCE sg-filters-routed-ipv6: NO: without an IPv6 inbound rule routed NAT64 still worked (answer $got)"
	else
		record "AWS-EVIDENCE sg-filters-routed-ipv6: YES: without an IPv6 inbound rule routed NAT64 failed; the slot's security group must admit the VPC's IPv6 block"
	fi
	tf_apply
	refresh_outputs
	eventually 120 "routed-a works again once Terraform restores the rule" leaves_via_route routed-a "${zones[0]}" "$nat64_prefix"
	# 3: whether the slot ENI needs an IPv6 address to receive routed IPv6.
	eni="$(route_eni "${zones[0]}" "$nat64_prefix")"
	addr6="$(eni_ipv6 "$eni")"
	[[ "$addr6" == *:* ]] || fail "slot $eni has no IPv6 address in the outputs"
	aws ec2 unassign-ipv6-addresses --network-interface-id "$eni" --ipv6-addresses "$addr6" >/dev/null ||
		fail "could not remove $addr6 from $eni"
	sleep 15
	if got="$(tries 3 routed-a)"; then
		record "AWS-EVIDENCE eni-needs-ipv6-address: NO: with $addr6 removed from $eni, routed NAT64 still worked (answer $got)"
	else
		record "AWS-EVIDENCE eni-needs-ipv6-address: YES: with $addr6 removed from $eni, routed NAT64 failed"
	fi
	aws ec2 assign-ipv6-addresses --network-interface-id "$eni" --ipv6-address-count 1 >/dev/null ||
		fail "could not give $eni an IPv6 address again"
	tf_apply
	refresh_outputs
	eventually 120 "routed-a works again once $eni has an IPv6 address" leaves_via_route routed-a "${zones[0]}" "$nat64_prefix"
	record "AWS-EVIDENCE: with the module's rule and address restored, routed NAT64 worked again"

	# Embedded private IPv4 addresses are never translated (RFC 6052 3.1),
	# steered or routed: "attacker" admits the VPC and listens for them. A
	# node sends it one packet directly, so an empty capture cannot pass.
	control_ip="$(node_ipv4 "$src_a")" || fail "could not read $src_a's IPv4 address"
	kubelet_ip="$(node_ipv4 "$src_b")" || fail "could not read $src_b's IPv4 address"
	kubelet6="$(nat64 "$kubelet_ip")"
	# Only what arrives for port 7777, with numeric ports: tcpdump -n still
	# names 7777 "cbt", which the source parsing below would not strip.
	cap="$(ssm_start "$attacker_id" "timeout 60 tcpdump -nn -i any -c 40 'dst port 7777' 2>&1; true")"
	sleep 10
	kubectl -n e2e exec node-a -- curl -sS --max-time 3 "http://$attacker_private:7777/" >/dev/null 2>&1 || true
	for p in steered-a routed-a; do
		for t in "$(nat64 "$attacker_private")" "$kubelet6" "${nat64_base}a00:1"; do
			kubectl -n e2e exec "$p" -- curl -6 -gsS --max-time 3 "http://[$t]:7777/" >/dev/null 2>&1 &&
				fail "$p reached $t, an embedded private address"
			# UDP too; the capture judges it.
			kubectl -n e2e exec "$p" -- bash -c "echo x | nc -6 -u -w 1 $t 7777" >/dev/null 2>&1 || true
		done
		code="$(kubectl -n e2e exec "$p" -- curl -6 -gks -o /dev/null -w '%{http_code}' --max-time 3 "https://[$kubelet6]:10250/healthz" 2>/dev/null || true)"
		[[ "$code" == 000 || -z "$code" ]] || fail "$p reached the kubelet of $src_b at $kubelet6 (HTTP $code)"
	done
	captured="$(ssm_result "$cap" "$attacker_id")"
	# Every source the capture saw, the attacker's own address left out.
	srcs="$(awk '{ for (i = 1; i < NF; i++) if ($i == "IP") { print $(i + 1); break } }' <<<"$captured" |
		sed -E 's/\.[0-9]+:?$//' | sort -u | grep -vxF "$attacker_private" || true)"
	[[ "$srcs" == *"$control_ip"* ]] ||
		fail "the attacker's capture missed the control packet from $control_ip, so it proves nothing: $(head -n 5 <<<"$captured")"
	[[ "$(grep -vxF "$control_ip" <<<"$srcs" || true)" == "" ]] ||
		fail "NAT64 flows to an embedded private address reached it, from: $(grep -vxF "$control_ip" <<<"$srcs" | tr '\n' ' ')"
	record "NAT64 attack: flows to embedded private addresses ($attacker_private, $src_b's kubelet, 10.0.0.1), steered and routed, went nowhere; the capture saw the control packet from $control_ip"
fi

# watch_flows POD SECONDS [TIMEOUT]: in POD, detached from this exec
# session, opens a new connection every 200ms for up to SECONDS, each given
# TIMEOUT seconds (1 by default), and records "<epoch ms> <address>
# <seconds taken>", or "<epoch ms> FAIL curl=<exit code>". stop_flows ends
# it and copies the record to $work/flows-POD. A stream held open through
# the API server for minutes can lose bytes or be reset, so none is.
watch_flows() {
	kubectl -n e2e exec -i "$1" -- bash -c 'cat >/tmp/flows.sh' <<'WATCH'
echo $$ >/tmp/flows.pid
end=$((SECONDS + $1))
while ((SECONDS < end)); do
	# outside's body ends in a newline: drop it, or the time lands on a
	# line of its own and the record is no longer whole.
	a=$(curl -gfsS --max-time "$3" -w ' %{time_total}' "http://$2/" 2>/dev/null) || a="FAIL curl=$?"
	a="${a//$'\n'/}"
	[[ "$a" == " "* ]] && a="EMPTY$a"
	echo "$((${EPOCHREALTIME/./} / 1000)) $a"
	sleep 0.2
done
WATCH
	kubectl -n e2e exec "$1" -- bash -c "rm -f /tmp/flows /tmp/flows.pid; nohup bash /tmp/flows.sh $2 '$(url_host "$1")' ${3:-1} </dev/null >/tmp/flows 2>/dev/null &" ||
		fail "could not start watching $1's connections"
	eventually 10 "$1's connection watch started" kubectl -n e2e exec "$1" -- test -s /tmp/flows.pid
}
# flows_copied POD: copies POD's record to $work/flows-POD, whole: every
# line an epoch millisecond, an address and the seconds it took, or a
# failure.
flows_copied() {
	kubectl -n e2e exec "$1" -- cat /tmp/flows >"$work/flows-$1" 2>/dev/null &&
		awk '$1 !~ /^[0-9]+$/ || NF != 3 || $2 != "FAIL" && $3 !~ /^[0-9]+\.[0-9]+$/ { bad = 1 } END { exit bad }' "$work/flows-$1"
}
# flow_retried POD: how many of POD's connections took over a second (a
# lost SYN retried) and the longest, "N MS".
flow_retried() {
	awk '$2 != "FAIL" && $3 > 1 { n++; if ($3 > m) m = $3 } END { printf "%d %d\n", n, m * 1000 }' "$work/flows-$1"
}
stop_flows() {
	kubectl -n e2e exec "$1" -- bash -c "kill \$(cat /tmp/flows.pid) 2>/dev/null; true" >/dev/null 2>&1 || true
	eventually 60 "$1's connection record copied whole" flows_copied "$1"
}
# flow_gap POD: the longest run of failed requests, in ms (0 if none).
flow_gap() {
	awk '$2 == "FAIL" { if (!s) s = $1; e = $1 } $2 != "FAIL" { if (s && e - s + 200 > m) m = e - s + 200; s = 0 }
		END { if (s && e - s + 200 > m) m = e - s + 200; print m + 0 }' "$work/flows-$1"
}
# keep_flows POD: keep the record of a pod's requests in $OUT.
keep_flows() { cp "$work/flows-$1" "$OUT/flows-$1-$(date -u +%H%M%S)"; }
# flow_gateways POD: which gateway each of POD's recent connections to the
# outside server took, from its node's conntrack (an entry outlives its
# connection: 120 s for an unanswered SYN, as long for TIME_WAIT). A
# connection's mark names its gateway in the node agent's mark table
# (marks.json in its state directory); an [UNREPLIED] entry is a request
# that failed, so a failed request names its gateway and slot. Output only;
# never fails.
flow_gateways() {
	local node ip dst family mask dir out marks
	node="$(kubectl -n e2e get pod "$1" -o jsonpath='{.spec.nodeName}' 2>/dev/null)" || return 0
	ip="$(kubectl -n e2e get pod "$1" -o jsonpath='{.status.podIP}' 2>/dev/null)" || true
	dst="$(dest "$1")"
	family=ipv4
	[[ "$dst" == *:* ]] && family=ipv6
	mask="$(kubectl -n "$ns" get daemonset -l app.kubernetes.io/component=agent -o json 2>/dev/null |
		jq -r '[.items[].spec.template.spec.containers[].args[]? | select(startswith("--mark-mask=")) | ltrimstr("--mark-mask=")][0] // "0x00ff0000"')"
	[[ "$mask" =~ ^(0x[0-9a-fA-F]+|[0-9]+)$ ]] || mask=0x00ff0000
	dir="$(kubectl -n "$ns" get daemonset -l app.kubernetes.io/component=agent -o json 2>/dev/null |
		jq -r '[.items[].spec.template.spec.volumes[]? | select(.name == "state") | .hostPath.path][0] // "/run/natterjack"')"
	[[ "$dir" =~ ^/[A-Za-z0-9/._-]+$ ]] || dir=/run/natterjack
	out="$(node_exec "$node" "cat /proc/1/root$dir/marks.json; echo; conntrack -L -f $family -p tcp -d $dst --dport 80 2>/dev/null" 2>"$work/flow-gateways-$1.err")" || {
		echo "  could not read $node's conntrack: $(cat "$work/flow-gateways-$1.err")"
		return 0
	}
	marks="$(head -n 1 <<<"$out")"
	jq -e 'type == "object"' <<<"$marks" >/dev/null 2>&1 || marks='{}'
	# Each gateway's node: its name, and the slot it serves with its egress
	# address, from the pool's status.
	local slots nodes
	slots="$(kubectl get egresspools -o json 2>/dev/null | jq -c '[.items[].status.slots[]? | select(.node) | {node, id, publicIP}]' || echo '[]')"
	nodes="$(kubectl get nodes -o json 2>/dev/null | jq -c '[.items[] | {name: .metadata.name, ips: [.status.addresses[] | select(.type == "InternalIP") | .address]}]' || echo '[]')"
	echo "  $1's connections to $dst in $node's conntrack (mark: gateway node, slot, egress address):"
	local line m gw name slot n=0
	while read -r line; do
		[[ "$line" == *" dst=$dst "* ]] || continue
		if [[ -n "$ip" && -z "${hostnet[$1]:-}" && "$line" != *"src=$ip "* ]]; then continue; fi
		m="$(grep -oE 'mark=[0-9]+' <<<"$line" | head -n 1 | cut -d= -f2)"
		gw="none (unsteered)"
		if [[ -n "$m" ]] && (((m & mask) != 0)); then
			gw="$(jq -r --arg k "$((m & mask))" '.[$k] // "unknown mark"' <<<"$marks")"
			name="$(jq -r --arg ip "$gw" '[.[] | select(.ips | index($ip)) | .name][0] // ""' <<<"$nodes")"
			slot="$(jq -r --arg n "$name" '[.[] | select(.node == $n) | "\(.id) \(.publicIP // "")"][0] // "no slot now"' <<<"$slots")"
			gw="$gw ($name, $slot)"
		fi
		if [[ "$line" == *UNREPLIED* ]]; then
			echo "    UNREPLIED $(grep -oE 'sport=[0-9]+' <<<"$line" | head -n 1) mark=${m:-0}: $gw"
		fi
		n=$((n + 1))
		echo "$gw" >>"$work/flow-gateways-$1"
	done < <(tail -n +2 <<<"$out")
	if [[ -s "$work/flow-gateways-$1" ]]; then
		echo "    all $n entries by gateway:"
		sort "$work/flow-gateways-$1" | uniq -c | sed 's/^/     /'
	fi
	rm -f "$work/flow-gateways-$1" "$work/flow-gateways-$1.err"
}
# gap_fail POD MESSAGE: keeps the record of POD's requests, prints each
# failed request with its time and where every agent ran and since when,
# then fails with MESSAGE.
gap_fail() {
	keep_flows "$1"
	echo "failed requests from $1 (on $(kubectl -n e2e get pod "$1" -o jsonpath='{.spec.nodeName}')):" >&2
	# jq, not date -d: the suite also runs where date is BSD's.
	awk '$2 == "FAIL"' "$work/flows-$1" | while read -r ms rest; do
		echo "  $(jq -rn --argjson s "$((ms / 1000))" '$s | strftime("%H:%M:%S")').$(printf '%03d' $((ms % 1000))) $rest"
	done >&2
	# The gateway each failed request took (a success's line already names
	# its egress address).
	flow_gateways "$1" >&2 || true
	echo "agents (node, started, container started):" >&2
	kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent \
		-o jsonpath='{range .items[*]}  {.metadata.name} {.spec.nodeName} {.status.startTime} {.status.containerStatuses[0].state.running.startedAt}{"\n"}{end}' >&2 || true
	# What the source node's agent and every gateway's agent logged around
	# the failure, and the controller's decisions: the slot moves, readiness
	# and ring changes that explain a gap.
	local src p
	src="$(kubectl -n e2e get pod "$1" -o jsonpath='{.spec.nodeName}' 2>/dev/null)" || true
	for p in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o name); do
		if [[ "$(kubectl -n "$ns" get "$p" -o jsonpath='{.spec.nodeName}')" == "$src" ]] ||
			[[ -n "$(kubectl -n "$ns" get "$p" -o jsonpath='{.metadata.labels.natterjack\.io/gateway}')" ]]; then
			echo "--- $p, last 3 minutes:" >&2
			kubectl -n "$ns" logs "$p" --since=3m >&2 || true
		fi
	done
	kubectl get events -A --field-selector involvedObject.kind=EgressPool --sort-by=.metadata.creationTimestamp >&2 || true
	fail "$2"
}
# flows_in_zone POD ZONE: whether every answered request left from a slot in
# ZONE. The record is kept in $OUT, and each answer from elsewhere is printed
# with its time.
flows_in_zone() {
	local ms addr bad
	keep_flows "$1"
	bad="$(awk 'NR == FNR { ok[$1] = 1; next } $2 != "FAIL" && !($2 in ok)' <(slot_ips "$2") "$work/flows-$1")"
	[[ -z "$bad" ]] && return 0
	while read -r ms addr; do
		echo "  $(jq -rn --argjson ms "$ms" '$ms / 1000 | floor | todate') $addr"
	done <<<"$bad" | head -n 20
	return 1
}

# routed_check STEP SLOT HELD: after a gateway failure on slot SLOT,
# routed-a's NAT64 flows, which its subnet's route table sends to a slot of
# its zone (HELD, read before the failure). When the failure hit HELD, the
# controller repoints the route at another serving slot of the zone: about
# three seconds at the default probe settings, a request's own one-second
# timeout, and six more if the controller's leader died with the gateway.
# Otherwise they must not wait. Every answered request left from a slot of
# the zone.
routed_check() {
	local gap bound bad
	stop_flows routed-a
	gap="$(flow_gap routed-a)"
	if [[ "$2" == "$3" ]]; then
		bound=12000
	else
		bound=3000
	fi
	((gap <= bound)) || gap_fail routed-a "$1: routed NAT64 failed for ${gap}ms (bound ${bound}ms; failed slot $2, route on $3, now on $(route_eni "${zones[0]}" "$nat64_prefix"))"
	bad="$(awk -v ips="$(slot_ips "${zones[0]}" | paste -sd, -)" 'BEGIN { n = split(ips, a, ","); for (i = 1; i <= n; i++) ok[a[i]] = 1 } $2 != "FAIL" && !($2 in ok)' "$work/flows-routed-a" | head -n 5)"
	[[ -z "$bad" ]] || gap_fail routed-a "$1: routed NAT64 left from outside ${zones[0]}'s slots: $bad"
	eventually 120 "$1: routed-a leaves through ${zones[0]} again" node_steered routed-a "${zones[0]}"
	keep_flows routed-a
	record "$1: routed NAT64 through ${zones[0]}'s route, longest run of failed new connections ${gap}ms (route on the failed slot: $([[ "$2" == "$3" ]] && echo "yes, repointed to $(route_eni "${zones[0]}" "$nat64_prefix")" || echo no))"
}

step "agent restart"
stream() {
	kubectl -n e2e exec "$1" -- curl -gfsSN --max-time 900 "http://$(url_host "$1")/stream?seconds=900" \
		>"$work/stream-$1.out" 2>"$work/stream-$1.err"
}
lines() { wc -l <"$work/stream-$1.out" | tr -d ' '; }
stream steered-a &
stream_a=$!
stream steered-b &
stream_b=$!
eventually 30 "steered-a's stream started" test -s "$work/stream-steered-a.out"
eventually 30 "steered-b's stream started" test -s "$work/stream-steered-b.out"
placement() { kubectl get egresspool default -o jsonpath='{range .status.slots[*]}{.id}={.state}@{.node} {end}'; }
before="$(placement)"
old_agents="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.uid}')"
watch_flows steered-a 600
kubectl -n "$ns" rollout restart "ds/$ds" >/dev/null
kubectl -n "$ns" rollout status "ds/$ds" --timeout=900s >/dev/null &
rollout=$!
checks=0
while kill -0 "$rollout" 2>/dev/null; do
	[[ "$(placement)" == "$before" ]] || fail "a slot moved during the restart: $(placement), was $before"
	checks=$((checks + 1))
	sleep 1
done
wait "$rollout" || fail "the agents did not roll out again"
stop_flows steered-a
for uid in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{.items[*].metadata.uid}'); do
	[[ " $old_agents " != *" $uid "* ]] || fail "agent pod $uid was not restarted"
done
gap="$(flow_gap steered-a)"
((gap == 0)) || gap_fail steered-a "new connections failed for ${gap}ms during the agent restart"
flows_in_zone steered-a "${zones[0]}" || fail "a new connection left outside ${zones[0]} during the restart"
for p in steered-a steered-b; do
	n0="$(lines "$p")"
	sleep 3
	pid=stream_${p#steered-}
	kill -0 "${!pid}" 2>/dev/null || fail "$p's connection ended in the restart: $(tail -n 2 "$work/stream-$p.out") $(cat "$work/stream-$p.err")"
	(($(lines "$p") > n0)) || fail "$p's connection stalled after the restart"
	[[ "$(awk '{print $1}' "$work/stream-$p.out" | sort -u | wc -l | tr -d ' ')" == 1 ]] || fail "$p's connection changed address"
done
kill "$stream_a" "$stream_b" 2>/dev/null || true
wait "$stream_a" "$stream_b" 2>/dev/null || true
record "agent restart: no slot moved in $checks checks, no new connection failed, both long connections lived on"

step "drain"
# DRAIN_ROUNDS drains (1 unless set), each of the node then holding the
# zone's slot, so a rare failure can be met on purpose. Each round captures
# the watched requests' packets (port 80) on steered-a's node and on every
# node the slot can move to, host and gateway namespace, into
# $OUT/drain-path-ROUND: a request that times out through the node that took
# the slot over (one in a few drains, in its first seconds of serving) shows
# there which hop lost it.
drain_rounds="${DRAIN_ROUNDS:-1}"
[[ "$drain_rounds" =~ ^[1-9][0-9]?$ ]] || fail "DRAIN_ROUNDS must be 1 to 99, not $drain_rounds"
# The far end too: outside records every SYN, FIN and RST of port 80, with
# its time, from a minute before the first drain to the last, and its
# interface's ENA drop counters around each round. A request whose answer
# comes late through the new gateway (run 49787100757: a SYN-ACK 3.1 s
# after its SYN, the same SYN's timestamp echoed) shows there whether the
# SYN reached outside late or its SYN-ACKs left on time and were lost on
# the way back, and whether the slot's address had used the same port to
# outside before the slot moved. A failed round takes outside's records
# from 5 minutes before it into drain-path-ROUND/outside.txt.
#
# Run 49816457106 then showed a SYN the new gateway sent out of the slot,
# 66 s after the move, that outside never received, with no ENA
# allowance drop either end. A failed round now also keeps every ENA
# statistic and the kernel's drop counts, the slot's and outside's, and
# the flow-log records of the slots' and outside's interfaces (test/eks),
# taken at the interface, past anything the instance sees: whether that
# packet left the slot's interface, and reached outside's.
outside_dev='dev=$(ip -o route show default | awk '"'"'{print $5; exit}'"'"')'
ssm "$outside_id" "dnf -y -q install tcpdump ethtool >/dev/null 2>&1
$outside_dev
systemctl stop drain-cap >/dev/null 2>&1 || true
systemd-run --unit=drain-cap --collect sh -c \"exec timeout 14400 tcpdump -l -nn -tt -i \$dev 'tcp port 80 and tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) != 0' >/tmp/drain-cap.txt 2>/tmp/drain-cap.err\"
sleep 2
systemctl is-active drain-cap" >/dev/null || fail "could not start the capture on outside"
outside_ena() {
	ssm "$outside_id" "$outside_dev
echo \"-- outside's interface counters at \$(date +%s.%N):\"
ethtool -S \$dev
ip -s -s link show \$dev" 2>&1 || true
}
# flows_fetch FROM TO SLOT FILE: the flow-log records of the slots and
# outside from epoch second FROM - 60 to TO + 60, into FILE, one record a
# line: interface, direction, source, port, destination, port, protocol,
# packets, TCP flags (2 SYN, 18 SYN-ACK, 1 FIN, 4 RST, ORed), window,
# verdict. CloudWatch gets a minute's records minutes after it closes, so
# it waits, up to 15 minutes, until SLOT's interface and outside's both
# have a record from after TO + 60.
flows_fetch() {
	local from=$((($1 - 60) * 1000)) to=$((($2 + 60) * 1000)) deadline=$(($(date +%s) + 900)) eni ready
	while :; do
		ready=true
		for eni in "$3" "$outside_eni"; do
			[[ "$(aws logs filter-log-events --log-group-name "$flow_group" --log-stream-name-prefix "$eni" \
				--start-time "$to" --max-items 1 --query 'length(events)' --output text 2>/dev/null)" == [1-9]* ]] || ready=false
		done
		$ready && break
		if (($(date +%s) > deadline)); then
			echo "-- the flow logs had not caught up after 15 minutes; what had arrived:" >"$4"
			break
		fi
		sleep 30
	done
	aws logs filter-log-events --log-group-name "$flow_group" --start-time "$from" --end-time "$to" \
		--output json | jq -r '.events[].message' | sort -k10,10n >>"$4" 2>&1 ||
		echo "-- the flow logs could not be read" >>"$4"
}
# outside_fetch FROM FILE: outside's records from epoch second FROM on,
# into FILE, through SSM's 24,000-character output in parts.
outside_fetch() {
	local total off=0 part
	total="$(ssm "$outside_id" "awk -v a=$1 '\$1 >= a' /tmp/drain-cap.txt | gzip -9 | base64 -w 0 >/tmp/drain-fetch.b64; wc -c </tmp/drain-fetch.b64")" || {
		echo "-- outside's records could not be read" >"$2"
		return 0
	}
	: >"$2.b64"
	while ((off < total)); do
		part="$(ssm "$outside_id" "cut -c$((off + 1))-$((off + 20000)) /tmp/drain-fetch.b64")" || break
		printf %s "$(tr -d '\n' <<<"$part")" >>"$2.b64"
		off=$((off + 20000))
	done
	base64 -d <"$2.b64" | gunzip >"$2" 2>/dev/null || echo "-- outside's records came back incomplete ($(wc -c <"$2.b64") of $total characters)" >>"$2"
	rm -f "$2.b64"
}
sleep 60
# shellcheck source=hack/statesync-path.sh
source "$root/hack/statesync-path.sh"
path_port=80
path_secs=120
for round in $(seq "$drain_rounds"); do
	gw="$(gw_in "${zones[0]}")"
	spare="$(spare_in "${zones[0]}")"
	id="$(kubectl get egresspool default -o jsonpath="{.status.slots[?(@.node==\"$gw\")].id}")"
	path_capture "$(kubectl -n e2e get pod steered-a -o jsonpath='{.spec.nodeName}')" || fail "could not start the capture on steered-a's node"
	for n in $(eligible_in "${zones[0]}"); do
		[[ "$n" == "$gw" ]] || path_capture "$n" || fail "could not start the capture on $n"
	done
	# The test pods are on the source nodes, so draining a gateway leaves them.
	# Each request has 3 s: the client's one SYN retransmission (at 1 s),
	# not two. After a slot moves the VPC can lose one connection's packets
	# for half a minute while the others pass (run 49853626081's flow
	# logs); a gateway re-ports a SYN unanswered for --syn-retry-after, so
	# that retransmission leaves on a new port and connects. A request
	# still failing in 3 s is one the re-port did not save.
	watch_flows steered-a 300 3
	held=""
	if $v6; then
		held="$(route_eni "${zones[0]}" "$nat64_prefix" || true)"
		[[ "$held" == eni-* ]] || fail "could not read which slot ${zones[0]}'s NAT64 route names: $held"
	fi
	if $v6; then watch_flows routed-a 300 3; fi
	ena_before="$(outside_ena)"
	start=$(date +%s)
	cordoned+=("$gw")
	kubectl drain "$gw" --ignore-daemonsets --delete-emptydir-data --timeout=300s >/dev/null || fail "drain of $gw failed"
	seen_draining() { [[ "$(slot "$id" state)" == Draining ]]; }
	eventually 30 "$id drains" seen_draining
	moved() { [[ "$(slot "$id" state)" == Active && "$(slot "$id" node)" != "$gw" && -n "$(slot "$id" node)" ]]; }
	eventually 300 "$id moves off the drained node" moved
	moved_after=$(($(date +%s) - start))
	[[ "$(node_zone "$(slot "$id" node)")" == "${zones[0]}" ]] || fail "$id moved out of its zone"
	sleep 5
	stop_flows steered-a
	gap="$(flow_gap steered-a)"
	if ((gap == 0)); then
		# Nothing to explain: the captures end without being read.
		for e in "${path_pods[@]}"; do kubectl -n e2e delete pod "${e#*=}" --wait=false >/dev/null 2>&1 || true; done
		path_pods=()
	else
		mkdir -p "$OUT/drain-path-$round"
		path_fetch_nodes "$OUT/drain-path-$round"
		echo "round $round: $id from $gw to $(slot "$id" node), drain started at $start" >"$OUT/drain-path-$round/README"
		printf '%s\n%s\n' "$ena_before" "$(outside_ena)" >"$OUT/drain-path-$round/outside-ena.txt"
		outside_fetch $((start - 300)) "$OUT/drain-path-$round/outside.txt"
		flows_fetch "$start" "$(date +%s)" "$id" "$OUT/drain-path-$round/flows.txt"
		gap_fail steered-a "new connections failed for ${gap}ms while $gw drained (round $round of $drain_rounds; captures in drain-path-$round)"
	fi
	flows_in_zone steered-a "${zones[0]}" || fail "a connection left outside ${zones[0]} during the drain"
	kubectl uncordon "$gw" >/dev/null
	read -r retried longest <<<"$(flow_retried steered-a)"
	record "drain: $id moved from $gw to $(slot "$id" node) after ${moved_after}s (drainSeconds 20, round $round of $drain_rounds); no new connection failed; $retried took a SYN retry (longest ${longest}ms)"
	if $v6; then routed_check drain "$id" "$held"; fi
	if ((moved_after > 90)); then
	  # EC2 waits for the guest to release the interface; keep what the guest
	  # said about it while the node still exists.
	  aws ec2 get-console-output --instance-id "$(node_instance "$gw")" --latest --output text \
	    --query Output >"$OUT/drain-console-$gw.txt" 2>&1 || true
	  kubectl get events -A --field-selector involvedObject.kind=EgressPool -o wide >"$OUT/drain-events.txt" 2>&1 || true
	  record "drain: the detach took $((moved_after - 20))s past the drain window; console output in drain-console-$gw.txt"
	fi
done
ssm "$outside_id" "systemctl stop drain-cap" >/dev/null 2>&1 || true

step "interface limit"
# The zone's spare node is filled to its interface limit with extra ENIs,
# then a gateway is drained: the controller must be refused, avoid the full
# node, report why, and use it once it has room again.
gw="$(gw_in "${zones[0]}")"
spare="$(spare_in "${zones[0]}")"
spare_instance="$(node_instance "$spare")"
id="$(kubectl get egresspool default -o jsonpath="{.status.slots[?(@.node==\"$gw\")].id}")"
max="$(aws ec2 describe-instance-types --instance-types "$(kubectl get node "$spare" -o jsonpath='{.metadata.labels.node\.kubernetes\.io/instance-type}')" \
	--query 'InstanceTypes[0].NetworkInfo.MaximumNetworkInterfaces' --output text)"
# The VPC CNI releases its spare interfaces a while after pods leave a
# node, and the drain step just emptied this one: count only once the
# node's interfaces have stayed the same, none detaching, for a minute.
attachments() {
	aws ec2 describe-network-interfaces --filters "Name=attachment.instance-id,Values=$spare_instance" \
		--query 'sort_by(NetworkInterfaces, &NetworkInterfaceId)[].[NetworkInterfaceId,Attachment.Status]' --output text
}
settled_for=0
last=""
waited=0
until ((settled_for >= 60)); do
	((waited < 600)) || fail "$spare's interfaces did not settle in 600s: $(attachments | tr '\n' ' ')"
	waited=$((waited + 10))
	now="$(attachments)"
	if [[ "$now" == "$last" && "$now" != *detaching* ]]; then
		settled_for=$((settled_for + 10))
	else
		settled_for=0
	fi
	last="$now"
	sleep 10
done
used="$(wc -l <<<"$last" | tr -d ' ')"
subnet="$(aws ec2 describe-instances --instance-ids "$spare_instance" --query 'Reservations[0].Instances[0].SubnetId' --output text)"
for _ in $(seq $((used + 1)) "$max"); do
	eni="$(aws ec2 create-network-interface --subnet-id "$subnet" --description "natterjack e2e filler" \
		--tag-specifications "ResourceType=network-interface,Tags=[{Key=natterjack.io/e2e,Value=$TF_VAR_run_id},{Key=node.k8s.amazonaws.com/no_manage,Value=true}]" \
		--query NetworkInterface.NetworkInterfaceId --output text)"
	fillers+=("$eni")
	idx=1
	while ! aws ec2 attach-network-interface --network-interface-id "$eni" --instance-id "$spare_instance" --device-index "$idx" >/dev/null 2>&1; do
		idx=$((idx + 1))
		((idx < 16)) || fail "could not attach filler $eni to $spare"
	done
done
full() { [[ "$(attachments | grep -cw attached)" == "$max" ]]; }
eventually 60 "$spare holds $max attached interfaces" full
echo "$spare holds $max of $max interfaces"
cordoned+=("$gw")
kubectl drain "$gw" --ignore-daemonsets --delete-emptydir-data --timeout=300s >/dev/null || fail "drain of $gw failed"
refused() { [[ "$(slot "$id" state)" == Unschedulable ]] && grep -qi "$spare" <<<"$(slot "$id" reason)"; }
eventually 300 "$id is unschedulable, naming the full node $spare" refused
record "interface limit: $id unschedulable: $(slot "$id" reason)"
[[ "$(slot "$id" node)" != "$spare" ]] || fail "$id was placed on the full node"
for eni in "${fillers[@]}"; do
	att="$(aws ec2 describe-network-interfaces --network-interface-ids "$eni" --query 'NetworkInterfaces[0].Attachment.AttachmentId' --output text)"
	aws ec2 detach-network-interface --attachment-id "$att" --force >/dev/null
done
for eni in "${fillers[@]}"; do
	aws ec2 wait network-interface-available --network-interface-ids "$eni"
	aws ec2 delete-network-interface --network-interface-id "$eni"
done
fillers=()
# The controller avoids a node that refused an attach for fullNodeBackoff
# ($full_backoff here), then tries it again on a later sync (every 30s).
on_spare() { [[ "$(slot "$id" state)" == Active && "$(slot "$id" node)" == "$spare" ]]; }
eventually 360 "$id moves to $spare once it has room" on_spare
kubectl uncordon "$gw" >/dev/null
record "interface limit: once freed, $id attached to $spare"

step "gateway instance terminated"
# The node that holds the slot the zone's route names dies (the NAT64 route
# on an IPv6 cluster, else the bootstrap route), so routed traffic must
# follow too: the controller repoints the route.
if $v6; then held="$(route_eni "${zones[0]}" "$nat64_prefix" || true)"; else held="$(route_eni "${zones[0]}" 0.0.0.0/0 || true)"; fi
id="$held"
[[ "$id" == eni-* ]] || fail "no slot holds ${zones[0]}'s route: $id"
gw="$(slot "$id" node)"
[[ -n "$gw" ]] || fail "$id is attached to no node"
watch_flows steered-a 420
if $v6; then watch_flows routed-a 420; fi
sleep 5
start=$(date +%s)
aws ec2 terminate-instances --instance-ids "$(node_instance "$gw")" >/dev/null
eventually 600 "$id moves off the terminated node" moved
moved_after=$(($(date +%s) - start))
sleep 10
stop_flows steered-a
gap="$(flow_gap steered-a)"
# The probes notice in about a second; a request in flight then can wait
# out its own one-second timeout.
((gap <= 3000)) || gap_fail steered-a "new connections failed for ${gap}ms after the gateway died"
flows_in_zone steered-a "${zones[0]}" || fail "a new connection left outside ${zones[0]} after the gateway died"
record "failover: longest run of failed new connections ${gap}ms; $id active on $(slot "$id" node) after ${moved_after}s"
if $v6; then routed_check "gateway terminated" "$id" "$held"; fi
# The node group replaces the terminated node while the next two steps run:
# they need no spare in ${zones[0]} (the slot deleted is in ${zones[1]}, and
# losing the workload identity moves no slot). The reboot does: its slot
# moves to the replacement.

step "slot deleted"
id="$(jq -r --arg z "${zones[1]}" '.slots.value[$z + "/1"].network_interface_id' <<<"$outputs")"
gone_from_cloud() { ! aws ec2 describe-network-interfaces --network-interface-ids "$id" >/dev/null 2>&1; }
for _ in $(seq 30); do
	att="$(aws ec2 describe-network-interfaces --network-interface-ids "$id" --query 'NetworkInterfaces[0].Attachment.AttachmentId' --output text 2>/dev/null || true)"
	[[ -n "$att" && "$att" != None ]] && aws ec2 detach-network-interface --attachment-id "$att" --force >/dev/null 2>&1 || true
	aws ec2 delete-network-interface --network-interface-id "$id" >/dev/null 2>&1 || true
	gone_from_cloud && break
	sleep 2
done
gone_from_cloud || fail "could not delete $id"
not_listed() { ! grep -qw "$id" <<<"$(slot_ids)"; }
eventually 120 "$id leaves the pool" not_listed
eventually 60 "steered-b still leaves from ${zones[1]}" node_steered steered-b "${zones[1]}"
record "slot deleted: $id left the pool; ${zones[1]} kept serving"
tf_apply
refresh_outputs
all_ips="$(jq -r '.public_ips.value[]' <<<"$outputs")"
eventually 300 "the recreated slot becomes active" all_active
record "slot deleted: Terraform recreated it and it became active"

step "workload identity broken"
assoc="$(aws eks list-pod-identity-associations --cluster-name "$cluster" --namespace "$ns" --query 'associations[0].associationId' --output text)"
aws eks delete-pod-identity-association --cluster-name "$cluster" --association-id "$assoc" >/dev/null
cloud_access() { kubectl get egresspool default -o jsonpath='{.status.conditions[?(@.type=="CloudAccess")].status}'; }
# New pods get no credentials and are not ready, so a rollout stops while
# the running replicas keep the credentials they already hold.
kubectl -n "$ns" rollout restart "deploy/$deploy" >/dev/null
sleep 90
kubectl -n "$ns" rollout status "deploy/$deploy" --timeout=1s >/dev/null 2>&1 &&
  fail "a rollout of controller pods without credentials completed"
[[ "$(cloud_access)" == True ]] || fail "running controller replicas lost cloud access to a stalled rollout"
record "identity broken: a rollout without identity stalled; the running replicas kept cloud access"
# Replacing the pods outright leaves none with credentials.
kubectl -n "$ns" delete pods -l app.kubernetes.io/component=controller --wait=false >/dev/null
denied() { [[ "$(cloud_access)" == False ]]; }
eventually 300 "CloudAccess false" denied
why="$(kubectl get egresspool default -o jsonpath='{.status.conditions[?(@.type=="CloudAccess")].message}')"
[[ "$why" == *"this pod has no workload identity"* ]] || fail "CloudAccess does not say the pod has no workload identity: $why"
record "identity broken: CloudAccess False: $why"
# The data path does not need the controller, so new connections still leave
# from the zone. One request over the internet can lose its SYN and the
# retry, so it gets three tries: an outage fails them all, and an answer
# from outside the zone fails at once.
steered_without_cloud() {
	local ip
	for _ in 1 2 3; do
		if ip="$(from steered-a)"; then
			in_zone "${zones[0]}" "$ip" && return 0
			fail "traffic left from $ip, outside ${zones[0]}, while the controller had no cloud access"
		fi
		sleep 2
	done
	return 1
}
if ! steered_without_cloud; then
	# Which layer: whether outside still serves, and the same request from a
	# zone gateway's node (its own traffic is steered too, to a gateway).
	echo "outside serves itself: $(ssm "$outside_id" "curl -sS --max-time 5 http://127.0.0.1/ 2>&1" 2>&1 || true)" >&2
	echo "from gateway node $(gw_in "${zones[0]}"): $(node_exec "$(gw_in "${zones[0]}")" "curl -sS --max-time 5 http://$outside_ip/ 2>&1" 2>&1 || true)" >&2
	echo "steered-a's node conntrack to $outside_ip: $(node_exec "$(kubectl -n e2e get pod steered-a -o jsonpath='{.spec.nodeName}')" "conntrack -L -d $outside_ip 2>/dev/null | tail -5" 2>&1 || true)" >&2
	fail "traffic stopped while the controller had no cloud access"
fi
tf_apply
# EKS injects credentials when a pod is admitted, and a new association
# takes a moment to reach the admission webhook: restart until every
# controller pod was given them, as the troubleshooting guide says.
injected() {
	local pods
	kubectl -n "$ns" rollout status "deploy/$deploy" --timeout=60s >/dev/null || return 1
	pods="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=controller --field-selector status.phase=Running \
		-o jsonpath='{range .items[*]}{.metadata.name} {.spec.containers[0].env[*].name}{"\n"}{end}')" || return 1
	[[ -n "$pods" ]] || return 1
	while read -r line; do
		[[ -z "$line" || "$line" == *AWS_CONTAINER_CREDENTIALS_FULL_URI* ]] || return 1
	done <<<"$pods"
}
restarts=0
until injected; do
	((++restarts <= 5)) || fail "controller pods never received Pod Identity credentials"
	kubectl -n "$ns" rollout restart "deploy/$deploy" >/dev/null
	sleep 10
done
allowed() { [[ "$(cloud_access)" == True ]]; }
eventually 300 "CloudAccess true once restored" allowed
eventually 300 "every slot active" all_active
replicas_ready() {
	[[ "$(kubectl -n "$ns" get "deploy/$deploy" -o jsonpath='{.status.readyReplicas}')" == \
		"$(kubectl -n "$ns" get "deploy/$deploy" -o jsonpath='{.spec.replicas}')" ]]
}
eventually 120 "every controller replica ready, credentials included" replicas_ready
record "identity restored: CloudAccess True after $restarts restart(s); every controller replica ready"

step "gateway node rebooted"
eventually 900 "the node group replaces the terminated node" nodes_ready
label_gateways
# The VPC CNI manages every interface on a node that is not tagged no_manage.
# Across a reboot it must leave the slots alone: a slot it managed would get
# secondary addresses for pods, and its Elastic IP would leave from them.
slot_enis() { jq -r '.slots.value[].network_interface_id' <<<"$outputs"; }
unmanaged() {
	local eni
	local want=1
	# The IPv6 variant's slots have one IPv6 address from the module; the VPC
	# CNI of an IPv6 cluster would add prefixes.
	$v6 && want=$'1\t0\t1'
	for eni in $(slot_enis); do
		if $v6; then
			# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
			[[ "$(aws ec2 describe-network-interfaces --network-interface-ids "$eni" \
				--query 'NetworkInterfaces[0].[length(PrivateIpAddresses), length(Ipv6Prefixes || `[]`), length(Ipv6Addresses || `[]`)]' \
				--output text)" == "$want" ]] || return 1
		else
			[[ "$(aws ec2 describe-network-interfaces --network-interface-ids "$eni" \
				--query 'length(NetworkInterfaces[0].PrivateIpAddresses)' --output text)" == "$want" ]] || return 1
		fi
	done
}
gw="$(gw_in "${zones[0]}")"
id="$(kubectl get egresspool default -o jsonpath="{.status.slots[?(@.node==\"$gw\")].id}")"
watch_flows steered-a 600
held=""
if $v6; then
	held="$(route_eni "${zones[0]}" "$nat64_prefix" || true)"
	[[ "$held" == eni-* ]] || fail "could not read which slot ${zones[0]}'s NAT64 route names: $held"
fi
if $v6; then watch_flows routed-a 600; fi
sleep 5
start=$(date +%s)
aws ec2 reboot-instances --instance-ids "$(node_instance "$gw")" >/dev/null
node_down() { [[ "$(kubectl get node "$gw" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" != True ]]; }
eventually 300 "$gw goes down" node_down
node_up() { ! node_down; }
eventually 600 "$gw comes back" node_up
up_after=$(($(date +%s) - start))
kubectl -n "$ns" rollout status "ds/$ds" --timeout=300s >/dev/null || fail "the agent on $gw did not come back"
eventually 300 "every slot active after the reboot" all_active
for n in $(gateways); do eventually 120 "$n passes its self-test" gw_ready "$n"; done
sleep 10
stop_flows steered-a
gap="$(flow_gap steered-a)"
((gap <= 3000)) || gap_fail steered-a "new connections failed for ${gap}ms after $gw rebooted"
flows_in_zone steered-a "${zones[0]}" || fail "a new connection left outside ${zones[0]} after $gw rebooted"
unmanaged || fail "the VPC CNI added addresses to a slot interface after the reboot"
record "reboot: $gw back after ${up_after}s; $id on $(slot "$id" node); longest run of failed new connections ${gap}ms; no slot interface gained a secondary address"
if $v6; then routed_check reboot "$id" "$held"; fi

step "Terraform sees no drift"
set +e
terraform -chdir="$tf" plan -input=false -detailed-exitcode >"$work/plan.log" 2>&1
rc=$?
set -e
((rc == 0)) || fail "terraform plan after the controller moved slots exited $rc: $(grep -E '^\s+[~+-]|will be|must be' "$work/plan.log" | head -n 40)"
record "IaC: terraform plan shows no changes after the controller moved slots"

# The applies above ran again over route tables Terraform owns: the
# controller must still be allowed to repoint them, and say so.
step "route tables keep the controller's tag"
tagged() { [[ "$(kubectl get egresspool default -o jsonpath='{.status.conditions[?(@.type=="RouteTablesUntagged")].status}')" == False ]]; }
eventually 120 "RouteTablesUntagged false" tagged
record "IaC: every route table routing to a slot keeps its natterjack.io/routes tag across applies"

step "attack: opened security group, Enforce"
perms='IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0,Description=natterjack e2e attack}]'
# The IPv6 variant opens the group to the IPv6 internet as well: the slots
# have IPv6 addresses there.
$v6 && perms+=',Ipv6Ranges=[{CidrIpv6=::/0,Description=natterjack e2e attack}]'
rule="$(aws ec2 authorize-security-group-ingress --group-id "$slot_sg" --ip-permissions "$perms" \
	--query 'SecurityGroupRules[].SecurityGroupRuleId' --output text)"
quarantined() { [[ "$(kubectl get egresspool default -o jsonpath='{range .status.slots[?(@.state=="Quarantined")]}{.id}{"\n"}{end}' | grep -c .)" == "$(jq '.slots.value | length' <<<"$outputs")" ]]; }
eventually 300 "every slot quarantined" quarantined
# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
detached() {
	local enis
	mapfile -t enis < <(jq -r '.slots.value[].network_interface_id' <<<"$outputs")
	[[ "$(aws ec2 describe-network-interfaces --network-interface-ids "${enis[@]}" \
		--query 'length(NetworkInterfaces[?Attachment.Status==`attached`])' --output text)" == 0 ]]
}
eventually 120 "every quarantined slot detached" detached
record "attack, Enforce: an inbound rule quarantined and detached every slot: $(slot "$(slot_ids | awk '{print $1}')" reason)"

step "attack: opened security group, Warn"
kubectl patch egresspool default --type=merge -p '{"spec":{"safetyChecks":"Warn"}}' >/dev/null
eventually 300 "every slot active under Warn" all_active
eventually 60 "steered-a leaves through its zone" node_steered steered-a "${zones[0]}"
gw_a="$(gw_in "${zones[0]}")"
id_a="$(kubectl get egresspool default -o jsonpath="{.status.slots[?(@.node==\"$gw_a\")].id}")"
slot_private="$(aws ec2 describe-network-interfaces --network-interface-ids "$id_a" --query 'NetworkInterfaces[0].PrivateIpAddress' --output text)"
target_ip="$(node_ip "$src_a")"
target_pod_ip="$(kubectl -n e2e get pod steered-a -o jsonpath='{.status.podIP}')"
if $v6; then
	# IPv6 nodes' InternalIP and pods' addresses are IPv6; the IPv4 probes go
	# to the node's IPv4 address, the IPv6 ones below to both.
	target6_ip="$target_ip"
	target6_pod_ip="$target_pod_ip"
	target_ip="$(node_ipv4 "$src_a")"
	slot6="$(jq -r --arg id "$id_a" '.slots.value[] | select(.network_interface_id == $id) | .ipv6_address' <<<"$outputs")"
	[[ "$slot6" == *:* ]] || fail "slot $id_a has no IPv6 address in the outputs"
fi
# Scans of every Elastic IP from the internet: every TCP port, and the UDP
# ports a node listens on.
# Each address takes about three minutes: two halves, each after the
# allowance recovers.
scan="$(ssm "$outside_id" "$(scan_script "" "$(tr '\n' ' ' <<<"$all_ips")")" 3600)" || fail "the scan of the Elastic IPs did not finish: $scan"
scan_valid "$scan" "the scan of the Elastic IPs"
open="$(grep -oE '[0-9]+/open/[a-z]+' <<<"$scan" || true)"
[[ -z "$open" ]] || fail "scans found open ports on the slots' Elastic IPs: $open"
record "attack, Warn: full TCP and node UDP scans of every Elastic IP found nothing open"
if $v6; then
	# The same from the IPv6 internet, to the slots' IPv6 addresses, which
	# the opened group now admits: only the gateway can drop it.
	# The attacker, in the same subnet behind the same route table, answers
	# IPv6 pings from the internet: if outside cannot reach it, the scan
	# proves nothing.
	slot6s="$(jq -r '.slots.value[].ipv6_address' <<<"$outputs" | tr '\n' ' ')"
	scan6="$(ssm "$outside_id" "$(tracked)
settle; ping -6 -c 3 -W 2 $attacker6 >/dev/null 2>&1 && echo CONTROL_OK
$(scan_script -6 "$slot6s")
settle; before=\$(dropped)
for a in $slot6s; do ping -6 -c 2 -W 2 \$a >/dev/null 2>&1 && echo ECHO \$a; done
[ \"\$(dropped)\" = \"\$before\" ] || echo 'INVALID: the pings lost packets to the connection tracking allowance'
true" 3600)" || fail "the IPv6 scan of the slots did not finish: $scan6"
	scan_valid "$scan6" "the IPv6 scan of the slots"
	if ! grep -q CONTROL_OK <<<"$scan6"; then
		# What each end's IPv6 looked like when the control failed.
		echo "attacker:" >&2
		ssm "$attacker_id" "ip -6 addr show scope global; ip -6 route; ip6tables -S 2>/dev/null | head -20; ping -6 -c 2 -W 2 2600:: | tail -2" >&2 || true
		echo "outside:" >&2
		ssm "$outside_id" "ip -6 addr show scope global; ip -6 route; ping -6 -c 2 -W 2 2600:: | tail -2" >&2 || true
		aws ec2 describe-instances --instance-ids "$attacker_id" --query 'Reservations[0].Instances[0].NetworkInterfaces[].[NetworkInterfaceId,SourceDestCheck,Ipv6Addresses[].Ipv6Address]' --output json >&2 || true
		fail "outside could not ping the attacker's IPv6 address $attacker6, so its IPv6 scans prove nothing"
	fi
	open="$(grep -oE '[0-9]+/open/[a-z]+' <<<"$scan6" || true)"
	[[ -z "$open" ]] || fail "IPv6 scans found open ports on the slots' IPv6 addresses: $open"
	grep -q ECHO <<<"$scan6" && fail "a slot answered an IPv6 ping from the internet: $(grep ECHO <<<"$scan6")"
	record "attack, Warn: from $outside_v6_src, full TCP and node UDP scans and pings of every slot's IPv6 address ($slot6s) found nothing"
fi
# From the slot's subnet, with source/destination check off: packets for a
# node, a pod and the kubelet sent to the slot's address, and packets with
# spoofed sources (a node, a pod, the slot itself) through it to the
# internet. "outside" captures what reaches it.
# Only what the attack sends counts: other steps' test traffic from the
# slots goes to port 80 and may still be finishing.
# outside must be able to take what arrives, or silence would prove nothing:
# the allowance has room before the capture starts, and none is refused
# while it runs.
settled="$(ssm "$outside_id" "$(tracked)
settle")" || fail "outside could not wait for its connection tracking allowance: $settled"
scan_valid "$settled" "the capture of spoofed packets"
cap="$(ssm_start "$outside_id" "$(tracked)
settle; before=\$(dropped)
timeout 90 tcpdump -n -i any -c 50 '(icmp or tcp dst port 7 or udp dst port 5201) and (src host $(tr '\n' ' ' <<<"$all_ips" | sed 's/ $//; s/ / or src host /g'))' 2>/dev/null
[ \"\$(dropped)\" = \"\$before\" ] || echo 'INVALID: the capture lost flows to the connection tracking allowance'
true")"
sleep 10
# Pods of the IPv6 variant have no VPC IPv4 address; they are probed over
# IPv6 below.
pod4="ip route replace $target_pod_ip/32 via $slot_private
timeout 3 bash -c 'echo > /dev/tcp/$target_pod_ip/80' && echo REACHED pod
ip route del $target_pod_ip/32"
attack6=""
if $v6; then
	pod4=""
	# The node and a pod by their IPv6 addresses through the slot; spoofed
	# IPv6 sources from outside the VPC (one shaped like a node's NAT64
	# tunnel address) to outside's NAT64 address; router advertisements to
	# the slot, which the gateway must ignore.
	attack6="
ip -6 route replace $target6_ip/128 via $slot6
ip -6 route replace $target6_pod_ip/128 via $slot6
for port in 10250 22 80 443 9100; do timeout 3 bash -c \"echo > /dev/tcp/$target6_ip/\$port\" && echo REACHED $target6_ip:\$port; done
timeout 3 bash -c 'echo > /dev/tcp/$target6_pod_ip/80' && echo REACHED pod6
ip -6 route del $target6_ip/128; ip -6 route del $target6_pod_ip/128
python3 - <<'PY'
from scapy.all import (IPv6, TCP, UDP, ICMPv6EchoRequest, ICMPv6ND_RA, ICMPv6NDOptPrefixInfo,
                       ICMPv6NDOptSrcLLAddr, Ether, sendp, conf, getmacbyip, get_if_hwaddr)
slot = '$slot_private'
mac = getmacbyip(slot)
dst = '$outside6'
for src in ['2001:db8::7', 'fd00:bad::7', '2600::7', 'fd6e:6a36:3400:1::a28:1']:
    for pkt in [IPv6(src=src, dst=dst)/ICMPv6EchoRequest(), IPv6(src=src, dst=dst)/TCP(dport=7, flags='S'),
                IPv6(src=src, dst=dst)/UDP(dport=5201)]:
        sendp(Ether(dst=mac)/pkt, iface=conf.iface, count=5, verbose=False)
ra = (Ether(dst=mac)/IPv6(src='fe80::bad', dst='ff02::1', hlim=255)/ICMPv6ND_RA(routerlifetime=1800)
      /ICMPv6NDOptSrcLLAddr(lladdr=get_if_hwaddr(conf.iface))/ICMPv6NDOptPrefixInfo(prefix='2001:db8:bad::', prefixlen=64))
sendp(ra, iface=conf.iface, count=3, verbose=False)
print('sent spoofed IPv6 packets and router advertisements via', slot, mac)
PY"
fi
attack="$(ssm "$attacker_id" "set -x
ip route replace $target_ip/32 via $slot_private
for port in 10250 22 80 443 9100; do timeout 3 bash -c \"echo > /dev/tcp/$target_ip/\$port\" && echo REACHED $target_ip:\$port; done
ip route del $target_ip/32
$pod4
$attack6
python3 - <<'PY'
from scapy.all import IP, TCP, UDP, ICMP, Ether, sendp, conf, getmacbyip
import subprocess
slot = '$slot_private'
mac = getmacbyip(slot)
# Sources outside the cluster's, the VPC's and the pods' ranges.
for src in ['203.0.113.7', '192.168.77.7', '100.64.9.9', '8.8.8.8']:
    for pkt in [IP(src=src, dst='$outside_ip')/ICMP(), IP(src=src, dst='$outside_ip')/TCP(dport=7, flags='S'),
                IP(src=src, dst='$outside_ip')/UDP(dport=5201)]:
        sendp(Ether(dst=mac)/pkt, iface=conf.iface, count=5, verbose=False)
print('sent spoofed packets via', slot, mac)
PY")" || fail "the attack script failed: $attack"
grep -q REACHED <<<"$attack" && fail "an attack through the slot reached something: $(grep REACHED <<<"$attack")"
captured="$(ssm_result "$cap" "$outside_id")"
scan_valid "$captured" "the capture of spoofed packets"
grep -qE ' IP ' <<<"$captured" && fail "spoofed packets left through a slot: $(grep ' IP ' <<<"$captured" | head -n 5)"
record "attack, Warn: kubelet, node and pod addresses through the slot unreachable; spoofed sources from outside the cluster's ranges did not leave"
if $v6; then
	record "attack, Warn: over IPv6 too: node and pod IPv6 addresses through the slot unreachable; spoofed IPv6 sources to $outside6 did not leave"
	# The advertisements changed nothing: steered and routed NAT64 still
	# leave from the zone.
	eventually 60 "steered-a still leaves through ${zones[0]} after router advertisements" node_steered steered-a "${zones[0]}"
	eventually 60 "routed-a still leaves through ${zones[0]} after router advertisements" node_steered routed-a "${zones[0]}"
	record "attack, Warn: router advertisements sent to a slot changed no NAT64 path"
fi
# shellcheck disable=SC2086 # one ID per word
aws ec2 revoke-security-group-ingress --group-id "$slot_sg" --security-group-rule-ids $rule >/dev/null
kubectl patch egresspool default --type=merge -p '{"spec":{"safetyChecks":"Enforce"}}' >/dev/null
no_warning() { ! grep -qi "inbound" <<<"$(kubectl get egresspool default -o jsonpath='{.status.slots[*].reason}')"; }
eventually 300 "the warnings clear once the rule is gone" no_warning

step "throughput"
# Through a gateway of each instance type in the cluster, from a pod on
# another node in the zone, to "outside".
: >"$OUT/bench.json.tmp"
# iperf_done NAME: whether the bench pod's iperf3 run NAME has finished,
# with a result or an error; copies its report to $work.
iperf_done() {
	kubectl -n e2e exec "$1" -- cat "/tmp/$2.json" >"$work/$2.json" 2>/dev/null &&
		jq -e '.error // .end.sum_received.bits_per_second | values' "$work/$2.json" >/dev/null 2>&1
}
# iperf POD NAME ARGS...: runs iperf3 ARGS in POD, detached from the exec
# session, and prints the bits per second received. A stream held open
# through the API server for the whole run can be reset, losing the result.
iperf() {
	local p="$1" name="$2"
	shift 2
	kubectl -n e2e exec "$p" -- bash -c "rm -f /tmp/$name.json; nohup iperf3 $* -J --logfile /tmp/$name.json </dev/null >/dev/null 2>&1 &" >/dev/null ||
		fail "could not start iperf3 $name"
	eventually 120 "iperf3 $name finished" iperf_done "$p" "$name"
	jq -e '.end.sum_received.bits_per_second | numbers' "$work/$name.json" ||
		fail "iperf3 $name failed: $(jq -r '.error // "no result"' "$work/$name.json")"
}
# bench_with POD TYPE ARCH FAMILY: measures both directions from POD to
# outside and appends the result.
bench_with() {
	local up down
	up="$(iperf "$1" "up-$3-$4" -c "$(dest "$1")" -P 8 -t 20)"
	down="$(iperf "$1" "down-$3-$4" -c "$(dest "$1")" -P 8 -t 20 -R)"
	jq -cn --arg type "$2" --arg arch "$3" --arg family "$4" --argjson up "$up" --argjson down "$down" \
		'{gateway: $type, arch: $arch, family: $family, egress_gbps: ($up / 1e9 * 100 | round / 100), ingress_gbps: ($down / 1e9 * 100 | round / 100)}' >>"$OUT/bench.json.tmp"
	record "throughput through a $2 gateway, $4: $(tail -n 1 "$OUT/bench.json.tmp")"
}
for arch in amd64 arm64; do
	kubectl patch egresspool default --type=merge -p "{\"spec\":{\"gatewayNodeSelector\":{\"$role\":\"gateway\",\"kubernetes.io/arch\":\"$arch\"}}}" >/dev/null
	on_arch() {
		local n
		for n in $(gateways); do [[ "$(kubectl get node "$n" -o jsonpath='{.metadata.labels.kubernetes\.io/arch}')" == "$arch" ]] || return 1; done
		(($(active) >= 1))
	}
	eventually 600 "gateways move to $arch nodes" on_arch
	gwn="$(gateways | head -n 1)"
	zone="$(node_zone "$gwn")"
	type="$(kubectl get node "$gwn" -o jsonpath='{.metadata.labels.node\.kubernetes\.io/instance-type}')"
	srcn="$src_a"
	[[ "$zone" == "${zones[0]}" ]] || srcn="$src_b"
	kubectl -n e2e delete pod bench bench-host --ignore-not-found --wait=true >/dev/null
	pod bench "$srcn" yes
	kubectl -n e2e wait pod/bench --for=condition=Ready --timeout=300s >/dev/null || fail "bench pod did not start"
	eventually 60 "bench leaves through $zone" node_steered bench "$zone"
	if $v6; then
		# The pod's flows are NAT64; the IPv4 NAT figure comes from the
		# node's own traffic, which the node policy steers the same way.
		bench_with bench "$type" "$arch" nat64
		host_pod bench-host "$srcn"
		kubectl -n e2e wait pod/bench-host --for=condition=Ready --timeout=300s >/dev/null || fail "bench-host pod did not start"
		eventually 60 "bench-host leaves through $zone" node_steered bench-host "$zone"
		bench_with bench-host "$type" "$arch" ipv4
	else
		bench_with bench "$type" "$arch" ipv4
	fi
done
jq -s . "$OUT/bench.json.tmp" >"$OUT/bench.json"
rm "$OUT/bench.json.tmp"
kubectl patch egresspool default --type=merge -p "{\"spec\":{\"gatewayNodeSelector\":{\"kubernetes.io/arch\":null}}}" >/dev/null
eventually 600 "every slot active" all_active

step "uninstall"
kubectl delete clusteregresspolicy nodes >/dev/null
kubectl delete egresspolicy -n e2e egress >/dev/null
kubectl delete egresspool default --wait=true --timeout=300s >/dev/null || fail "the pool was not deleted"
eventually 300 "every slot detached once the pool is gone" detached
helm uninstall "$release" -n "$ns" --wait --cascade foreground --timeout 300s --debug >"$work/uninstall.log" 2>&1 ||
	fail "uninstall failed: $(grep -iE 'error|fail' "$work/uninstall.log" | tail -n 20)"
for n in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
	# Both families: nft lists ip, ip6 and inet tables alike; the agent's
	# policy routing rules (priorities 1000 to 1002) and tables (from 7700)
	# are the chart's defaults, which the suite installs; eBPF programs are
	# named nj_*, listed where the node has bpftool.
	# The gateway namespace's pin stays, empty: the unprivileged agent cannot
	# unmount it, and the next install reuses it.
	ours='natterjack|nj(gw|tun|wg|d0|64|w-)|(^|[^[:alnum:]])nj0([^[:alnum:]]|$)|^100[0-2]:|table 77[0-9][0-9]([^0-9]|$)|name nj_'
	left="$(node_exec "$n" "{ nft list tables; ip -br link; ip rule; ip -6 rule; ip route show table all; ip -6 route show table all;
		command -v bpftool >/dev/null && bpftool prog show; } 2>&1 | grep -E '$ours'; true")" ||
		fail "could not list $n's kernel objects"
	[[ -z "$left" ]] || fail "$n still holds Natterjack kernel objects: $left"
done
record "uninstall: every slot detached; no kernel objects, IPv4 or IPv6, left on any node"
echo PASS
