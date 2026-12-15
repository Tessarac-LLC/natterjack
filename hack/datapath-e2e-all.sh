#!/usr/bin/env bash
# Runs hack/datapath-e2e.sh on kindnet in all six of its route-mode and
# state-sync combinations (Direct, GatewayLoadBalancer and NAT64, each with
# STATE_SYNC false and true), at most PARALLEL at once, and prints a table of
# the results. Every run gets a cluster of its own (datapath-e2e.sh names it
# after its process ID) and a log of its own under LOG_DIR.
#
# Before starting it
#   - deletes the kind clusters an earlier run of this script left behind,
#     and only those: each run's process ID is written to STATE_DIR while it
#     runs, and a cluster named for a run that is gone is removed with its
#     fake cloud;
#   - removes this project's own e2e images (ko.local/controller, agent and
#     natterjack) last tagged more than a day ago; an image a container still
#     uses stays;
#   - then fails if Docker's disk has less than MIN_FREE_GB free (default: 6
#     GB for each run at once), saying how much it has.
# A run's own cleanup removes its cluster; on an interrupt this script
# removes the clusters of the runs it started.
#
# Usage: [PARALLEL=3] [LOG_DIR=dir] [MIN_FREE_GB=n] [STREAM_SECONDS=n] [KIND_NODE_IMAGE=image] [DATAPATH_E2E=script] \
#   hack/datapath-e2e-all.sh
# or `make datapath-e2e-all`. With Docker Desktop and an empty DOCKER_CONFIG
# (to keep a credential helper from prompting for the base images), set
# DOCKER_HOST=unix://$HOME/.docker/run/docker.sock too.
set -euo pipefail
((BASH_VERSINFO[0] > 5 || BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1)) || {
	echo "hack/datapath-e2e-all.sh needs bash 5.1 or later (wait -n -p); macOS: brew install bash" >&2
	exit 1
}

root="$(cd "$(dirname "$0")/.." && pwd)"
parallel="${PARALLEL:-3}"
[[ "$parallel" =~ ^[1-9][0-9]*$ ]] || {
	echo "PARALLEL must be a whole number from 1, not '$parallel'" >&2
	exit 2
}
min_free_gb="${MIN_FREE_GB:-$((6 * parallel))}"
[[ "$min_free_gb" =~ ^[0-9]+$ ]] || {
	echo "MIN_FREE_GB must be a whole number, not '$min_free_gb'" >&2
	exit 2
}
log_dir="${LOG_DIR:-${TMPDIR:-/tmp}/natterjack-datapath-e2e-$(date +%Y%m%d-%H%M%S)}"
state_dir="${STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/natterjack/datapath-e2e}"
node_image="${KIND_NODE_IMAGE:-}"
# What runs each combination: DATAPATH_E2E stands in for it to check the
# scheduling without clusters.
run_script="${DATAPATH_E2E:-$root/hack/datapath-e2e.sh}"
# The image datapath-e2e.sh runs its fake cloud in: present once it has run.
alpine=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
mkdir -p "$log_dir" "$state_dir"

# name ROUTE_MODE IPFAMILY STATE_SYNC, longest first: state sync runs hold
# their flows through a gateway's death and its slot's return.
runs=(
	"direct-sync direct ipv4 true"
	"gwlb-sync gatewayLoadBalancer ipv4 true"
	"nat64-sync direct ipv6 true"
	"direct direct ipv4 false"
	"gwlb gatewayLoadBalancer ipv4 false"
	"nat64 direct ipv6 false"
)

# clusters_of PID: the kind clusters datapath-e2e.sh made as process PID.
clusters_of() { kind get clusters 2>/dev/null | grep -E "^nj-dp-.*-$1\$" || true; }
remove_clusters_of() {
	local c
	for c in $(clusters_of "$1"); do
		echo "removing kind cluster $c"
		kind delete cluster --name "$c" >/dev/null 2>&1 || true
		docker rm -f "$c-cloud" >/dev/null 2>&1 || true
	done
}

echo "== leftovers"
for f in "$state_dir"/*.pid; do
	[[ -e "$f" ]] || continue
	pid="$(basename "$f" .pid)"
	if kill -0 "$pid" 2>/dev/null && [[ "$(ps -o command= -p "$pid" 2>/dev/null)" == *datapath-e2e.sh* ]]; then
		continue # still running, from another invocation
	fi
	remove_clusters_of "$pid"
	rm -f "$f"
done
cutoff=$(($(date +%s) - 86400))
while read -r ref; do
	[[ -n "$ref" ]] || continue
	tagged="$(docker image inspect -f '{{.Metadata.LastTagTime}}' "$ref" 2>/dev/null | cut -c1-19)"
	# LastTagTime, not Created: ko stamps every image with its base's date.
	when="$(date -u -j -f '%Y-%m-%d %H:%M:%S' "$tagged" +%s 2>/dev/null || date -u -d "$tagged" +%s 2>/dev/null || echo "")"
	if [[ -z "$when" ]] || ((when >= cutoff)); then continue; fi
	if docker rmi "$ref" >/dev/null 2>&1; then echo "removed $ref (last tagged $tagged UTC)"; fi
done < <(docker images --format '{{.Repository}}:{{.Tag}}' \
	--filter reference=ko.local/controller --filter reference=ko.local/agent --filter reference=ko.local/natterjack 2>/dev/null)

echo "== Docker's disk"
free_kb="$(docker run --rm "$alpine" df -Pk / | awk 'NR == 2 {print $4}')" ||
	{ echo "could not read Docker's free disk space" >&2; exit 1; }
free_gb=$((free_kb / 1024 / 1024))
if ((free_gb < min_free_gb)); then
	echo "Docker has ${free_gb} GB free; $parallel runs at once need ${min_free_gb} GB (MIN_FREE_GB). Free some (docker system df) first." >&2
	exit 1
fi
echo "${free_gb} GB free (need ${min_free_gb})"

started=$(date +%s)
declare -A pid_of=() start_of=() status_of=() took_of=()
running=()
cleanup() {
	local p
	for p in "${running[@]}"; do
		kill "$p" 2>/dev/null || true
	done
	for p in "${running[@]}"; do
		wait "$p" 2>/dev/null || true
		remove_clusters_of "$p"
		rm -f "$state_dir/$p.pid"
	done
}
trap 'cleanup; exit 130' INT TERM

# reap: waits for one running run to end and records it.
reap() {
	local done_pid rc=0 name keep=() p
	wait -n -p done_pid "${running[@]}" || rc=$?
	for name in "${!pid_of[@]}"; do
		[[ "${pid_of[$name]}" == "$done_pid" ]] || continue
		took_of[$name]=$(($(date +%s) - start_of[$name]))
		if ((rc == 0)); then status_of[$name]=PASS; else status_of[$name]="FAIL ($rc)"; fi
		echo "$(date +%T) $name: ${status_of[$name]} after $((took_of[$name] / 60))m$((took_of[$name] % 60))s"
	done
	remove_clusters_of "$done_pid"
	rm -f "$state_dir/$done_pid.pid"
	for p in "${running[@]}"; do [[ "$p" == "$done_pid" ]] || keep+=("$p"); done
	running=("${keep[@]}")
}

echo "== runs ($parallel at once), logs in $log_dir"
for r in "${runs[@]}"; do
	read -r name mode family sync <<<"$r"
	while ((${#running[@]} >= parallel)); do reap; done
	ROUTE_MODE="$mode" IPFAMILY="$family" STATE_SYNC="$sync" MESH="" TUNNEL=geneve \
		"$run_script" kindnet ${node_image:+"$node_image"} >"$log_dir/$name.log" 2>&1 &
	pid_of[$name]=$!
	start_of[$name]=$(date +%s)
	: >"$state_dir/$!.pid"
	running+=("$!")
	echo "$(date +%T) $name: started (pid $!, log $name.log)"
done
while ((${#running[@]} > 0)); do reap; done
trap - INT TERM

total=$(($(date +%s) - started))
serial=0
failed=0
echo
printf '%-12s %-20s %-5s %-6s %-10s %s\n' run "route mode" ipv6 sync result time
for r in "${runs[@]}"; do
	read -r name mode family sync <<<"$r"
	serial=$((serial + took_of[$name]))
	[[ "${status_of[$name]}" == PASS ]] || failed=$((failed + 1))
	printf '%-12s %-20s %-5s %-6s %-10s %dm%02ds\n' "$name" "$mode" "$([[ "$family" == ipv6 ]] && echo yes || echo no)" "$sync" "${status_of[$name]}" $((took_of[$name] / 60)) $((took_of[$name] % 60))
done
echo
echo "wall time $((total / 60))m$((total % 60))s for runs that took $((serial / 60))m$((serial % 60))s in all; logs in $log_dir"
((failed == 0)) || {
	echo "$failed of ${#runs[@]} runs failed" >&2
	exit 1
}
