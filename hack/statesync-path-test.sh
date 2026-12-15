#!/usr/bin/env bash
# Proves on a throwaway kind cluster that a node's path capture
# (hack/statesync-path.sh, as hack/eks-statesync.sh runs it) comes back
# whole, however much it prints. The kubelet rotates a container's log once
# it passes containerLogMaxSize (10 MiB unless set) and serves only the live
# file afterwards: a release run's capture on the node a slot came home to
# printed some 12 MB and came back as its last 1.5 MB, 25 s of 180, missing
# the window it was taken for. Here a capture prints about 16 MB over a
# minute, past the size the kubelet rotates a log at, and must come back
# from its first line to its last; beside it, the same output printed to a
# container's log, read with kubectl logs, must come back without its first
# line (this kubelet rotates, so the check above can fail). A capture first
# runs briefly as it is, to its end, and a capture pod that is gone before
# it is read leaves its state, at once, without ending the run.
#
# Usage: hack/statesync-path-test.sh [kindest/node image]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
node_image="${1:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"
# The image hack/eks-statesync.sh builds its test image on: bash, tcpdump,
# nft and conntrack.
test_image=docker.io/nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
cluster="nj-path-$$"
work="$(mktemp -d)"
cleanup() {
	kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
fail() {
	echo "FAIL: $*" >&2
	exit 1
}

kind create cluster --name "$cluster" --image "$node_image" --kubeconfig "$work/kubeconfig" --wait 180s >&2
export KUBECONFIG="$work/kubeconfig"
kubectl create namespace e2e >/dev/null

# shellcheck source=hack/statesync-path.sh
. "$root/hack/statesync-path.sh"
node="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
mkdir -p "$work/real" "$work/out"

# The capture itself, briefly, on a node with no gateway: it runs to its
# end in the pod and comes back with its counters and statistics.
path_secs=15
path_capture "$node" || fail "could not start the capture pod"
kubectl -n e2e wait --for=condition=Ready pod -l app=statesync-path --timeout=300s >/dev/null ||
	fail "the capture pod never ran"
path_fetch_nodes "$work/real"
got="$work/real/path-$node.txt"
grep -q '^-- invalid packets of port 7000, host namespace$' "$got" && grep -q 'table inet njpath' "$got" &&
	grep -q '^-- conntrack statistics, host namespace$' "$got" && ! grep -q '^-- the capture' "$got" ||
	fail "the capture did not run to its end in the pod: $(cat "$got")"
echo "the capture ran to its end: $(wc -l <"$got" | tr -d ' ') lines" >&2
kubectl -n e2e wait --for=delete pod -l app=statesync-path --timeout=120s >/dev/null ||
	fail "the capture pod was not deleted once read"

# The capture's stand-in: what tcpdump prints on a busy gateway, ~270 kB/s
# for a minute, between a first and a last line.
first="gw namespace watched from 1797365717.746288"
last="-- conntrack statistics, gateway namespace"
# shellcheck disable=SC2016 # expanded in the pod
path_script='echo "'"$first"'"
for ((i = 0; i < 60; i++)); do
	yes "gw 1797365874.754555 egress0 Out IP 10.40.0.60.29619 > 35.94.248.14.7000: UDP, length 4 $i" | head -n 3000
	sleep 1
done
echo "'"$last"'"'
path_secs=60
path_capture "$node" || fail "could not start the capture pod"
# The control: the same output in a container's log.
kubectl -n e2e apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: logged}
spec:
  restartPolicy: Never
  containers:
    - name: logged
      image: "$test_image"
      command: [bash, -c, $(jq -Rn --arg s "$path_script" '$s')]
EOF
kubectl -n e2e wait --for=condition=Ready pod -l app=statesync-path --timeout=300s >/dev/null ||
	fail "the capture pod never ran"
path_fetch_nodes "$work/out"
kubectl -n e2e wait --for=jsonpath='{.status.phase}'=Succeeded pod/logged --timeout=300s >/dev/null ||
	fail "the control pod did not finish"
kubectl -n e2e logs logged >"$work/logged.txt"
[[ "$(head -n 1 "$work/logged.txt")" != "$first" && "$(tail -n 1 "$work/logged.txt")" == "$last" ]] ||
	fail "the control's log came back whole ($(wc -c <"$work/logged.txt" | tr -d ' ') bytes): this kubelet did not rotate it, so the capture's check proves nothing"
echo "the control: kubectl logs gave $(wc -c <"$work/logged.txt" | tr -d ' ') bytes, from: $(head -n 1 "$work/logged.txt")" >&2
got="$work/out/path-$node.txt"
[[ -s "$got" ]] || fail "no capture came back"
size="$(wc -c <"$got" | tr -d ' ')"
lines="$(wc -l <"$got" | tr -d ' ')"
echo "capture: $size bytes, $lines lines; first: $(head -n 1 "$got")" >&2
[[ "$(head -n 1 "$got")" == "$first" ]] || fail "the capture came back without its first line (a rotated log?)"
[[ "$(tail -n 1 "$got")" == "$last" ]] || fail "the capture came back without its last line"
((lines == 180002)) || fail "the capture came back with $lines lines, not 180002"
((size > 10 * 1024 * 1024)) || fail "the capture printed only $size bytes: it did not pass the kubelet's rotation size"
echo "PASS: a ${size}-byte capture came back whole" >&2

# A capture pod gone before it is read: its state comes back at once, and
# the run goes on (set -e).
path_secs=600
path_capture "$node" || fail "could not start the capture pod"
kubectl -n e2e delete pod -l app=statesync-path --grace-period=0 --wait=true >/dev/null
mkdir -p "$work/gone"
start=$(date +%s)
path_fetch_nodes "$work/gone"
took=$(($(date +%s) - start))
grep -q '^-- the capture could not be read from pod ' "$work/gone/path-$node.txt" ||
	fail "a gone capture pod left: $(cat "$work/gone/path-$node.txt")"
((took < 30)) || fail "a gone capture pod was waited for ${took}s"
echo "PASS: a gone capture pod was reported in ${took}s" >&2
