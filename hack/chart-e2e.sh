#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster and proves, on a real API
# server and real nodes:
#   1. every agent is ready and both controllers run, with no RBAC denials;
#   2. RBAC grants nothing beyond what each component uses;
#   3. the admission policies hold: an agent changes only its own pod's
#      status, the controller only natterjack.io/ metadata on agent pods;
#   4. an agent recovers within one resync once a node problem is fixed;
#   5. uninstalling removes every kernel object and keeps the CRDs.
# The controller has no cloud credentials here, so its leader is not ready;
# slot assignment is covered by the envtest suite and the EKS end-to-end run.
#
# Usage: hack/chart-e2e.sh [kindest/node image]
set -euo pipefail

node_image="${1:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cluster="natterjack-e2e-$$"
ns=natterjack
release=e2e
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"

cleanup() {
	if [[ "${KEEP_CLUSTER:-}" != "1" ]]; then
		kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	kubectl -n "$ns" get pods -o wide >&2 || true
	for p in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
		printf -- '--- %s\n' "$p" >&2
		kubectl -n "$ns" logs "$p" --tail=40 >&2 || true
	done
	exit 1
}
nodes() { kind get nodes --name "$cluster"; }
sysctl_all() { for n in $(nodes); do docker exec "$n" sysctl -qw "net.ipv4.conf.all.rp_filter=$1"; done; }

step "cluster $cluster on $node_image"
cat >"$work/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
    labels:
      topology.kubernetes.io/zone: zone-a
  - role: worker
    labels:
      topology.kubernetes.io/zone: zone-b
EOF
kind create cluster --name "$cluster" --image "$node_image" --config "$work/kind.yaml" --wait 180s
# The agent refuses strict reverse-path filtering, which the Docker host
# hands down to kind nodes; EKS AMIs ship loose mode.
sysctl_all 2

step "images"
# Built into the local Docker daemon and loaded into every node by tag:
# images built locally carry no registry digest.
export KO_DOCKER_REPO=ko.local GOWORK=off VERSION=v0.0.0-e2e
platform="linux/$(docker version --format '{{.Server.Arch}}')"
for c in controller agent natterjack; do
	(cd "$root" && ko build --local --platform="$platform" --base-import-paths --tags e2e "./cmd/$c" >/dev/null)
	docker image inspect "ko.local/$c:e2e" >/dev/null || fail "ko built no ko.local/$c:e2e"
	kind load docker-image --name "$cluster" "ko.local/$c:e2e"
done

step "install"
helm install "$release" "$root/charts/natterjack" -n "$ns" --create-namespace \
	--set clusterName=e2e --set controller.aws.region=us-east-1 \
	--set controller.image.repository=ko.local/controller --set controller.image.tag=e2e \
	--set agent.image.repository=ko.local/agent --set agent.image.tag=e2e \
	--set doctor.image.repository=ko.local/natterjack --set doctor.image.tag=e2e \
	--set images.pullPolicy=Never
ds="natterjack-$release-agent"
kubectl -n "$ns" rollout status "ds/$ds" --timeout=180s || fail "agents did not become ready"
kubectl -n "$ns" wait pod -l app.kubernetes.io/component=controller --for=jsonpath='{.status.phase}'=Running --timeout=120s >/dev/null ||
	fail "controllers did not start"
holder=""
for _ in $(seq 60); do
	holder="$(kubectl -n "$ns" get lease natterjack-controller -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
	[[ -n "$holder" ]] && break
	sleep 2
done
[[ -n "$holder" ]] || fail "no controller holds the leader lease"
echo "leader: $holder"
for c in controller agent; do
	logs="$(kubectl -n "$ns" logs -l "app.kubernetes.io/component=$c" --tail=-1)"
	grep -q '"version":"v0.0.0-e2e"' <<<"$logs" ||
		fail "the $c does not log the release it runs"
done

step "no RBAC denials in any log"
sleep 20 # one agent resync and a controller pass
if kubectl -n "$ns" logs -l app.kubernetes.io/part-of=natterjack --tail=-1 --prefix | grep -iE 'forbidden|is not allowed|cannot (get|list|watch|patch|create|update) resource'; then
	fail "a component was denied an API call it makes"
fi

step "RBAC grants nothing extra"
agent_sa="system:serviceaccount:$ns:natterjack-$release-agent"
controller_sa="system:serviceaccount:$ns:natterjack-$release-controller"
# can_i subject verb resource[/subresource] [namespace]. kubectl reads
# "pods/status" as a pod named status, so the subresource is passed apart.
can_i() {
	local res="${3%%/*}" sub=""
	[[ "$3" == */* ]] && sub="${3#*/}"
	kubectl auth can-i --as="$1" "$2" "$res" ${sub:+--subresource="$sub"} ${4:+-n "$4"} >/dev/null 2>&1
}
deny() {
	if can_i "$@"; then fail "$1 may $2 $3 ${4:-cluster-wide}"; fi
}
allow() {
	can_i "$@" || fail "$1 may not $2 $3 ${4:-cluster-wide}"
}
allow "$agent_sa" patch pods/status "$ns"
allow "$agent_sa" list pods
deny "$agent_sa" patch pods "$ns"
deny "$agent_sa" patch pods/status default
deny "$agent_sa" create pods "$ns"
deny "$agent_sa" get secrets "$ns"
deny "$agent_sa" get secrets
deny "$agent_sa" get configmaps "$ns"
deny "$agent_sa" create pods/exec "$ns"
deny "$agent_sa" patch nodes
deny "$agent_sa" patch egresspools.natterjack.io
deny "$agent_sa" update daemonsets.apps "$ns"
allow "$agent_sa" watch daemonsets.apps "$ns"
deny "$agent_sa" watch daemonsets.apps
allow "$controller_sa" patch pods "$ns"
allow "$controller_sa" create pods/eviction "$ns"
deny "$controller_sa" create pods/eviction default
allow "$controller_sa" patch egresspools.natterjack.io/status
deny "$controller_sa" patch pods default
deny "$controller_sa" delete pods "$ns"
deny "$controller_sa" create pods "$ns"
deny "$controller_sa" patch pods/status "$ns"
deny "$controller_sa" get secrets "$ns"
deny "$controller_sa" get secrets
deny "$controller_sa" patch nodes
deny "$controller_sa" create pods/exec "$ns"
# A Gateway Load Balancer pool's finalizer and annotation: RBAC allows the
# patch, and an admission policy confines it to natterjack.io/ metadata.
allow "$controller_sa" patch egresspools.natterjack.io
echo "ok"

step "admission policies"
mapfile -t agents < <(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[[ ${#agents[@]} -ge 2 ]] || fail "expected an agent on every node, got ${#agents[@]}"
mapfile -t controllers < <(kubectl -n "$ns" get pods -l app.kubernetes.io/component=controller -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
# Tokens bound to a pod carry its name, exactly as the running pods' do.
agent_token="$(kubectl -n "$ns" create token "natterjack-$release-agent" --bound-object-kind Pod --bound-object-name "${agents[0]}" --duration 10m)"
controller_token="$(kubectl -n "$ns" create token "natterjack-$release-controller" --bound-object-kind Pod --bound-object-name "${controllers[0]}" --duration 10m)"
# A kubeconfig holding only the token: kind's admin client certificate must
# not ride along, or the API server would authenticate the request as admin.
server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$work/ca.crt"
as() { # token, kubectl args...
	local token="$1"
	shift
	KUBECONFIG=/dev/null kubectl --server="$server" --certificate-authority="$work/ca.crt" --token="$token" "$@"
}
whoami="$(as "$agent_token" auth whoami -o jsonpath='{.status.userInfo.username}')"
[[ "$whoami" == "$agent_sa" ]] || fail "the agent token authenticates as $whoami"
# kubectl patch reads the object first, and the agent may only patch pod
# status, so the patch goes to the API directly, as the agent sends it.
patch_status() { # token, pod; prints the response, fails unless 2xx
	local code
	code="$(curl -sS --cacert "$work/ca.crt" -H "Authorization: Bearer $1" \
		-H 'Content-Type: application/strategic-merge-patch+json' -X PATCH \
		--data '{"status":{"conditions":[{"type":"natterjack.io/e2e","status":"True","reason":"Test","message":"admission test"}]}}' \
		-o "$work/patch.out" -w '%{http_code}' "$server/api/v1/namespaces/$ns/pods/$2/status")"
	cat "$work/patch.out"
	[[ "$code" == 2* ]]
}
patch_status "$agent_token" "${agents[0]}" >/dev/null ||
	fail "an agent may not change its own pod's status: $(cat "$work/patch.out")"
if out="$(patch_status "$agent_token" "${agents[1]}")"; then
	fail "an agent changed another agent's status"
fi
grep -q "only change its own pod" <<<"$out" || fail "denied for the wrong reason: $out"

as "$controller_token" -n "$ns" label pod "${agents[0]}" natterjack.io/e2e=yes >/dev/null ||
	fail "the controller may not label an agent pod natterjack.io/"
as "$controller_token" -n "$ns" label pod "${agents[0]}" natterjack.io/e2e- >/dev/null
if out="$(as "$controller_token" -n "$ns" label pod "${agents[0]}" example.com/e2e=yes 2>&1)"; then
	fail "the controller set a label outside natterjack.io/"
fi
grep -q "natterjack.io/ labels and annotations" <<<"$out" || fail "denied for the wrong reason: $out"
if out="$(as "$controller_token" -n "$ns" label pod "${agents[0]}" app.kubernetes.io/component=other --overwrite 2>&1)"; then
	fail "the controller relabelled an agent pod"
fi
if out="$(as "$controller_token" -n "$ns" label pod "${controllers[0]}" natterjack.io/e2e=yes 2>&1)"; then
	fail "the controller labelled a pod that is not an agent"
fi
grep -q "only change agent pods" <<<"$out" || fail "denied for the wrong reason: $out"
# The controller may change a pool's natterjack.io/ annotations and
# finalizers, and nothing else of it.
kubectl apply -f - >/dev/null <<'POOL'
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: admission
spec: {}
POOL
as "$controller_token" annotate egresspool admission natterjack.io/e2e=yes >/dev/null ||
	fail "the controller may not annotate a pool natterjack.io/"
as "$controller_token" patch egresspool admission --type=merge -p '{"metadata":{"finalizers":["natterjack.io/e2e"]}}' >/dev/null ||
	fail "the controller may not add a natterjack.io/ finalizer to a pool"
as "$controller_token" patch egresspool admission --type=json -p '[{"op":"remove","path":"/metadata/finalizers"}]' >/dev/null ||
	fail "the controller may not remove its natterjack.io/ finalizer from a pool"
if out="$(as "$controller_token" annotate egresspool admission example.com/e2e=yes 2>&1)"; then
	fail "the controller set a pool annotation outside natterjack.io/"
fi
grep -q "natterjack.io/ annotations and finalizers" <<<"$out" || fail "denied for the wrong reason: $out"
if out="$(as "$controller_token" patch egresspool admission --type=merge -p '{"metadata":{"finalizers":["example.com/e2e"]}}' 2>&1)"; then
	fail "the controller added a finalizer outside natterjack.io/"
fi
grep -q "natterjack.io/ annotations and finalizers" <<<"$out" || fail "denied for the wrong reason: $out"
if out="$(as "$controller_token" patch egresspool admission --type=merge -p '{"spec":{"drainSeconds":5}}' 2>&1)"; then
	fail "the controller changed a pool's spec"
fi
grep -q "may not change a pool's spec" <<<"$out" || fail "denied for the wrong reason: $out"
if out="$(as "$controller_token" label egresspool admission natterjack.io/e2e=yes 2>&1)"; then
	fail "the controller labelled a pool"
fi
grep -q "may not change a pool's spec or labels" <<<"$out" || fail "denied for the wrong reason: $out"
kubectl delete egresspool admission --wait=true --timeout=60s >/dev/null
# Evictions are dry runs: admission decides, nothing is evicted.
evict() { # token, pod; prints the response, fails unless 2xx
	local code
	code="$(curl -sS --cacert "$work/ca.crt" -H "Authorization: Bearer $1" \
		-H 'Content-Type: application/json' -X POST \
		--data "{\"apiVersion\":\"policy/v1\",\"kind\":\"Eviction\",\"metadata\":{\"name\":\"$2\",\"namespace\":\"$ns\"}}" \
		-o "$work/evict.out" -w '%{http_code}' "$server/api/v1/namespaces/$ns/pods/$2/eviction?dryRun=All")"
	cat "$work/evict.out"
	[[ "$code" == 2* ]]
}
# Admission allowing it is what counts here: with no cloud the replicas are
# not ready, so the PodDisruptionBudget, checked after admission, may refuse.
if ! evict "$controller_token" "${controllers[0]}" >/dev/null && ! grep -q '"reason": *"DisruptionBudget"' "$work/evict.out"; then
	fail "the controller may not evict its own replica: $(cat "$work/evict.out")"
fi
if out="$(evict "$controller_token" "${agents[0]}")"; then
	fail "the controller evicted an agent pod"
fi
grep -q "only evict its own replicas" <<<"$out" || fail "denied for the wrong reason: $out"
echo "ok"

step "an agent recovers within one resync once its node is fixed"
victim="$(kubectl -n "$ns" get pod "${agents[0]}" -o jsonpath='{.spec.nodeName}')"
docker exec "$victim" sysctl -qw net.ipv4.conf.all.rp_filter=1
kubectl -n "$ns" delete pod "${agents[0]}" --wait=true >/dev/null
sleep 5
fresh="$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent --field-selector "spec.nodeName=$victim" -o jsonpath='{.items[0].metadata.name}')"
# Long enough for an uncapped backoff to grow far past the resync.
sleep 150
[[ "$(kubectl -n "$ns" get pod "$fresh" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" == "False" ]] ||
	fail "the agent was ready with strict reverse-path filtering"
docker exec "$victim" sysctl -qw net.ipv4.conf.all.rp_filter=2
fixed="$(date +%s)"
kubectl -n "$ns" wait pod "$fresh" --for=condition=Ready --timeout=60s >/dev/null || fail "the agent did not recover within a minute"
echo "ready $(($(date +%s) - fixed))s after the fix"

step "helm test runs the doctor, which names the cloud identity at fault"
# kind has no cloud, so the controller cannot read slots: the doctor must
# say NO-GO and name the identity a trust policy has to allow.
kubectl apply -f - >/dev/null <<'POOL'
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: e2e
spec: {}
POOL
kubectl wait egresspool e2e --for=jsonpath='{.status.conditions[?(@.type=="CloudAccess")].status}'=False --timeout=120s >/dev/null ||
	fail "the pool does not report the failed cloud read"
if out="$(helm test "$release" -n "$ns" --logs --timeout 180s 2>&1)"; then
	fail "helm test passed with no cloud reachable: $out"
fi
echo "$out"
expect() { grep -qE "$1" <<<"$out" || fail "the doctor did not report: $1"; }
expect '^\[ok\] +kubernetes +Kubernetes v1\.'
expect '^\[ok\] +install +release e2e in namespace natterjack$'
expect '^\[ok\] +controller leader +natterjack-e2e-controller-'
expect '^\[ok\] +agents +data path applied on all [0-9]+ nodes$'
expect '^\[ok\] +admission +controller policy '
expect '^\[ok\] +admission +controller policy .*-controller-pools enforced'
expect '^\[ok\] +admission +agent policy '
expect '^\[FAIL\] +pool e2e +the controller cannot read the cloud: .*system:serviceaccount:natterjack:natterjack-e2e-controller'
expect '^NO-GO: '
if grep -iE 'forbidden|cannot (list|get)' <<<"$out"; then
	fail "the doctor was denied a read it needs"
fi
for kind in serviceaccount role rolebinding; do
	kubectl -n "$ns" get "$kind" "natterjack-$release-doctor" >/dev/null 2>&1 && fail "the doctor's $kind outlived the test"
done
for kind in clusterrole clusterrolebinding; do
	kubectl get "$kind" "natterjack-$release-doctor" >/dev/null 2>&1 && fail "the doctor's $kind outlived the test"
done
# The test pod stays for its logs, as the docs say; removing it is the
# documented step before uninstalling.
grep -q . <<<"$(kubectl -n "$ns" get pod -l app.kubernetes.io/component=doctor -o name)" || fail "the doctor pod was not kept for its logs"
kubectl -n "$ns" delete pod -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=doctor" --wait=true --timeout=60s >/dev/null
kubectl delete egresspool e2e --wait=true --timeout=60s >/dev/null
echo "ok"

step "uninstall removes the data path and keeps the CRDs"
for n in $(nodes); do
	docker exec "$n" ip link show nj0 >/dev/null 2>&1 || fail "no tunnel link on $n before uninstall"
done
# The pods are gone once the uninstall finishes, so their last words are
# kept from now on.
for p in $(kubectl -n "$ns" get pods -l app.kubernetes.io/component=agent -o name); do
	kubectl -n "$ns" logs -f "$p" >"$work/${p#pod/}.log" 2>&1 &
done
helm uninstall "$release" -n "$ns" --wait --cascade foreground --timeout 120s
# Helm waits for the objects it deleted, not for the pods the garbage
# collector removes after them; an agent pod is still running its cleanup.
for _ in $(seq 60); do
	[[ -z "$(kubectl -n "$ns" get pods -l "app.kubernetes.io/instance=$release" -o name)" ]] && break
	sleep 2
done
left() {
	for f in "$work"/*.log; do
		printf -- '--- %s\n' "$(basename "$f" .log)" >&2
		tail -n 20 "$f" >&2
	done
	fail "$@"
}
for n in $(nodes); do
	for _ in $(seq 30); do
		docker exec "$n" ip link show nj0 >/dev/null 2>&1 || break
		sleep 2
	done
	if docker exec "$n" ip link show nj0 >/dev/null 2>&1; then left "tunnel link left on $n"; fi
	if docker exec "$n" nft list table ip natterjack >/dev/null 2>&1; then left "nftables table left on $n"; fi
done
for crd in egresspools egresspolicies clusteregresspolicies; do
	kubectl get crd "$crd.natterjack.io" >/dev/null || fail "CRD $crd was removed"
done
leftover="$(kubectl get pods,serviceaccounts,roles,rolebindings -n "$ns" -l "app.kubernetes.io/instance=$release" -o name)$(
	kubectl get clusterroles,clusterrolebindings,validatingadmissionpolicies,validatingadmissionpolicybindings -l "app.kubernetes.io/instance=$release" -o name)"
[[ -z "$leftover" ]] || fail "uninstall left: $leftover"
echo "ok"

printf '\nPASS\n'
