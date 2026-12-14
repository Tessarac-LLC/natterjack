#!/usr/bin/env bash
# Static checks on the chart: helm lint, every rendering valid against the
# Kubernetes schemas, and every bad input refused with a clear message.
set -euo pipefail

chart="$(cd "$(dirname "$0")/.." && pwd)/charts/natterjack"
kube_version="${KUBE_VERSION:-1.34.0}"
required=(--set clusterName=lint --set controller.aws.region=us-east-1)

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

echo "== helm lint"
helm lint --strict "$chart" "${required[@]}"

echo "== renderings validate against Kubernetes $kube_version"
renders=(
	""
	"--set agent.enabled=false"
	"--set controller.enabled=false"
	"--set crds.install=false"
	"--set crds.keep=false"
	"--set namespace.create=true"
	"--set controller.replicas=1"
	"--set agent.excludedCIDRs={203.0.113.0/24,198.51.100.0/24,64:ff9b::cb00:7100/120}"
	"--set agent.tunnelMTU=8965"
	"--set agent.conntrack.udpTimeout=45s"
	"--set agent.stateSyncWait=90s"
	"--set agent.steeredTakeoverWait=2m"
	"--set agent.steeredGhostMax=8 --set agent.steeredGhostMaxAge=2h"
	"--set controller.image.digest=sha256:$(printf '0%.0s' {1..64})"
	"--set images.pullSecrets={regcred}"
	"--set doctor.enabled=false"
	"--set doctor.image.digest=sha256:$(printf '0%.0s' {1..64})"
	"--set controller.serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/natterjack"
)
for extra in "${renders[@]}"; do
	# shellcheck disable=SC2086 # each entry is a list of flags
	helm template lint "$chart" -n natterjack "${required[@]}" $extra |
		kubeconform -strict -summary -kubernetes-version "$kube_version" -skip CustomResourceDefinition ||
		fail "rendering with '$extra' is not valid"
done
# A namespace of digits alone stays a string in every object.
helm template lint "$chart" -n 12345 "${required[@]}" |
	kubeconform -strict -summary -kubernetes-version "$kube_version" -skip CustomResourceDefinition ||
	fail "rendering into a namespace of digits is not valid"

echo "== bad input is refused"
refuse() { # message, flags...
	local want="$1" out
	shift
	if out="$(helm template lint "$chart" "$@" 2>&1)"; then
		fail "rendered with: $*"
	fi
	grep -qF "$want" <<<"$out" || fail "refused '$*' without saying '$want': $out"
}
refuse "clusterName is required" --set controller.aws.region=us-east-1
refuse "controller.aws.region is required" --set clusterName=lint
refuse "enable the controller, the agent or both" "${required[@]}" --set controller.enabled=false --set agent.enabled=false
refuse "/agent/markMask" "${required[@]}" --set agent.markMask=ff
refuse "/agent/gatewayLink" "${required[@]}" --set agent.gatewayLink=10.0.0.0/30
refuse "/agent/excludedCIDRs/0" "${required[@]}" --set "agent.excludedCIDRs={2001:db8::}"
refuse "/agent/excludedCIDRs/0" "${required[@]}" --set "agent.excludedCIDRs={10.0.0.0}"
refuse "/agent/tunnelMTU" "${required[@]}" --set agent.tunnelMTU=1000
refuse "/agent/nat64/nodePrefix" "${required[@]}" --set "agent.nat64.nodePrefix=fd00::/64"
refuse "/agent/nat64/translatorIPv4" "${required[@]}" --set agent.nat64.translatorIPv4=fd00::2
refuse "/agent/conntrack/udpTimeout" "${required[@]}" --set agent.conntrack.udpTimeout=30
refuse "/agent/rulePriority" "${required[@]}" --set agent.rulePriority=40000
# A gateway coming home never waits for ever for its stand-in's resync.
refuse "/agent/stateSyncWait" "${required[@]}" --set agent.stateSyncWait=0
refuse "/agent/stateSyncWait" "${required[@]}" --set agent.stateSyncWait=0s
refuse "/agent/stateSyncWait" "${required[@]}" --set agent.stateSyncWait=0m0.0s
# Nor do a lost gateway's steered connections wait for ever for a taker.
refuse "/agent/steeredTakeoverWait" "${required[@]}" --set agent.steeredTakeoverWait=0
refuse "/agent/steeredTakeoverWait" "${required[@]}" --set agent.steeredTakeoverWait=10
refuse "/agent/steeredGhostMax" "${required[@]}" --set agent.steeredGhostMax=0
refuse "/agent/steeredGhostMaxAge" "${required[@]}" --set agent.steeredGhostMaxAge=0s
refuse "/agent/selfTest/url" "${required[@]}" --set agent.selfTest.url=http://checkip.example
refuse "/agent/resync" "${required[@]}" --set agent.resync=30
refuse "/agent/steering" "${required[@]}" --set agent.steering=bpf
refuse "agent.wireguardPort must differ from agent.tunnelPort" "${required[@]}" --set agent.wireguardPort=6081
refuse "agent.nextTunnelPort must differ from agent.tunnelPort" "${required[@]}" --set agent.nextTunnelPort=6081
refuse "controller.leaderElection needs leaseDuration > renewDeadline > retryPeriod" "${required[@]}" --set controller.leaderElection.renewDeadline=6s
refuse "agent.nextTunnelPort must differ from agent.tunnelPort" "${required[@]}" --set agent.nextTunnelPort=6086
refuse "agent.sendNextTunnelPort needs agent.nextTunnelPort or agent.nextWireguardPort" "${required[@]}" --set agent.nextTunnelPort=0 --set agent.nextWireguardPort=0 --set agent.sendNextTunnelPort=true
refuse "agent.nextWireguardPort must differ from" "${required[@]}" --set agent.nextWireguardPort=51871
refuse "agent.nextWireguardPort must differ from" "${required[@]}" --set agent.nextWireguardPort=6181
refuse "agent.nextWireguardPort must differ from" "${required[@]}" --set agent.nextWireguardPort=6086
refuse "/agent/nextWireguardPort" "${required[@]}" --set agent.nextWireguardPort=70000
# Sending to the next tunnel port reaches the agent, off unless asked for.
grep -q -- '--send-next-tunnel-port=false' <<<"$(helm template lint "$chart" -n natterjack "${required[@]}")" ||
	fail "the agent is not told --send-next-tunnel-port=false by default"
grep -q -- '--send-next-tunnel-port=true' <<<"$(helm template lint "$chart" -n natterjack "${required[@]}" --set agent.sendNextTunnelPort=true)" ||
	fail "agent.sendNextTunnelPort=true does not reach the agent"
# The next WireGuard port reaches the agent, and 0 turns it off.
grep -q -- '--next-wireguard-port=51881' <<<"$(helm template lint "$chart" -n natterjack "${required[@]}")" ||
	fail "the agent is not told --next-wireguard-port=51881 by default"
grep -q -- '--next-wireguard-port=0' <<<"$(helm template lint "$chart" -n natterjack "${required[@]}" --set agent.nextWireguardPort=0)" ||
	fail "agent.nextWireguardPort=0 does not reach the agent"
refuse "/controller/image/digest" "${required[@]}" --set controller.image.digest=latest
refuse "/doctor/timeout" "${required[@]}" --set doctor.timeout=60
refuse "/doctor/image/digest" "${required[@]}" --set doctor.image.digest=latest
refuse "/controller/aws/region" --set clusterName=lint --set controller.aws.region=USEAST1
refuse "additional properties 'typo' not allowed" "${required[@]}" --set agent.typo=1

echo "== the agent selector the binaries use matches the agent pods"
rendered="$(helm template lint "$chart" -n natterjack "${required[@]}")"
selector="$(grep -m1 -oE -- '--agent-selector=[^"]+' <<<"$rendered" | cut -d= -f2-)"
for pair in ${selector//,/ }; do
	# A label value may be quoted, as the release name is so that one of
	# digits alone stays a string.
	grep -qE "^\s+${pair%%=*}: \"?${pair#*=}\"?$" <<<"$rendered" || fail "selector term $pair matches no label"
done
# The controller, the agent and the agent's init container all carry it.
[[ "$(grep -oE -- '--agent-selector=[^"]+' <<<"$rendered" | sort -u | wc -l | tr -d ' ')" == 1 ]] || fail "controller and agent use different selectors"
[[ "$(grep -c -- "--agent-selector=$selector" <<<"$rendered")" -ge 2 ]] || fail "the controller or the agent has no agent selector"

echo "== the admission policies hold on an API server, for short and long release names"
# The longest names cut the controller's pod names: Kubernetes keeps 58
# characters of a generated name's prefix. Renderings go to the ignored bin
# directory, overwritten each run. KUBEBUILDER_ASSETS comes from make
# chart-lint.
repo="$(cd "$chart/../.." && pwd)"
rendered_dir="$repo/bin/rendered"
mkdir -p "$rendered_dir"
# Prefixes (<fullname>-controller-) of 22 to 28 characters, 50 (a cut name
# can be 63 characters, of the hash cut short), and 59 to 62 (the prefix
# itself is cut), with and without dots.
for rel in natterjack e2e a.b 12345 egress-gateway-us-east-2-ab prod-egress-us-east-2-abcdefghijklmn production-egress-gateway-us-east-2-aaaaaa production.egress-gateway.us-east-2.aaaaaa; do
	helm template "$rel" "$chart" -n natterjack "${required[@]}" >"$rendered_dir/$rel.yaml"
done
(cd "$repo" && NATTERJACK_RENDERED="$rendered_dir" GOWORK=off go test -count=1 ./test/admission/) ||
	fail "an admission policy does not hold"

echo "== the values reference is current"
(cd "$chart/../.." && helm-docs --chart-search-root charts --template-files README.md.gotmpl >/dev/null)
git -C "$chart" diff --exit-code -- README.md || fail "charts/natterjack/README.md is stale: run 'make chart-docs' and commit"
(cd "$chart/../.." && helm-docs --chart-search-root charts --template-files "$PWD/site/helm-values.md.gotmpl" \
  --output-file ../../site/content/docs/reference/helm-values/_index.md >/dev/null)
git -C "$chart/../.." diff --exit-code -- site/content/docs/reference/helm-values/_index.md ||
  fail "site/content/docs/reference/helm-values/_index.md is stale: run 'make chart-docs' and commit"

echo "PASS"
