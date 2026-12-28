#!/usr/bin/env bash
# Runs the data path tests that change a kernel, each in throwaway
# privileged containers so the machine running them is left alone.
#   1. One node: a gateway serving its own pods and itself, over IPv4 and
#      NAT64, and the NAT64 translator alone with its performance against
#      IPv4 NAT.
#      The TCP connections a flush ends are reset at their next packet,
#      over IPv4 and NAT64, and nothing else is.
#   2. The eBPF fast path, with a CNI that bypasses netfilter emulated.
#   3. A Gateway Load Balancer in front of the gateway: a fake one, in its own
#      namespace, wraps a client's IPv4 and NAT64 flows in GENEVE with AWS's
#      options and takes back only replies AWS would accept; and the
#      programs alone on crafted packets.
#   4. Three containers on one network: a gateway node, a source node that
#      steers IPv4 and NAT64 flows through the tunnel (GENEVE, then
#      WireGuard), and an outsider that tries to.
#   5. Connection-state sync: one gateway streams its NATed flows to another
#      over mutual TLS, dies, and the other takes its flows over; and the
#      cost of committing 10,000 flows; and the re-port of a connection
#      whose SYN goes unanswered, through a server that loses one tuple.
set -euo pipefail

image="alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
net="natterjack-test-$$"
subnet="172.30.$((RANDOM % 200 + 20)).0/24"
prefix="${subnet%.0/24}"
gateway="${prefix}.10" source="${prefix}.11" outsider="${prefix}.12"

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
	docker rm -f "$net-gateway" "$net-source" "$net-outsider" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

(cd "$root" && GOWORK=off GOOS=linux CGO_ENABLED=0 go test -c -o "$work/dataplane.test" ./internal/agent/dataplane/)
(cd "$root" && GOWORK=off GOOS=linux CGO_ENABLED=0 go test -c -o "$work/statesync.test" ./internal/agent/statesync/)

run() { # name, ip, env..., -- test args; TEST picks the test binary
	local name="$1" ip="$2"
	shift 2
	local envs=()
	while [[ "$1" != "--" ]]; do envs+=(-e "$1"); shift; done
	shift
	docker run --name "$name" --privileged --network "$net" ${ip:+--ip "$ip"} \
		-v "$work:/t" -e NATTERJACK_PRIVILEGED_TESTS=1 "${envs[@]}" "$image" \
		sh -c 'apk add -q --no-progress nftables iproute2 ethtool >/dev/null && exec "/t/$0.test" -test.v -test.count=1 "$@"' "${TEST:-dataplane}" "$@"
}

docker network create --subnet "$subnet" "$net" >/dev/null

echo "--- one node"
run "$net-gateway" "" -- -test.run 'TestSingleNodeGateway|TestApplyKeepsTables|TestTableRefresh|TestApplyTablesFallback|TestSlotGuardDropsTrafficForSlots|TestGatewayTranslatesToItsEgressAddress|TestGatewayFlowsRewrittenElsewhereAreFlushed|TestPreparedGatewayNamespace|TestStaleFlowsAreFlushed|TestFollowedMarks|TestFailedFlushIsRetried|TestMarkUse|TestMarkUseJumps|TestOwnRulesStayInTheMask|TestMarkConflicts|TestRulesAhead|TestFlushedConnectionsAreReset$|TestConnectionsOfAReplacedGatewayAreReset|TestConnectionThatConntrackLostIsNotReset|TestFlushedConnectionsAtScale|TestResetRecordsMemory|TestResetRecordsFillAPartlyFullSet|TestResetTupleKey|TestRecordingFilter|TestOwnFlowsThroughAnotherGatewayWhileServing'
docker rm "$net-gateway" >/dev/null

echo "--- NAT64"
run "$net-gateway" "" -- -test.run 'TestSingleNodeNAT64|TestApplyKeepsTablesNAT64|TestNAT64Translator|TestTranslatorEdges|TestNAT64Performance|TestGatewayConntrackTimeouts|TestFlushedConnectionsAreResetNAT64|TestAgentRestartResetsNothing'
docker rm "$net-gateway" >/dev/null

echo "--- Gateway Load Balancer"
run "$net-gateway" "" -- -test.run 'TestGWLBPrograms|TestGatewayLoadBalancer|TestHealth|TestSavedMTU'
docker rm "$net-gateway" >/dev/null

echo "--- eBPF fast path"
run "$net-gateway" "" -- -test.run 'TestSteerPrograms|TestEBPFFastPath|TestEBPFFastPathNAT64|TestRemoveEBPFReadOnly|TestFlushedConnectionsAreResetEBPF'
docker rm "$net-gateway" >/dev/null

echo "--- state sync"
TEST=statesync run "$net-gateway" "" -- -test.run 'TestTakeover|TestCommitUnknownEgress|TestForgedRecordsOpenNoPinhole|TestResyncSnapshotIsFresh|TestCommitSettlesExistingEntries|TestCreateICMPQueries|TestNAT64LegKeepsItsPort|TestNAT64CollisionKeepsOwnFlow|TestSourceResyncsOnGain|TestSynRetry' -test.bench Commit10k -test.benchtime 20x
docker rm "$net-gateway" >/dev/null

status=0
# GeneveNextPort: the second stage of the move off 6081: each node sends to
# the next tunnel port its peer published, and nothing reaches the first.
# GeneveNextPortSource: only the source has it on, so each side receives on
# the port the other chose. WireGuardNextPort: the source sends WireGuard to
# the next port its gateway published.
for tunnel in Geneve WireGuard GeneveNextPort GeneveNextPortSource WireGuardNextPort; do
	echo "--- tunnel: $tunnel"
	mkdir "$work/signals-$tunnel"
	common=(NATTERJACK_TUNNEL_DIR="/t/signals-$tunnel" "NATTERJACK_TUNNEL_TYPE=$tunnel" "NATTERJACK_TUNNEL_GATEWAY=$gateway" "NATTERJACK_TUNNEL_SOURCE=$source")
	run "$net-gateway" "$gateway" "${common[@]}" NATTERJACK_TUNNEL_ROLE=gateway -- -test.run TestTunnel >"$work/gateway.log" 2>&1 &
	gw=$!
	run "$net-outsider" "$outsider" "${common[@]}" NATTERJACK_TUNNEL_ROLE=outsider -- -test.run TestTunnel >"$work/outsider.log" 2>&1 &
	out=$!
	run "$net-source" "$source" "${common[@]}" NATTERJACK_TUNNEL_ROLE=source -- -test.run TestTunnel || status=1
	wait "$out" || status=1
	wait "$gw" || status=1
	for role in gateway outsider; do
		echo "--- $tunnel: $role"
		cat "$work/$role.log"
	done
	docker rm -f "$net-gateway" "$net-source" "$net-outsider" >/dev/null
done
exit "$status"
