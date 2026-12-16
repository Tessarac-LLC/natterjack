# shellcheck shell=bash
# The packet capture of hack/eks-statesync.sh, on the nodes a slot moves
# between: sourced by it and by hack/statesync-path-test.sh, which proves on
# kind that a capture comes back whole. Needs test_image (an image with
# bash, tcpdump, nft and conntrack) and the namespace e2e.

# The path of the flows across their slot coming home, packet by packet,
# from just before the gateway dies until path_secs later: where a TCP flow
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
# verdict); and ends with conntrack's own statistics in both and the TCP
# connections each still holds unanswered (an unanswered SYN stays 120 s).
# Read with
# path_fetch_nodes.
#
# The capture goes to a file in the pod, not its log: on a gateway it prints
# some 70 kB/s, and the kubelet rotates a container's log at
# containerLogMaxSize (10 MiB unless set) and serves only the live file
# after that. A v1.2.7 run's capture on the node its slot came home to came
# back as its last 25 s of 180, without the coming home. The pod keeps the
# file for path_keep seconds after the capture ends, for path_fetch_nodes.
path_secs="${PATH_CAPTURE_SECONDS:-240}"
# path_port is the port captured: the stream port of hack/eks-statesync.sh,
# or another a caller sets (hack/eks-e2e.sh's drain captures its HTTP
# requests on 80).
path_port=7000
path_keep=3600
path_pods=()
path_capture() {
	local pod run
	pod="path-$(date +%s)-$RANDOM"
	run="$(printf '(\n%s\n) >/capture/path.txt 2>&1\ntouch /capture/done\nexec sleep %d\n' "$path_script" "$path_keep")"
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
      image: "${test_image:?}"
      command: [bash, -c, $(jq -Rn --arg s "$run" '$s'), path, "$path_secs", "$path_port"]
      securityContext: {privileged: true}
      volumeMounts:
        - {name: run, mountPath: /run/natterjack, mountPropagation: HostToContainer}
        - {name: capture, mountPath: /capture}
  volumes:
    - {name: run, hostPath: {path: /run/natterjack}}
    - {name: capture, emptyDir: {}}
EOF
	path_pods+=("$1=$pod")
}
# shellcheck disable=SC2016 # expanded on the node, not here
path_script='secs="$1" port="${2:-7000}" gw=/run/natterjack/netns/gateway
counters() {
	"$@" nft -f - <<NFT
table inet njpath
delete table inet njpath
table inet njpath {
	chain prerouting {
		type filter hook prerouting priority -150; policy accept;
		meta l4proto tcp th sport $port ct state invalid counter
		meta l4proto tcp th dport $port ct state invalid counter
		meta l4proto udp th sport $port ct state invalid counter
		meta l4proto udp th dport $port ct state invalid counter
	}
	chain forward {
		type filter hook forward priority -150; policy accept;
		meta l4proto tcp th sport $port ct state invalid counter
		meta l4proto tcp th dport $port ct state invalid counter
	}
}
NFT
}
capture() {
	local tag="$1"
	shift
	"$@" tcpdump -l -n -tt -i any "port $port" 2>/dev/null | awk -v t="$tag" "{print t, \$0; fflush()}" &
}
# ena WHEN: the slot interface'"'"'s counters, with the time: every ENA
# statistic (on EC2: the packets the instance'"'"'s allowances, connection
# tracking among them, refused; per queue, what the driver sent and failed
# to; the device'"'"'s resets) and the kernel'"'"'s own drops and errors.
ena() {
	echo "-- slot interface counters at $EPOCHREALTIME ($1):"
	nsenter --net=$gw ethtool -S egress0 2>/dev/null || true
	nsenter --net=$gw ip -s -s link show egress0 2>/dev/null || true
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
		ena "the gateway namespace appeared"
		in_gw=true
	fi
	sleep 0.2
done
pkill tcpdump
sleep 1
! $in_gw || ena "the capture ended"
echo "-- invalid packets of port $port, host namespace"
nft list table inet njpath
nft delete table inet njpath
echo "-- conntrack statistics, host namespace"
conntrack -S
echo "-- unanswered connections of port $port, host namespace"
conntrack -L -p tcp --dport "$port" 2>/dev/null | grep UNREPLIED || true
if $in_gw; then
	echo "-- invalid packets of port $port, gateway namespace"
	nsenter --net=$gw nft list table inet njpath
	nsenter --net=$gw nft delete table inet njpath
	echo "-- conntrack statistics, gateway namespace"
	nsenter --net=$gw conntrack -S
	echo "-- unanswered connections of port $port, gateway namespace"
	nsenter --net=$gw conntrack -L -p tcp --dport "$port" 2>/dev/null | grep UNREPLIED || true
fi'
# path_fetch_nodes DIR: every node's capture into DIR as path-NODE.txt,
# read from the pod's file once the capture ends (or, past path_secs and a
# minute, as far as it got, which the file then says); the pods are
# deleted. A pod whose file cannot be read leaves its log and state instead.
path_fetch_nodes() {
	local e n pod deadline ended
	deadline=$(($(date +%s) + path_secs + 60))
	for e in "${path_pods[@]}"; do
		n="${e%%=*}" pod="${e#*=}"
		ended=false
		while :; do
			if kubectl -n e2e exec "$pod" -- test -e /capture/done >/dev/null 2>&1; then
				ended=true
				break
			fi
			# A pod that is gone has nothing more to give.
			kubectl -n e2e get pod "$pod" >/dev/null 2>&1 || break
			(($(date +%s) < deadline)) || break
			sleep 2
		done
		if kubectl -n e2e exec "$pod" -- cat /capture/path.txt >"$1/path-$n.txt" 2>/dev/null; then
			$ended || echo "-- the capture had not ended when it was read" >>"$1/path-$n.txt"
		else
			{
				echo "-- the capture could not be read from pod $pod; its log and state:"
				kubectl -n e2e logs "$pod" 2>&1
				kubectl -n e2e get pod "$pod" -o wide 2>&1
			} >"$1/path-$n.txt" || true
		fi
		kubectl -n e2e delete pod "$pod" --wait=false >/dev/null 2>&1 || true
	done
	path_pods=()
}
