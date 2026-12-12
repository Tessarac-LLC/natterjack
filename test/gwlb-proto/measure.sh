# Helpers and tests for the Gateway Load Balancer prototype. Source it from
# bash after `terraform apply` in this directory:
#
#   export AWS_PROFILE=... AWS_REGION=us-east-2 TF_VAR_run_id=p1
#   source test/gwlb-proto/measure.sh
#   return_path; dereg dereg-1; hc hc-1; float_full float-1; float_move floatm-1
#   route_swap route-1; rebalance rebal-1; throughput
#
# Each test prints its summary; raw probe results land in $RES (./results).
# Every timed action runs on a gateway, whose clock (Amazon Time Sync) the
# client shares, so "after the event" is measured on one time base.

PROTO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTJ="$(terraform -chdir="$PROTO" output -json)"
RES="${RES:-$PWD/results}"
mkdir -p "$RES"
o() { jq -r "$1" <<<"$OUTJ"; }
iid() { o ".instances.value.$1"; }
eni() { o ".gateway_interfaces.value.$1"; }
gip() { o ".gateway_addresses.value.$1"; }
pub() { o ".gateway_public_ips.value.$1"; }
TG="$(o .target_group_arn.value)"
OUTSIDE="$(o .outside_ip.value)"
FLOAT="$(o .floating.value.private)"
FLOAT_PUB="$(o .floating.value.public)"
FLOAT_ALLOC="$(o .floating.value.allocation_id)"
RT="$(o .client_route_table_id.value)"
VPCE="$(o .gwlb_endpoint_id.value)"

# run HOST 'commands' [timeout]: runs as root through Systems Manager and
# prints the output; fails if the commands did.
run() {
	local id st=""
	id="$(aws ssm send-command --instance-ids "$(iid "$1")" --document-name AWS-RunShellScript \
		--timeout-seconds "${3:-600}" \
		--parameters "$(jq -cn --arg c "$2" --arg t "${3:-600}" '{commands:[$c],executionTimeout:[$t]}')" \
		--query Command.CommandId --output text)" || return 1
	for _ in $(seq $(((${3:-600} + 30) / 2))); do
		sleep 2
		st="$(aws ssm get-command-invocation --command-id "$id" --instance-id "$(iid "$1")" --query Status --output text 2>/dev/null || true)"
		case "$st" in Success | Failed | Cancelled | TimedOut) break ;; esac
	done
	aws ssm get-command-invocation --command-id "$id" --instance-id "$(iid "$1")" \
		--query '[StandardOutputContent,StandardErrorContent]' --output text
	[[ "$st" == Success ]]
}

# fetch HOST PATH LOCAL: Systems Manager truncates output at 24 kB, so a large
# file is compressed and encoded once on the host, then copied in chunks. The
# CLI's text output ends each line with a tab (stdout, then stderr), so every
# chunk is stripped of all whitespace before it joins the stream.
fetch() {
	local n i
	n="$(run "$1" "gzip -c $2 | base64 -w0 >$2.b64 && wc -c <$2.b64" | head -1 | tr -d '[:space:]')"
	: >"$3.b64"
	for ((i = 0; i < n; i += 20000)); do
		run "$1" "cut -c$((i + 1))-$((i + 20000)) $2.b64" | head -1 | tr -d '[:space:]' >>"$3.b64"
	done
	run "$1" "rm -f $2.b64" >/dev/null
	base64 -d <"$3.b64" | gunzip >"$3" && rm -f "$3.b64"
}

health() {
	aws elbv2 describe-target-health --target-group-arn "$TG" \
		--query 'TargetHealthDescriptions[].[Target.Id,TargetHealth.State]' --output text
}
wait_healthy() { # wait_healthy ID...
	local ok
	for _ in $(seq 60); do
		ok=1
		for t in "$@"; do health | awk -v t="$t" '$1 == t && $2 == "healthy" {f = 1} END {exit !f}' || ok=0; done
		[[ $ok == 1 ]] && return 0
		sleep 5
	done
	health
	return 1
}
targets_only() { # targets_only ID...: the target group holds exactly these
	local t ids=()
	for t in "$@"; do ids+=("Id=$t"); done
	for t in $(aws elbv2 describe-target-health --target-group-arn "$TG" --query 'TargetHealthDescriptions[].Target.Id' --output text); do
		[[ " $* " == *" $t "* ]] || aws elbv2 deregister-targets --target-group-arn "$TG" --targets "Id=$t"
	done
	aws elbv2 register-targets --target-group-arn "$TG" --targets "${ids[@]}"
	wait_healthy "$@"
}
# float_to HOST: the floating private address, and its public address, on HOST.
float_to() {
	local h=$1 other
	aws ec2 assign-private-ip-addresses --network-interface-id "$(eni "$h")" --private-ip-addresses "$FLOAT" --allow-reassignment >/dev/null
	for other in a b c; do [[ $other == "$h" ]] || run "$other" "njp delip $FLOAT; njp snat masq" 30 >/dev/null; done
	run "$h" "njp addip $FLOAT; njp snat $FLOAT" 30 >/dev/null
	aws ec2 associate-address --allocation-id "$FLOAT_ALLOC" --network-interface-id "$(eni "$h")" \
		--private-ip-address "$FLOAT" --allow-reassociation >/dev/null
}

# probe_start NAME SECONDS [probe args]: starts the probe on the client.
probe_start() {
	run client "nohup python3 /usr/local/bin/probe.py --target $OUTSIDE --flows 32 --new --duration $2 ${*:3} > /root/$1.json 2>/root/$1.err &
echo started" 30 >/dev/null
}
# probe_wait NAME: waits for it to finish and fetches its result.
probe_wait() {
	for _ in $(seq 120); do
		run client "! pgrep -f probe.py >/dev/null" 30 >/dev/null 2>&1 && break
		sleep 5
	done
	if ! run client "test -s /root/$1.json" 30 >/dev/null 2>&1; then
		echo "!! probe $1 failed:"
		run client "tail -5 /root/$1.err" 30
		return 1
	fi
	fetch client "/root/$1.json" "$RES/$1.json"
}
analyze() { python3 -I "$PROTO/analyze.py" "$@"; }
blackhole_at() { run "$1" "grep 'blackhole on' /var/log/njp.log | tail -1 | cut -d' ' -f1" 30 | head -1; }
# Seconds the action on a gateway started at, as printed by `njp now`.
on_c() { run c "export AWS_DEFAULT_REGION=$AWS_REGION
$1" 60 | head -1; }

# 1. Return path: replies straight to the client vs back through the GWLB.
return_path() {
	local m
	targets_only "$(gip a)" "$(gip b)" >/dev/null
	for m in direct gwlb; do
		run a "njp return $m" 30 >/dev/null
		run b "njp return $m" 30 >/dev/null
		probe_start "ret-$m" 20 && probe_wait "ret-$m" && echo "== return=$m" && analyze "$RES/ret-$m.json" | grep -v '^  flow'
	done
}

# 2. DeregisterTargets on b, made by c, while new flows run.
dereg() {
	local ev
	probe_start "$1" "${2:-70}"
	sleep 20
	ev="$(on_c "t=\$(njp now); aws elbv2 deregister-targets --target-group-arn $TG --targets Id=$(gip b) >/dev/null && echo \$t")"
	probe_wait "$1" && analyze "$RES/$1.json" --event "$ev" --watch "$(pub b)" | grep -E 'long flows|failures|last new|per 5 s'
	aws elbv2 register-targets --target-group-arn "$TG" --targets "Id=$(gip b)"
	wait_healthy "$(gip b)" >/dev/null
}

# 3. Gateway a dies for 60 s; nothing but the GWLB's own health check acts.
hc() {
	local ev
	probe_start "$1" 100
	sleep 20
	run a "njp blackhole 60" 30 >/dev/null
	sleep 85
	ev="$(blackhole_at a)"
	probe_wait "$1" && analyze "$RES/$1.json" --event "$ev" --watch "$(pub a)" | grep -E 'long flows|failures|failed per|longest'
	wait_healthy "$(gip a)" "$(gip b)" >/dev/null
}

# 4. Same, with rebalance on deregistration and when unhealthy.
rebalance() {
	aws elbv2 modify-target-group-attributes --target-group-arn "$TG" --attributes \
		Key=target_failover.on_deregistration,Value=rebalance Key=target_failover.on_unhealthy,Value=rebalance >/dev/null
	sleep 60
	hc "$1"
	aws elbv2 modify-target-group-attributes --target-group-arn "$TG" --attributes \
		Key=target_failover.on_deregistration,Value=no_rebalance Key=target_failover.on_unhealthy,Value=no_rebalance >/dev/null
}

# 5 and 6. The target is the floating address on a. a dies; c takes the
# private address, then the public one. Prints each step's duration.
float_full() {
	local steps
	float_to a
	targets_only "$FLOAT" "$(gip b)" >/dev/null
	sleep 60
	probe_start "$1" 90
	sleep 20
	run a "njp blackhole 60" 30 >/dev/null
	steps="$(on_c "t0=\$(njp now); aws ec2 assign-private-ip-addresses --network-interface-id $(eni c) --private-ip-addresses $FLOAT --allow-reassignment >/dev/null
t1=\$(njp now); njp addip $FLOAT; njp snat $FLOAT
t2=\$(njp now); aws ec2 associate-address --allocation-id $FLOAT_ALLOC --network-interface-id $(eni c) --private-ip-address $FLOAT --allow-reassociation >/dev/null
t3=\$(njp now); echo \$t0 \$t1 \$t2 \$t3")"
	sleep 75
	echo "== $1 steps (move, local, associate): $steps"
	probe_wait "$1" && analyze "$RES/$1.json" --event "${steps%% *}" --watch "$FLOAT_PUB" | grep -E 'long flows|failures|failed per|longest'
}

# 5. The private address move alone; c translates to its own public address.
float_move() {
	local steps
	float_to a
	targets_only "$FLOAT" "$(gip b)" >/dev/null
	sleep 60
	probe_start "$1" 60
	sleep 20
	run a "njp blackhole 30" 30 >/dev/null
	steps="$(on_c "njp snat masq >/dev/null; t0=\$(njp now); aws ec2 assign-private-ip-addresses --network-interface-id $(eni c) --private-ip-addresses $FLOAT --allow-reassignment >/dev/null
t1=\$(njp now); njp addip $FLOAT; echo \$t0 \$t1")"
	sleep 45
	echo "== $1 steps (move): $steps"
	probe_wait "$1" && analyze "$RES/$1.json" --event "${steps%% *}" --watch "$(pub c)" | grep -E 'long flows|failures|failed per|per 5 s'
}

# 7. Direct mode: the client routes to a; a dies; c repoints the route at itself.
route_swap() {
	local steps
	run a "njp snat masq" 30 >/dev/null
	aws ec2 replace-route --route-table-id "$RT" --destination-cidr-block 0.0.0.0/0 --network-interface-id "$(eni a)"
	sleep 15
	probe_start "$1" 60
	sleep 20
	run a "njp blackhole 30" 30 >/dev/null
	steps="$(on_c "t0=\$(njp now); aws ec2 replace-route --route-table-id $RT --destination-cidr-block 0.0.0.0/0 --network-interface-id $(eni c); t1=\$(njp now); echo \$t0 \$t1")"
	sleep 45
	echo "== $1 steps (replace-route): $steps"
	probe_wait "$1" && analyze "$RES/$1.json" --event "${steps%% *}" --watch "$(pub c)" | grep -E 'long flows|failures|failed per|per 5 s'
	aws ec2 replace-route --route-table-id "$RT" --destination-cidr-block 0.0.0.0/0 --vpc-endpoint-id "$VPCE"
}

# 8. iperf3 and ping, through the GWLB and then direct to gateway a.
throughput() {
	local leg
	for leg in gwlb direct; do
		if [[ $leg == direct ]]; then
			# a may still translate to the floating address after a floating test.
			run a "njp delip $FLOAT; njp snat masq" 30 >/dev/null
			aws ec2 replace-route --route-table-id "$RT" --destination-cidr-block 0.0.0.0/0 --network-interface-id "$(eni a)"
			sleep 10
		fi
		echo "== $leg"
		run client "for p in 1 8; do echo streams \$p; iperf3 -c $OUTSIDE -t 10 -P \$p | tail -4 | grep sender; done; ping -c 50 -i 0.2 -q $OUTSIDE | tail -1" 120
	done
	aws ec2 replace-route --route-table-id "$RT" --destination-cidr-block 0.0.0.0/0 --vpc-endpoint-id "$VPCE"
}
