#!/usr/bin/env bash
# The stubs here are called by the functions taken from the script, and
# each stub PATH is meant for its own subshell.
# The expected script lines are literals, not expansions.
# shellcheck disable=SC2329,SC2030,SC2031,SC2016,SC2001,SC1003
# Checks, without a cluster, the judgements hack/eks-statesync.sh makes from
# what it reads, run as the suite defines them (each function is taken from
# the script as it is):
#   survived           a flow's gaps against its bounds, on the records of
#                      real runs: a TCP flow is bounded by what TCP makes of
#                      its UDP twin's gap, and never under 10 s, since EC2
#                      loses each flow for its own while after a move;
#   all_targets_home   behind the load balancer, every slot holds its own
#                      target address before the control case starts;
#   samples_elsewhere  the attachment samples with the slot on a new
#                      instance, from a real stop case's samples: a sample
#                      whose call failed (the time alone) or on no instance
#                      is none;
#   attach_seen        the first of them, and whether the sampler read the
#                      slot just before it, or went quiet past the attach;
#   aws                each attempt of an AWS call gives up on a hung
#                      connect or read, shorter for one call if it asks,
#                      and the script defines it once;
#   the wiring         what only an EKS run exercises, read from the
#                      script: the sampler's short, untried-again calls,
#                      and where run_case waits, reads and judges.
#
# Usage: hack/eks-statesync-test.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
script="$root/hack/eks-statesync.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok   $*"; }
bad() {
	echo "FAIL $*" >&2
	failures=$((failures + 1))
}
# fn NAME: NAME's definition in the script, a one-line one or up to its
# closing brace at the start of a line.
fn() {
	awk -v n="$1" '
		!p && index($0, n "() {") == 1 { p = 1; print; if ($0 ~ /}$/) exit; next }
		p { print; if ($0 ~ /^}/) exit }' "$script"
}
for f in survived all_targets_home samples_elsewhere sampled_elsewhere attach_seen aws attach_watch run_case; do
	[[ -n "$(fn "$f")" ]] || {
		echo "FAIL: no function $f in $script" >&2
		exit 1
	}
done

# --- survived -------------------------------------------------------------
# judge CASE MAX_GAP STEERED_GAP UDP TCP STEERED_UDP STEERED_TCP: runs
# survived on the four records; prints its FAIL line, if any, and what it
# recorded, and exits as it did.
judge() {
	local c="$1"
	(
		# shellcheck disable=SC2034 # read by survived
		max_gap_ms="$2" steered_gap_ms="$3" start=0
		printf '%s\n' "$4" >"$work/$c-udp.json"
		printf '%s\n' "$5" >"$work/$c-tcp.json"
		printf '%s\n' "$6" >"$work/$c-steered-udp.json"
		printf '%s\n' "$7" >"$work/$c-steered-tcp.json"
		record() { printf '%s\n' "$*"; }
		fail() {
			printf 'FAIL: %s\n' "$*"
			exit 1
		}
		gap_when() { jq -r '"\(.maxGapMs) ms"' <<<"$1"; }
		eval "$(grep -m 1 '^tcp_floor_ms=' "$script")"
		eval "$(fn survived)"
		survived "$c" 44.229.176.113 300
	)
}
rec() { # rec PROTO GAP [SENT RECEIVED] [ERR]: a whole flow's record from one source.
	local err=null
	[[ -n "${5:-}" ]] && err="\"$5\""
	printf '{"proto":"%s","sent":%s,"received":%s,"sources":["44.229.176.113:10172"],"maxGapMs":%s,"maxGapAtMs":78400,"lastMs":299901,"startedAt":"2026-12-31T22:37:11.877245701Z","err":%s}' \
		"$1" "${3:-2999}" "${4:-${3:-2999}}" "$2" "$err"
}
expect() { # expect pass|fail NAME [GREP] -- judge args...
	local want="$1" name="$2" grep="${3:-}" out rc=0
	shift 3
	out="$(judge "$@")" || rc=$?
	if [[ "$want" == pass && $rc -ne 0 ]]; then
		bad "$name: survived failed it: $out"
	elif [[ "$want" == fail && $rc -eq 0 ]]; then
		bad "$name: survived passed it: $out"
	elif [[ -n "$grep" ]] && ! grep -qF -- "$grep" <<<"$out"; then
		bad "$name: output lacks \"$grep\": $out"
	else
		pass "$name"
	fi
}
# The v1.2.15 release's third try, stop case (IPv6, Direct): steered TCP
# 3613 ms beside a steered UDP twin of 200 ms. Its old bound was 3400 ms.
expect pass "steered TCP 3.6 s beside a 200 ms UDP twin" "(bound 10000 ms, its UDP twin's 200 ms)" \
	t 5000 5000 "$(rec udp 3199)" "$(rec tcp 6620)" "$(rec udp 200 2999 2998)" \
	'{"proto":"tcp","sent":2999,"received":2999,"sources":["44.229.176.113:10172"],"maxGapMs":3613,"maxGapAtMs":78400,"lastMs":299901,"startedAt":"2026-12-31T22:37:11.877245701Z"}'
# The fifth retransmission: 1.2.7's steered TCP 6868 ms beside 1899 ms,
# 1.2.6's 6848 ms beside 1399 ms, and a load balancer run's routed TCP
# 7424 ms beside 2099 ms, all failed before.
expect pass "steered TCP 6868 ms beside 1899 ms" "" t 5000 5000 "$(rec udp 2000)" "$(rec tcp 3000)" "$(rec udp 1899)" "$(rec tcp 6868)"
expect pass "steered TCP 6848 ms beside 1399 ms" "" t 5000 5000 "$(rec udp 2000)" "$(rec tcp 3000)" "$(rec udp 1399)" "$(rec tcp 6848)"
expect pass "routed TCP 7424 ms beside 2099 ms, load balancer" "" t 20000 5000 "$(rec udp 2099)" "$(rec tcp 7424)" "$(rec udp 100)" "$(rec tcp 100)"
# The data path's own bug the twin exists to catch (21aa943, NAT64, the
# address home before its untracked group): TCP 14.3 s beside UDP 3.3 s,
# and the 12.6 s of a sixth retransmission, fail, in either mode.
expect fail "routed TCP 14.3 s beside 3.3 s, Direct" "TCP gap bound 10000 ms" t 5000 5000 "$(rec udp 3300)" "$(rec tcp 14300)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "routed TCP 14.3 s beside 3.3 s, load balancer" "TCP gap bound 10000 ms" t 20000 5000 "$(rec udp 3300)" "$(rec tcp 14300)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "routed TCP 12.6 s beside 3.3 s, load balancer" "" t 20000 5000 "$(rec udp 3300)" "$(rec tcp 12600)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "steered TCP 12.6 s beside 200 ms" "the steered-tcp flow" t 5000 5000 "$(rec udp 100)" "$(rec tcp 100)" "$(rec udp 200)" "$(rec tcp 12600)"
# EC2 losing one flow: the v1.2.15 release's second try (routed TCP
# 24.6 s), v1.2.12 (26.6 s), the 12-21 weekly run (steered TCP 28.3 s) and
# v1.2.14 (steered TCP 55.5 s) still fail.
for g in 24598 26604; do
	expect fail "routed TCP ${g} ms beside 1.6 s, Direct" "TCP gap bound 10000 ms" \
		t 5000 5000 "$(rec udp 1600)" "$(rec tcp "$g")" "$(rec udp 700)" "$(rec tcp 1853)"
done
for g in 28298 55507; do
	expect fail "steered TCP ${g} ms" "the steered-tcp flow did not survive" \
		t 5000 5000 "$(rec udp 3100)" "$(rec tcp 2212)" "$(rec udp 700)" "$(rec tcp "$g")"
done
# The edges: the floor, and the twin above it (4.0 s: 11000 ms; a routed
# TCP of 27.7 s beside 13.9 s passed behind the load balancer before).
expect pass "routed TCP 9999 ms beside 100 ms" "" t 5000 5000 "$(rec udp 100)" "$(rec tcp 9999)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "routed TCP 10000 ms beside 100 ms" "TCP gap bound 10000 ms" t 5000 5000 "$(rec udp 100)" "$(rec tcp 10000)" "$(rec udp 100)" "$(rec tcp 100)"
expect pass "routed TCP 10999 ms beside 4.0 s" "" t 20000 5000 "$(rec udp 4000)" "$(rec tcp 10999)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "routed TCP 11000 ms beside 4.0 s" "TCP gap bound 11000 ms" t 20000 5000 "$(rec udp 4000)" "$(rec tcp 11000)" "$(rec udp 100)" "$(rec tcp 100)"
expect pass "routed TCP 27.7 s beside 13.9 s, load balancer" "" t 20000 5000 "$(rec udp 13900)" "$(rec tcp 27700)" "$(rec udp 100)" "$(rec tcp 100)"
# Each TCP flow is judged by its own twin: a routed UDP of 13.9 s does not
# widen the steered TCP's bound.
expect fail "steered TCP 12 s beside a 100 ms steered twin (routed UDP 13.9 s)" "the steered-tcp flow" \
	t 20000 5000 "$(rec udp 13900)" "$(rec tcp 100)" "$(rec udp 100)" "$(rec tcp 12000)"
# A record without a longest gap fails with a FAIL line, not an unbound
# variable or a pass: a UDP one before its TCP twin is judged, a TCP one as
# itself.
# nogap PROTO GAP: a whole record from one source, GAP its maxGapMs field
# (with its comma) or nothing.
nogap() { printf '{"proto":"%s","sent":2999,"received":2999,"sources":["44.229.176.113:10172"],%s"lastMs":299901}' "$1" "$2"; }
# nogap_case FLOW UDP TCP STEERED_UDP STEERED_TCP GAP: FLOW's record fails
# with its own FAIL line.
nogap_case() {
	local flow="$1" g="$6" out rc name
	out="$(judge t 5000 5000 "$2" "$3" "$4" "$5" 2>&1)" && rc=0 || rc=$?
	name="a $flow record with ${g:-no }maxGapMs"
	if ((rc == 0)); then
		bad "$name: passed: $out"
	elif [[ "$out" == *"unbound variable"* || "$(tail -n 1 <<<"$out")" != "FAIL: t: "*"the $flow flow"* ]]; then
		bad "$name: not a FAIL line for the $flow flow: $out"
	else
		pass "$name"
	fi
}
for g in '"maxGapMs":null,' ''; do
	u="$(nogap udp "$g")" tc="$(nogap tcp "$g")"
	nogap_case udp "$u" "$(rec tcp 100)" "$(rec udp 100)" "$(rec tcp 100)" "$g"
	nogap_case steered-udp "$(rec udp 100)" "$(rec tcp 100)" "$u" "$(rec tcp 100)" "$g"
	nogap_case tcp "$(rec udp 100)" "$tc" "$(rec udp 100)" "$(rec tcp 100)" "$g"
	nogap_case steered-tcp "$(rec udp 100)" "$(rec tcp 100)" "$(rec udp 100)" "$tc" "$g"
done
# The UDP bounds are as they were.
expect pass "routed UDP 4999 ms, Direct" "" t 5000 5000 "$(rec udp 4999)" "$(rec tcp 100)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "routed UDP 5000 ms, Direct" "the udp flow did not survive" t 5000 5000 "$(rec udp 5000)" "$(rec tcp 100)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "steered UDP 5000 ms" "the steered-udp flow" t 20000 5000 "$(rec udp 100)" "$(rec tcp 100)" "$(rec udp 5000)" "$(rec tcp 100)"
# The rest of what a TCP flow must show is untouched.
expect fail "TCP reset" "the tcp flow" t 5000 5000 "$(rec udp 100)" "$(rec tcp 100 2999 2999 reset)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "TCP message unanswered" "the tcp flow" t 5000 5000 "$(rec udp 100)" "$(rec tcp 100 2999 2998)" "$(rec udp 100)" "$(rec tcp 100)"
expect fail "TCP from two sources" "the tcp flow" t 5000 5000 "$(rec udp 100)" \
	'{"proto":"tcp","sent":2999,"received":2999,"sources":["44.229.176.113:10172","44.229.176.113:9"],"maxGapMs":100,"lastMs":299901}' "$(rec udp 100)" "$(rec tcp 100)"
expect fail "TCP from another address" "the tcp flow" t 5000 5000 "$(rec udp 100)" \
	'{"proto":"tcp","sent":2999,"received":2999,"sources":["3.3.3.3:10172"],"maxGapMs":100,"lastMs":299901}' "$(rec udp 100)" "$(rec tcp 100)"
expect fail "TCP ended early" "the tcp flow" t 5000 5000 "$(rec udp 100)" \
	'{"proto":"tcp","sent":2999,"received":2999,"sources":["44.229.176.113:10172"],"maxGapMs":100,"lastMs":200000}' "$(rec udp 100)" "$(rec tcp 100)"

# --- all_targets_home -----------------------------------------------------
# targets LB TARGETS EGRESS: all_targets_home with slots eni-a and eni-b,
# EC2 showing their target addresses on TARGETS and their egress addresses
# on EGRESS (each "ENI-A's-holder,ENI-B's-holder").
targets() {
	(
		# shellcheck disable=SC2034 # read by all_targets_home
		lb="$1"
		local -A held
		IFS=, read -r 'held[10.0.9.1]' 'held[10.0.9.2]' <<<"$2"
		IFS=, read -r 'held[10.0.0.1]' 'held[10.0.0.2]' <<<"$3"
		slot_ids() { printf '%s\n' eni-a eni-b; }
		sfield() {
			case "$1/$2" in
			eni-a/target_ip) echo 10.0.9.1 ;;
			eni-b/target_ip) echo 10.0.9.2 ;;
			eni-a/egress_ip) echo 10.0.0.1 ;;
			eni-b/egress_ip) echo 10.0.0.2 ;;
			*) return 1 ;;
			esac
		}
		holder_is() { [[ "${held[$1]}" == "$2" ]]; }
		eval "$(fn all_targets_home)"
		all_targets_home
	)
}
# check NAME CMD...: CMD succeeds; refute NAME CMD...: it fails.
check() {
	local name="$1"
	shift
	if "$@"; then pass "$name"; else bad "$name"; fi
}
refute() {
	local name="$1"
	shift
	if "$@"; then bad "$name"; else pass "$name"; fi
}
check "Direct: no target addresses to wait for" targets false eni-b,eni-b eni-a,eni-b
check "load balancer: every target address home" targets true eni-a,eni-b eni-a,eni-b
# The v1.2.15 release's second try: eni-0b6d…'s target address still on
# eni-094e… 5 s after its egress address came home; either slot's.
refute "load balancer: the first slot's target address on the other" targets true eni-b,eni-b eni-a,eni-b
refute "load balancer: the second slot's target address on the other" targets true eni-a,eni-a eni-a,eni-b
refute "load balancer: target addresses swapped, egress addresses home" targets true eni-b,eni-a eni-a,eni-b

# --- samples_elsewhere ----------------------------------------------------
eval "$(fn samples_elsewhere)"
eval "$(fn sampled_elsewhere)"
dead=i-028c016b76e9454d4
# The 12-28 weekly run's stop case: its samples ended 10 s after the death,
# the slot still on its dead instance.
cat >"$work/attach.txt" <<'EOS'
17:50:33 attached i-028c016b76e9454d4 sg-0e628d45293ca00b3,sg-06c3b2e177a2df743
17:50:34 attached i-028c016b76e9454d4 sg-0e628d45293ca00b3,sg-06c3b2e177a2df743
17:50:35 attached i-028c016b76e9454d4 sg-06c3b2e177a2df743
17:50:39 attached i-028c016b76e9454d4 sg-06c3b2e177a2df743
17:50:40 detaching i-028c016b76e9454d4 sg-06c3b2e177a2df743
17:50:42 detaching i-028c016b76e9454d4 sg-06c3b2e177a2df743
EOS
refute "samples only on the dead instance" sampled_elsewhere "$work/attach.txt" "$dead"
# A call that timed out leaves the time alone; a detached slot says none.
printf '%s\n' "17:51:20 none none sg-06c3b2e177a2df743" "17:51:21 " "17:51:22" >>"$work/attach.txt"
refute "samples on no instance, and failed calls' samples" sampled_elsewhere "$work/attach.txt" "$dead"
printf '%s\n' "17:51:30 attaching i-0aaaaaaaaaaaaaaaa sg-06c3b2e177a2df743" "17:51:31 " \
	"17:51:32 attached i-0aaaaaaaaaaaaaaaa sg-06c3b2e177a2df743,sg-0e628d45293ca00b3" >>"$work/attach.txt"
check "a sample on the new instance" sampled_elsewhere "$work/attach.txt" "$dead"
# What the suite judges the new attachment by: its first sample there (not
# a failed call's line), then each one there, in order.
first="$(samples_elsewhere "$work/attach.txt" "$dead" | head -n 1)"
check "the first sample on the new instance, not a failed call's" \
	test "$first" == "17:51:30 attaching i-0aaaaaaaaaaaaaaaa sg-06c3b2e177a2df743"
check "only the new instance's samples" test "$(samples_elsewhere "$work/attach.txt" "$dead" | wc -l | tr -d ' ')" == 2
refute "no samples file" sampled_elsewhere "$work/missing.txt" "$dead" 2>/dev/null

# --- attach_seen ----------------------------------------------------------
eval "$(fn attach_seen)"
# seen FILE: attach_seen's gap, for the dead instance above.
seen() { attach_seen "$1" "$dead" | awk '{print $1}'; }
# The 12-28 run, had its sampler come back (a 20 s read timeout) once the
# group was on the new instance: 22 s without a reading.
head -n 6 "$work/attach.txt" >"$work/quiet.txt"
echo "17:51:04 attached i-0bbbbbbbbbbbbbbbb sg-06c3b2e177a2df743,sg-0e628d45293ca00b3" >>"$work/quiet.txt"
check "a sampler quiet past the attach: 22 s before the first sample there" test "$(seen "$work/quiet.txt")" == 22
# Failed calls read nothing: after 17:51:20 (none), 17:51:21 and 17:51:22
# failed, so the reading before 17:51:30 is 10 s old.
check "failed calls' samples are no reading" test "$(seen "$work/attach.txt")" == 10
# Dense samples, as a healthy sampler takes them.
printf '%s\n' "17:50:43 detaching i-028c016b76e9454d4 sg-06c3b2e177a2df743" "17:50:44 none none sg-06c3b2e177a2df743" \
	"17:50:45 attaching i-0ccccccccccccccccc sg-06c3b2e177a2df743" >"$work/dense.txt"
check "a reading the second before the first sample there" test "$(seen "$work/dense.txt")" == 1
printf '%s\n' "23:59:59 none none sg-06c3b2e177a2df743" "00:00:01 attaching i-0ccccccccccccccccc sg-06c3b2e177a2df743" >"$work/midnight.txt"
check "across midnight" test "$(seen "$work/midnight.txt")" == 2
echo "17:50:45 attaching i-0ccccccccccccccccc sg-06c3b2e177a2df743" >"$work/first.txt"
check "no reading before the first sample there" test "$(seen "$work/first.txt")" == -1
check "the sample it names" test "$(attach_seen "$work/dense.txt" "$dead" | cut -d' ' -f2-)" == "17:50:45 attaching i-0ccccccccccccccccc sg-06c3b2e177a2df743"

# --- aws ------------------------------------------------------------------
mkdir "$work/bin"
cat >"$work/bin/aws" <<'EOF'
#!/usr/bin/env bash
printf '<%s>' "$@"
echo
EOF
chmod +x "$work/bin/aws"
got="$(
	PATH="$work/bin:$PATH"
	eval "$(fn aws)"
	aws ec2 describe-network-interfaces --query 'NetworkInterfaces[0].[Attachment.Status || `none`]' --output text
)"
want='<--cli-connect-timeout><10><--cli-read-timeout><20><ec2><describe-network-interfaces><--query><NetworkInterfaces[0].[Attachment.Status || `none`]><--output><text>'
check "aws calls carry connect and read timeouts, their arguments whole" test "$got" == "$want"
got="$(
	PATH="$work/bin:$PATH"
	eval "$(fn aws)"
	AWS_CONNECT_S=3 AWS_READ_S=3 aws ec2 describe-regions
)"
check "one call shortens them" test "$got" == '<--cli-connect-timeout><3><--cli-read-timeout><3><ec2><describe-regions>'
# bash runs the last definition; the one taken above must be the only one.
check "aws is defined once" test "$(grep -cE '(^|[;&|[:space:]])(function[[:space:]]+aws([[:space:]]*\(\))?|aws[[:space:]]*\(\))[[:space:]]*(\{|$)' "$script")" == 1
check "tcp_floor_ms is set once" test "$(grep -cE '(^|[;&|[:space:]])(declare[^=]*[[:space:]])?tcp_floor_ms=' "$script")" == 1

# --- the wiring -----------------------------------------------------------
# has NAME FUNCTION TEXT...: FUNCTION's definition holds each TEXT as whole
# lines, in order, indentation aside (a line commented out, or behind ": "
# or "false &&", is not it).
has() {
	local name="$1" body at=0 rest t
	body=$'\n'"$(fn "$2" | sed 's/^[[:space:]]*//')"$'\n'
	shift 2
	for t in "$@"; do
		t=$'\n'"$(sed 's/^[[:space:]]*//' <<<"$t")"$'\n' # each line, not the first alone
		rest="${body:at}"
		[[ "$rest" == *"$t"* ]] || {
			bad "$name: lacks, in order: ${t:1:${#t}-2}"
			return
		}
		rest="${rest%%"$t"*}"
		at=$((at + ${#rest} + ${#t} - 1))
	done
	pass "$name"
}
has "the sampler's calls give up in 3 s, untried again" attach_watch \
	'printf '"'"'%s %s\n'"'"' "$(date -u +%H:%M:%S)" "$(AWS_CONNECT_S=3 AWS_READ_S=3 AWS_MAX_ATTEMPTS=1 aws ec2 describe-network-interfaces --network-interface-ids "$1" \'
has "the control case waits for every target address home" run_case \
	'kubectl patch egresspool default --type merge -p '"'"'{"spec":{"stateSync":"Disabled"}}'"'"' >/dev/null || fail "could not turn stateSync off"' \
	'eventually 300 "every slot active with its own egress address and Elastic IP (EC2)" all_egress_home' \
	'eventually 300 "every slot'"'"'s target address on its own slot (EC2)" all_targets_home' \
	'step "case $c: flows"'
has "the flows' end is read when the slot stands by, before the waits, and judged after" run_case \
	'eventually 900 "$victim stands by on its new node" standing_by' \
	'flows_done && ended_early=true' \
	'eventually 120 "$victim carries the untracked group again, held on $standby_node (EC2)" untracked "$victim"' \
	'! $ended_early || fail "$c: the flows ended before $victim stood by again: raise STREAM_SECONDS (now $secs)"'
check "ended_early is set nowhere else" test "$(fn run_case | grep -c 'ended_early=')" == 2
has "the samples run until one shows the new instance, then stop" run_case \
	'eventually 120 "$aw_file shows $victim attached to another instance" sampled_elsewhere "$aw_file" "$victim_instance"
		kill "$aw" 2>/dev/null || true
		local ugs died off off_line bad standby_instance untracked_off_s=30'
has "the new attachment is judged by samples naming an instance" run_case \
	'first_new="$(samples_elsewhere "$aw_file" "$victim_instance" | head -n 1)"' \
	'read -r seen_gap _ < <(attach_seen "$aw_file" "$victim_instance")' \
	'! grep -qE "($ugs)" <<<"$first_new" ||' \
	'fail "$c: the first sample of $victim on its new instance carries the untracked group: $first_new; either the controller attached it with the group, or the samples, quiet for ${seen_gap}s before it, read it only after the group came on (see $aw_file)"' \
	'bad="$(samples_elsewhere "$aw_file" "$victim_instance" | awk '"'"'$2 == "attaching"'"'"' | grep -E "($ugs)" || true)"' \
	'on_new="$(samples_elsewhere "$aw_file" "$victim_instance" | grep -E "($ugs)" | head -n 1 || true)"'
check "the old flows_done reading after the waits is gone" test "$(fn run_case | grep -c '! flows_done ||')" == 0

((failures == 0)) || {
	echo "$failures failed" >&2
	exit 1
}
echo "all passed"
