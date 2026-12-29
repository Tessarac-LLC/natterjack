#!/usr/bin/env bash
# Destroys what finished test/eks runs left behind. A run whose destroy step
# gave up (eks-e2e.yml tries three times) keeps its state in S3; this finds
# every such state that still holds resources, checks that the GitHub run
# attempt it belongs to has finished, then sweeps and destroys it as the run
# would have, and checks that nothing tagged with the run is left. A state
# whose run is still going is left alone, so it is safe beside running tests.
#
# Usage: STATE_BUCKET=… STATE_REGION=… GITHUB_REPOSITORY=owner/repo \
#        GH_TOKEN=… hack/eks-e2e-reap.sh
set -euo pipefail

: "${STATE_BUCKET:?STATE_BUCKET is required}"
: "${STATE_REGION:?STATE_REGION is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"

cd "$(dirname "$0")/.."
failed=()

# A run id names its region and cluster: gh<run>-<attempt>[-v6][-br].
region_of() {
	case "$1" in
	*-br) echo us-east-1 ;;
	*-v6) echo us-west-2 ;;
	*) echo us-east-2 ;;
	esac
}

left_behind() { # run id, region → ids still tagged with the run, space-separated; fails if it cannot tell
	local tag="Name=tag:natterjack.io/e2e,Values=$1" r="$2" out=""
	out+=" $(aws ec2 --region "$r" describe-vpcs --filters "$tag" --query 'Vpcs[].VpcId' --output text)" || return 1
	out+=" $(aws ec2 --region "$r" describe-subnets --filters "$tag" --query 'Subnets[].SubnetId' --output text)" || return 1
	out+=" $(aws ec2 --region "$r" describe-network-interfaces --filters "$tag" \
		--query 'NetworkInterfaces[].NetworkInterfaceId' --output text)" || return 1
	out+=" $(aws ec2 --region "$r" describe-instances --filters "$tag" \
		Name=instance-state-name,Values=pending,running,stopping,stopped \
		--query 'Reservations[].Instances[].InstanceId' --output text)" || return 1
	out+=" $(aws ec2 --region "$r" describe-addresses --filters "$tag" \
		--query 'Addresses[].AllocationId' --output text)" || return 1
	out+=" $(aws eks --region "$r" list-clusters \
		--query "clusters[?@=='natterjack-e2e-$1']" --output text)" || return 1
	tr -s '[:space:]' ' ' <<<"$out" | xargs
}

only_vpcs_left() { # → the VPC ids in the state, if VPCs are all it holds
	terraform -chdir=test/eks state pull | jq -r '
		[.resources[]? | select(.mode == "managed")] as $m
		| if ($m | length) > 0 and ($m | all(.type == "aws_vpc"))
		  then $m[].instances[].attributes.id else empty end'
}

clear_vpc() { # vpc id, region: list, then delete, what is left in it
	local vpc="$1" r="$2" in="Name=vpc-id,Values=$1" id
	local -a ec2=(aws ec2 --region "$r")
	echo "left in $vpc:"
	"${ec2[@]}" describe-network-interfaces --filters "$in" --output text \
		--query 'NetworkInterfaces[].[NetworkInterfaceId,Status,InterfaceType,RequesterManaged,Description]' || true
	"${ec2[@]}" describe-instances --filters "$in" --output text \
		--query 'Reservations[].Instances[].[InstanceId,State.Name]' || true
	aws elbv2 --region "$r" describe-load-balancers --output text \
		--query "LoadBalancers[?VpcId=='$vpc'].[LoadBalancerArn]" || true
	"${ec2[@]}" describe-vpc-endpoints --filters "$in" --output text \
		--query 'VpcEndpoints[].[VpcEndpointId,ServiceName]' || true
	"${ec2[@]}" describe-security-groups --filters "$in" --output text \
		--query "SecurityGroups[?GroupName!='default'].[GroupId,GroupName]" || true
	"${ec2[@]}" describe-route-tables --filters "$in" --output text \
		--query 'RouteTables[?!(Associations[?Main])].[RouteTableId]' || true
	"${ec2[@]}" describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" --output text \
		--query 'InternetGateways[].[InternetGatewayId]' || true
	"${ec2[@]}" describe-egress-only-internet-gateways --output text \
		--query "EgressOnlyInternetGateways[?Attachments[?VpcId=='$vpc']].[EgressOnlyInternetGatewayId]" || true
	"${ec2[@]}" describe-subnets --filters "$in" --output text --query 'Subnets[].[SubnetId]' || true

	for id in $("${ec2[@]}" describe-vpc-endpoints --filters "$in" --query 'VpcEndpoints[].VpcEndpointId' --output text); do
		echo "deleting endpoint $id"
		"${ec2[@]}" delete-vpc-endpoints --vpc-endpoint-ids "$id" >/dev/null || true
	done
	for id in $("${ec2[@]}" describe-network-interfaces --filters "$in" Name=status,Values=available \
		Name=requester-managed,Values=false --query 'NetworkInterfaces[].NetworkInterfaceId' --output text); do
		echo "deleting interface $id"
		"${ec2[@]}" delete-network-interface --network-interface-id "$id" || true
	done
	# Rules can name other groups, which then cannot go: empty every group first.
	local groups
	groups="$("${ec2[@]}" describe-security-groups --filters "$in" \
		--query "SecurityGroups[?GroupName!='default'].GroupId" --output text)"
	local -a rules
	local way
	for id in $groups; do
		for way in ingress egress; do
			read -r -a rules < <("${ec2[@]}" describe-security-group-rules --filters "Name=group-id,Values=$id" \
				--query "SecurityGroupRules[?IsEgress==\`$([[ $way == egress ]] && echo true || echo false)\`].SecurityGroupRuleId" \
				--output text)
			((${#rules[@]})) || continue
			"${ec2[@]}" "revoke-security-group-$way" --group-id "$id" \
				--security-group-rule-ids "${rules[@]}" >/dev/null || true
		done
	done
	for id in $groups; do
		echo "deleting security group $id"
		"${ec2[@]}" delete-security-group --group-id "$id" || true
	done
	for id in $("${ec2[@]}" describe-route-tables --filters "$in" \
		--query 'RouteTables[?!(Associations[?Main])].RouteTableId' --output text); do
		echo "deleting route table $id"
		"${ec2[@]}" delete-route-table --route-table-id "$id" || true
	done
	for id in $("${ec2[@]}" describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" \
		--query 'InternetGateways[].InternetGatewayId' --output text); do
		echo "deleting internet gateway $id"
		"${ec2[@]}" detach-internet-gateway --internet-gateway-id "$id" --vpc-id "$vpc" || true
		"${ec2[@]}" delete-internet-gateway --internet-gateway-id "$id" || true
	done
	for id in $("${ec2[@]}" describe-egress-only-internet-gateways \
		--query "EgressOnlyInternetGateways[?Attachments[?VpcId=='$vpc']].EgressOnlyInternetGatewayId" --output text); do
		echo "deleting egress-only internet gateway $id"
		"${ec2[@]}" delete-egress-only-internet-gateway --egress-only-internet-gateway-id "$id" >/dev/null || true
	done
	for id in $("${ec2[@]}" describe-subnets --filters "$in" --query 'Subnets[].SubnetId' --output text); do
		echo "deleting subnet $id"
		"${ec2[@]}" delete-subnet --subnet-id "$id" || true
	done
}

reap() { # run id
	local id="$1" region
	region="$(region_of "$id")"
	export TF_VAR_run_id="$id" TF_VAR_region="$region" REGION="$region" AWS_REGION="$region"
	TF_VAR_ip_family=ipv4 TF_VAR_node_os=al2023
	[[ "$id" == *-v6* ]] && TF_VAR_ip_family=ipv6
	[[ "$id" == *-br ]] && TF_VAR_node_os=bottlerocket
	export TF_VAR_ip_family TF_VAR_node_os
	# Destroy reads every resource from the state; the endpoint's allow list
	# only has to be valid.
	export TF_VAR_api_allowed_cidrs='["192.0.2.1/32"]'

	cat >test/eks/backend_override.tf <<EOF
terraform {
  backend "s3" {
    bucket       = "$STATE_BUCKET"
    key          = "runs/$id.tfstate"
    region       = "$STATE_REGION"
    encrypt      = true
    use_lockfile = true
  }
}
EOF
	terraform -chdir=test/eks init -input=false -reconfigure >/dev/null
	# The run has finished and only one reaper runs at a time, so a lock on
	# its state is one a destroy left when it died (its credentials expired,
	# say): release it, or every attempt below fails on it.
	local lock
	if lock="$(aws s3 cp --region "$STATE_REGION" "s3://$STATE_BUCKET/runs/$id.tfstate.tflock" - 2>/dev/null |
		jq -r '.ID // empty')" && [[ -n "$lock" ]]; then
		echo "releasing the lock $lock that a destroy of $id left"
		terraform -chdir=test/eks force-unlock -force "$lock" || return 1
	fi
	local attempt vpc
	for attempt in 1 2 3; do
		./hack/eks-e2e-sweep.sh
		terraform -chdir=test/eks destroy -input=false -auto-approve && break
		echo "destroy attempt $attempt for $id failed; sweeping and retrying" >&2
		[[ $attempt == 3 ]] && return 1
		# Once Terraform has destroyed all it made but the VPC, whatever is
		# left in the VPC was made by something else and holds it up.
		for vpc in $(only_vpcs_left); do
			clear_vpc "$vpc" "$region"
		done
		sleep 60
	done

	local left
	if ! left="$(left_behind "$id" "$region")"; then
		echo "$id: could not check what is left in $region" >&2
		return 1
	fi
	if [[ -n "$left" ]]; then
		echo "$id: still tagged in $region: $left" >&2
		return 1
	fi
	echo "$id: nothing tagged with the run is left in $region"
}

while read -r key; do
	[[ "$key" == runs/*.tfstate ]] || continue
	id="${key#runs/}"
	id="${id%.tfstate}"
	if [[ ! "$id" =~ ^gh([0-9]+)-([0-9]+)(-v6)?(-br)?$ ]]; then
		echo "$id: not a CI run id; left alone"
		continue
	fi
	run="${BASH_REMATCH[1]}" try="${BASH_REMATCH[2]}"

	if ! managed="$(aws s3 cp --region "$STATE_REGION" "s3://$STATE_BUCKET/$key" - |
		jq '[.resources[]? | select(.mode == "managed")] | length')"; then
		echo "$id: could not read its state" >&2
		failed+=("$id")
		continue
	fi
	((managed > 0)) || continue

	if ! status="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/attempts/$try" --jq .status)"; then
		echo "$id: could not read its run attempt" >&2
		failed+=("$id")
		continue
	fi
	if [[ "$status" != completed ]]; then
		echo "$id: $managed resources, but its run attempt is $status; left alone"
		continue
	fi

	echo "::group::$id: $managed resources left by a finished run; destroying"
	reap "$id" || failed+=("$id")
	echo "::endgroup::"
done < <(aws s3api list-objects-v2 --region "$STATE_REGION" --bucket "$STATE_BUCKET" \
	--prefix runs/ --query 'Contents[].Key' --output text | tr '\t' '\n')

if ((${#failed[@]})); then
	echo "could not clean up: ${failed[*]}" >&2
	exit 1
fi
echo "no finished run has resources left"
