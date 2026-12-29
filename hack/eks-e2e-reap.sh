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
	local attempt
	for attempt in 1 2 3; do
		./hack/eks-e2e-sweep.sh
		terraform -chdir=test/eks destroy -input=false -auto-approve && break
		echo "destroy attempt $attempt for $id failed; sweeping and retrying" >&2
		[[ $attempt == 3 ]] && return 1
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
