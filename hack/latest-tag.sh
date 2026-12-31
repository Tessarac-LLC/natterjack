#!/usr/bin/env bash
# Points the latest tag of the controller, agent and CLI images, in REGISTRY
# and in each registry of COPY_TO, at the newest release that is complete:
# the highest vMAJOR.MINOR.PATCH (never a pre-release) whose three images
# carry that version in every registry under the same digest, each copy
# signed by the release workflow for that tag and carrying its SLSA build
# provenance. All three images move to the same release.
#
# It reconciles rather than promotes its own release: a backport (v1.2.9
# after v1.3.0) or a pre-release leaves latest alone, and a newer release
# whose publish has not copied, signed and attested its images is passed
# over.
# Version tags are never moved; only latest is.
#
# latest never moves below a release it names now, in any image or registry
# (the floor). cosign reports a signature it could not fetch (a registry
# answering 503) as "no signatures found", and a copy tag deleted in one
# registry looks like a release not yet copied: either can pass a newer
# release over, but can only hold latest, never send it back. The run fails,
# leaving latest as it is, when: a registry gives any error but "not there";
# a latest names no release tag (unless VERSION is complete and the newest
# release, which then replaces it); the floor's release no longer checks as
# complete and no newer release does; VERSION, a stable release this run
# publishes, is not complete by now; a tag cannot be written; or a latest
# this run wrote does not pull without credentials. Two runs may move latest
# at once: each
# re-reads a latest just
# before moving it and starts over if another run moved it, and after its
# writes checks everything again from scratch, so the last run to finish
# either finds every latest on the newest complete release or fixes it, and
# fails rather than give up silently after five attempts.
#
# Usage: VERSION=v1.2.3 REGISTRY=ghcr.io/tessarac-llc COPY_TO=quay.io/tessarac \
#   SIGNER=https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/ hack/latest-tag.sh
# SIGNER is the signing certificate's identity without the tag. A test
# passes SIGNING_KEY (a cosign public key) instead, and PLAIN_HTTP=1 for a
# local registry. DRY_RUN=1 reports where latest belongs and moves nothing.
set -euo pipefail

: "${VERSION:?VERSION is required, for example v1.2.3}"
: "${REGISTRY:?REGISTRY is required, for example ghcr.io/tessarac-llc}"
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
[[ "$VERSION" =~ $semver ]] || {
	echo "VERSION $VERSION is not vMAJOR.MINOR.PATCH[-PRERELEASE]" >&2
	exit 1
}
if [[ -n "${SIGNER:-}" && -n "${SIGNING_KEY:-}" ]] || [[ -z "${SIGNER:-}" && -z "${SIGNING_KEY:-}" ]]; then
	echo "set exactly one of SIGNER (the release workflow's identity) and SIGNING_KEY" >&2
	exit 1
fi
repos=(natterjack-controller natterjack-agent natterjack)
registries=("$REGISTRY")
for dst in ${COPY_TO:-}; do
	[[ "$dst" != "$REGISTRY" && "$dst" =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$ ]] || {
		echo "COPY_TO entry '$dst' is not a registry prefix other than $REGISTRY" >&2
		exit 1
	}
	registries+=("$dst")
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
anon="$work/anonymous"
mkdir -p "$anon"
insecure=()
[[ -n "${PLAIN_HTTP:-}" ]] && insecure=(--allow-http-registry --allow-insecure-registry)

# Stable versions in the source registry, newest first. A listing that fails
# stops the run: an empty answer would otherwise read as "no release".
versions() { # versions REPOSITORY
	crane ls "$1" | python3 -I -c '
import re, sys
stable = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
found = [t for t in sys.stdin.read().split() if stable.match(t)]
found.sort(key=lambda t: tuple(int(n) for n in stable.match(t).groups()), reverse=True)
print("\n".join(found))'
}

# signed REF VERSION: the release workflow for VERSION signed REF. Returns 1
# when REF has no such signature and exits 2 when cosign could not tell.
signed() {
	local how
	if [[ -n "${SIGNING_KEY:-}" ]]; then
		how=(--key "$SIGNING_KEY" --insecure-ignore-tlog=true)
	else
		how=(--certificate-identity "$SIGNER$2" --certificate-oidc-issuer https://token.actions.githubusercontent.com)
	fi
	cosign verify "${how[@]}" "${insecure[@]}" "$1" >/dev/null 2>"$work/verify.err" && return 0
	grep -qE 'no signatures found|no matching signatures|no matching attestations' "$work/verify.err" && return 1
	echo "cannot tell whether $1 is signed: $(tail -1 "$work/verify.err")" >&2
	exit 2
}

# attested REF VERSION: REF carries SLSA build provenance from the release
# workflow for VERSION. Returns 1 when it has none and exits 2 when cosign
# could not tell.
attested() {
	local how
	if [[ -n "${SIGNING_KEY:-}" ]]; then
		how=(--key "$SIGNING_KEY" --insecure-ignore-tlog=true)
	else
		how=(--certificate-identity "$SIGNER$2" --certificate-oidc-issuer https://token.actions.githubusercontent.com)
	fi
	cosign verify-attestation --type https://slsa.dev/provenance/v1 "${how[@]}" "${insecure[@]}" "$1" \
		>/dev/null 2>"$work/verify.err" && return 0
	# Absent, as far as cosign can tell. A fetch error can read the same way
	# (see signed()); the floor keeps that from moving latest back.
	grep -qE 'no matching attestations|no attestations found|none of the attestations matched the predicate type' \
		"$work/verify.err" && return 1
	echo "cannot tell whether $1 carries provenance: $(tail -1 "$work/verify.err")" >&2
	exit 2
}

# complete VERSION: prints each repository's digest when every image carries
# VERSION in every registry under one digest, signed and attested there. Returns 1 for an
# incomplete release and exits 2 when a registry gives no answer.
complete() {
	local v="$1" repo reg digest have err
	for repo in "${repos[@]}"; do
		digest=""
		for reg in "${registries[@]}"; do
			if ! have="$(crane digest "$reg/$repo:$v" 2>"$work/digest.err")"; then
				err="$(cat "$work/digest.err")"
				# Not there yet is an incomplete release; anything else (a 5xx,
				# a timeout) is not an answer.
				grep -qE 'MANIFEST_UNKNOWN|NAME_UNKNOWN|status code 404' <<<"$err" || {
					echo "cannot tell whether $reg/$repo:$v exists: $err" >&2
					exit 2
				}
				echo "$v: $reg/$repo has no $v tag" >&2
				return 1
			fi
			: "${digest:=$have}"
			[[ "$have" == "$digest" ]] || {
				echo "$v: $reg/$repo:$v is $have, not $digest as in $REGISTRY" >&2
				return 1
			}
			if ! signed "$reg/$repo@$digest" "$v"; then
				echo "$v: $reg/$repo@$digest is not signed by the $v release: $(tail -1 "$work/verify.err")" >&2
				return 1
			fi
			if ! attested "$reg/$repo@$digest" "$v"; then
				echo "$v: $reg/$repo@$digest has no build provenance from the $v release: $(tail -1 "$work/verify.err")" >&2
				return 1
			fi
		done
		echo "$repo $digest"
	done
}

# below A B: version A is lower than version B (both vMAJOR.MINOR.PATCH).
below() {
	python3 -I -c '
import sys
key = lambda t: tuple(int(n) for n in t[1:].split("-")[0].split("."))
sys.exit(0 if key(sys.argv[1]) < key(sys.argv[2]) else 1)' "$1" "$2"
}

# latest_of REPOSITORY: the digest latest names, or nothing when there is no
# latest yet. Any other error stops the run.
latest_of() {
	local have err
	if have="$(crane digest "$1:latest" 2>"$work/latest.err")"; then
		echo "$have"
		return
	fi
	err="$(cat "$work/latest.err")"
	grep -qE 'MANIFEST_UNKNOWN|NAME_UNKNOWN|status code 404' <<<"$err" || {
		echo "cannot read $1:latest: $err" >&2
		exit 2
	}
}

# Releases, newest first: the controller's stable tags in REGISTRY.
# complete() requires the other images to carry the same version.
list="$(versions "$REGISTRY/${repos[0]}")"

# The floor: the highest release any latest names now, in any image or
# registry. latest never moves below it. Each image's release tags are read
# once into a map from digest to version; any registry error ends the run.
declare -A before version_of
floor=""
for repo in "${repos[@]}"; do
	for v in $list; do
		if tagged="$(crane digest "$REGISTRY/$repo:$v" 2>"$work/tag-digest.err")"; then
			version_of[$repo@$tagged]="$v"
		elif ! grep -qE 'MANIFEST_UNKNOWN|NAME_UNKNOWN|status code 404' "$work/tag-digest.err"; then
			echo "cannot read $REGISTRY/$repo:$v: $(cat "$work/tag-digest.err")" >&2
			exit 2
		fi
	done
	for reg in "${registries[@]}"; do
		before[$reg/$repo]="$(latest_of "$reg/$repo")"
		digest="${before[$reg/$repo]}"
		[[ -n "$digest" ]] || continue
		v="${version_of[$repo@$digest]:-}"
		if [[ -z "$v" ]]; then
			# Not a release (set by hand, or its release's tags were deleted).
			# Only the newest release, once checked complete, may replace it:
			# that cannot be a move back.
			if [[ "$VERSION" != *-* && "$VERSION" == "${list%%$'\n'*}" ]]; then
				echo "$reg/$repo:latest is $digest, which no release tag names; $VERSION, the newest release, replaces it if complete"
				continue
			fi
			echo "$reg/$repo:latest is $digest, which no release tag in $REGISTRY names." >&2
			echo "The next newest release will replace it, or point it at a release by hand:" >&2
			echo "  crane tag $reg/$repo@\$(crane digest $REGISTRY/$repo:<release>) latest" >&2
			exit 1
		fi
		if [[ -z "$floor" ]] || below "$floor" "$v"; then
			floor="$v"
		fi
	done
done
[[ -n "$floor" ]] && echo "latest names $floor now"

# The newest complete release at or above the floor. complete runs in this
# shell, not a subshell, so its exit and any unexpected failure (an unset
# variable) end the run rather than reading as an incomplete release.
target=""
for v in $list; do
	[[ -n "$floor" ]] && below "$v" "$floor" && break
	rc=0
	complete "$v" >"$work/plan" || rc=$?
	case $rc in
	0) target="$v" && break ;;
	1) ;;
	*) exit "$rc" ;;
	esac
done
# The release latest names failed its own check: its copies or signatures
# changed, or the check cannot reach them. Hold latest and say so.
if [[ -z "$target" && -n "$floor" ]]; then
	echo "$floor, which latest names, no longer checks as complete (see above), and no newer release does: latest left as it is." >&2
	echo "Restore $floor's missing tags, signatures or provenance, or publish a newer release, which moves latest past it." >&2
	if [[ "$VERSION" != *-* ]] && below "$floor" "$VERSION"; then
		echo "$VERSION, this release, is not complete either (see above)." >&2
	fi
	exit 1
fi
# A stable release reaches this step only after its own images are copied and
# signed: if it is still not complete, something is wrong with it. (A
# backport below the floor is not checked here; latest never names it.)
if [[ "$VERSION" != *-* ]] && { [[ -z "$target" ]] || below "$target" "$VERSION"; }; then
	echo "$VERSION is not a complete release: its images are not all copied, signed and attested (see above)" >&2
	exit 1
fi
if [[ -z "$target" ]]; then
	echo "no complete stable release: latest left as it is"
	exit 0
fi
echo "latest is $target"
if [[ -n "${DRY_RUN:-}" ]]; then
	sed "s/^/would point latest at /" "$work/plan"
	exit 0
fi

# again ATTEMPT_REASON: run this script again from scratch, at most five
# times in all.
again() {
	local attempt="${LATEST_TAG_ATTEMPT:-1}"
	((attempt < 5)) || {
		echo "latest keeps moving under this run; giving up after $attempt attempts" >&2
		exit 1
	}
	echo "$1; checking again from scratch"
	rm -rf "$work"
	LATEST_TAG_ATTEMPT=$((attempt + 1)) exec "$0"
}

# Each latest is read again just before it moves: if another run moved it
# since this one read it, this run's plan may be stale, so it starts over.
wrote=""
while read -r repo digest; do
	for reg in "${registries[@]}"; do
		now="$(latest_of "$reg/$repo")"
		# Another run that already moved it where this one would is no reason
		# to start over.
		[[ "$now" == "${before[$reg/$repo]}" || "$now" == "$digest" ]] ||
			again "$reg/$repo:latest moved since this run read it"
		if [[ "$now" == "$digest" ]]; then
			echo "$reg/$repo:latest already $digest"
		else
			crane tag "$reg/$repo@$digest" latest 2>"$work/tag.err" || {
				echo "could not tag $reg/$repo@$digest latest: $(cat "$work/tag.err")" >&2
				exit 1
			}
			echo "$reg/$repo:latest -> $digest ($target)"
			wrote=1
		fi
		# A registry may serve the old tag for a moment after a write: three
		# tries, two seconds apart.
		for try in 1 2 3; do
			pulled="$(DOCKER_CONFIG="$anon" crane digest "$reg/$repo:latest" 2>/dev/null || true)"
			[[ "$pulled" == "$digest" ]] && break
			if ((try == 3)); then
				# Another run may have moved it since this run wrote it: then
				# start over. Only a tag that is ours, yet does not pull without
				# credentials, is a failure.
				[[ "$(latest_of "$reg/$repo")" == "$digest" ]] ||
					again "$reg/$repo:latest moved since this run wrote it"
				echo "$reg/$repo:latest does not pull anonymously as $digest (got '${pulled:-an error}')" >&2
				exit 1
			fi
			sleep 2
		done
	done
done <"$work/plan"
# Another run may have written between this run's last read and its write.
# Every run that writes checks again after its writes, so the last one to
# finish sees every write.
[[ -z "$wrote" ]] || again "moved latest to $target"
echo "every latest is on $target"
