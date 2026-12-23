#!/usr/bin/env bash
# Builds and pushes one release: the controller, agent and CLI images for
# amd64 and arm64 on a base pinned by digest, each with an SPDX SBOM
# attached, then the chart with its image references pinned to those
# digests, and the CLI archives for every OS. Copies the images, their
# SBOMs and the chart by digest to each registry in COPY_TO. Writes what it
# pushed to $OUT/release.json for the signing and attestation steps.
#
# Usage: VERSION=v1.2.3 REGISTRY=ghcr.io/tessarac-llc COPY_TO=quay.io/tessarac OUT=dist hack/release.sh
# PLAIN_HTTP=1 pushes the chart over HTTP (a local test registry).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
: "${VERSION:?VERSION is required, for example v1.2.3}"
: "${REGISTRY:?REGISTRY is required, for example ghcr.io/tessarac-llc}"
: "${OUT:?OUT is required}"
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
[[ "$VERSION" =~ $semver ]] || {
	echo "VERSION $VERSION is not vMAJOR.MINOR.PATCH[-PRERELEASE]" >&2
	exit 1
}
chart_version="${VERSION#v}"
# Checked before anything is pushed.
for dst in ${COPY_TO:-}; do
	[[ "$dst" != "$REGISTRY" && "$dst" =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$ ]] || {
		echo "COPY_TO entry '$dst' is not a registry prefix other than $REGISTRY" >&2
		exit 1
	}
done
mkdir -p "$OUT"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The base pinned in .ko.yaml, which the pull request's image scan built
# on too, once its signature checks.
"$root/hack/base-image.sh" verify
KO_DEFAULTBASEIMAGE="$("$root/hack/base-image.sh" ref)"
export KO_DEFAULTBASEIMAGE VERSION GOWORK=off
echo "base image $KO_DEFAULTBASEIMAGE"

# component=repository:main package. The CLI image runs the chart's doctor test.
declare -A ref
for spec in controller=natterjack-controller:./cmd/controller agent=natterjack-agent:./cmd/agent \
	cli=natterjack:./cmd/natterjack; do
	c="${spec%%=*}" repo="${spec#*=}"
	pkg="${repo#*:}" repo="$REGISTRY/${repo%%:*}"
	out="$(cd "$root" && KO_DOCKER_REPO="$repo" ko build --bare --sbom=spdx --tags "$VERSION" "$pkg")"
	# ko prints repo:tag@digest; keep the digest only.
	ref[$c]="$repo@${out##*@}"
	[[ "${ref[$c]}" == "$repo@sha256:"* ]] || {
		echo "ko printed an unexpected reference for $c: ${ref[$c]}" >&2
		exit 1
	}
	echo "$c ${ref[$c]}"
done

cp -R "$root/charts/natterjack" "$work/natterjack"
python3 -I - "$work/natterjack/values.yaml" "${ref[controller]}" "${ref[agent]}" "${ref[cli]}" <<'PY'
import sys
# Pin each component's image to the repository and digest just pushed.
path = sys.argv[1]
want = {}
for section, ref in (("controller", sys.argv[2]), ("agent", sys.argv[3]), ("doctor", sys.argv[4])):
    repo, digest = ref.split("@")
    want[section] = {"repository": repo, "digest": digest}
out, section = [], None
for line in open(path):
    if line[:1].isalpha():
        section = line.split(":")[0]
    key = line.strip().split(":")[0]
    if section in want and line.startswith("    ") and not line.startswith("     ") and key in want[section]:
        line = "    %s: %s\n" % (key, want[section].pop(key))
    out.append(line)
missing = {s: sorted(k) for s, k in want.items() if k}
if missing:
    sys.exit(f"values.yaml has no image field for {missing}")
open(path, "w").writelines(out)
PY
# helm writes each file's modification time into the archive, and helm push
# stamps the chart's OCI manifest with the archive's own
# (org.opencontainers.image.created). Stamp them all with the commit's time:
# the same commit then pushes the same chart digest, so a rerun of a release
# finds its copies already in place rather than a different chart.
epoch="$(git -C "$root" log -1 --format=%ct)"
stamp() { # stamp PATH: set PATH, and every file under it, to the commit's time
	python3 -I -c '
import os, sys
root, t = sys.argv[1], int(sys.argv[2])
for d, _, files in os.walk(root):
    for f in files:
        os.utime(os.path.join(d, f), (t, t))
    os.utime(d, (t, t))
os.utime(root, (t, t))
' "$1" "$epoch"
}
stamp "$work/natterjack"
helm package "$work/natterjack" --version "$chart_version" --app-version "$VERSION" -d "$work" >/dev/null
# Every image reference pins a digest, and there are three images: the agent's
# appears twice, in its init container and its container.
images="$(helm template check "$work/natterjack-$chart_version.tgz" --set clusterName=x --set controller.aws.region=us-east-1 |
	sed -n 's/^ *image: *//p')"
[[ -n "$images" ]] && ! grep -qv "@sha256:" <<<"$images" && [[ "$(sort -u <<<"$images" | wc -l | tr -d ' ')" == 3 ]] || {
	echo "the packaged chart does not pin all three images by digest: $(tr '\n' ' ' <<<"$images")" >&2
	exit 1
}
stamp "$work/natterjack-$chart_version.tgz"
# The created time is written in the local zone: UTC on every machine.
push="$(TZ=UTC helm push "$work/natterjack-$chart_version.tgz" "oci://$REGISTRY/charts" ${PLAIN_HTTP:+--plain-http} 2>&1)"
chart_digest="$(sed -n 's/^Digest: *//p' <<<"$push")"
[[ "$chart_digest" == sha256:* ]] || {
	echo "helm push printed no digest: $push" >&2
	exit 1
}
cp "$work/natterjack-$chart_version.tgz" "$OUT/"
echo "chart $REGISTRY/charts/natterjack:$chart_version@$chart_digest"

# The same release in each registry of COPY_TO, copied by digest: the same
# bytes under the same digests, so the chart's pins hold and a signature
# check means the same thing whichever registry serves them. A tag that
# already names a different digest is a release that was published
# differently before: stop rather than overwrite it. Each copy must then
# pull without credentials, since a registry that made a new repository
# private would otherwise publish a release nobody can install.
declare -A copied
anon="$work/anonymous"
mkdir -p "$anon"
copy() { # copy SOURCE@DIGEST DESTINATION_REPOSITORY TAG
	local digest="${1##*@}" have err
	if have="$(crane digest "$2:$3" 2>"$work/digest.err")"; then
		[[ "$have" == "$digest" ]] || {
			echo "$2:$3 is already $have, not $digest" >&2
			exit 1
		}
	else
		# Only a registry that says the tag is not there gets a copy: any
		# other failure (a 5xx, a timeout) could be hiding a release.
		err="$(cat "$work/digest.err")"
		grep -qE 'MANIFEST_UNKNOWN|NAME_UNKNOWN|status code 404' <<<"$err" || {
			echo "cannot tell whether $2:$3 exists: $err" >&2
			exit 1
		}
		crane copy "$1" "$2:$3"
	fi
	[[ "$(DOCKER_CONFIG="$anon" crane digest "$2@$digest")" == "$digest" ]] || {
		echo "$2@$digest does not pull anonymously" >&2
		exit 1
	}
}
for dst in ${COPY_TO:-}; do
	for c in controller agent cli; do
		src="${ref[$c]}" digest="${ref[$c]##*@}"
		repo="$dst/${src#"$REGISTRY/"}" repo="${repo%@*}"
		copy "$src" "$repo" "$VERSION"
		# ko attached the SBOM under the digest's tag; it travels too.
		sbom="sha256-${digest#sha256:}.sbom"
		sbom_digest="$(crane digest "${src%@*}:$sbom")"
		copy "${src%@*}@$sbom_digest" "$repo" "$sbom"
		copied[$dst.$c]="$repo@$digest"
		echo "$c ${copied[$dst.$c]}"
	done
	copy "$REGISTRY/charts/natterjack@$chart_digest" "$dst/charts/natterjack" "$chart_version"
	copied[$dst.chart]="$dst/charts/natterjack@$chart_digest"
	echo "chart ${copied[$dst.chart]}"
done
copies="$(for k in "${!copied[@]}"; do printf '%s\t%s\n' "$k" "${copied[$k]}"; done | python3 -I -c '
import json, sys
out = {}
for line in sys.stdin.read().splitlines():
    key, ref = line.split("\t")
    dst, _, component = key.rpartition(".")
    out.setdefault(dst, {})[component] = ref
print(json.dumps(out, sort_keys=True))')"

VERSION="$VERSION" OUT="$OUT" "$root/hack/cli-dist.sh"
# shellcheck disable=SC2012 # the archives' names are ours: no spaces
archives="$(cd "$OUT" && ls "natterjack_${VERSION}_"* | python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read().split()))')"

cat >"$OUT/release.json" <<JSON
{
  "version": "$VERSION",
  "base": "$KO_DEFAULTBASEIMAGE",
  "controller": "${ref[controller]}",
  "agent": "${ref[agent]}",
  "cli": "${ref[cli]}",
  "chart": "$REGISTRY/charts/natterjack@$chart_digest",
  "chartVersion": "$chart_version",
  "cliArchives": $archives,
  "copies": $copies
}
JSON
