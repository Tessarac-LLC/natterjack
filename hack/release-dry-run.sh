#!/usr/bin/env bash
# Runs hack/release.sh against a throwaway local registry and checks what a
# user would pull: multi-arch images with SBOMs and stamped versions, a
# chart that installs exactly those images, reproducible CLI archives, and
# the same digests in a second registry (the role quay.io plays in a real
# release), which a rerun never overwrites.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
port="${PORT:-5055}"
registry="localhost:$port/tessarac-llc"
copy_port=$((port + 1))
copy_registry="localhost:$copy_port/tessarac"
crane registry serve --address "127.0.0.1:$port" >"$work/registry.log" 2>&1 &
server=$!
crane registry serve --address "127.0.0.1:$copy_port" >"$work/copy-registry.log" 2>&1 &
copy_server=$!
trap 'kill $server $copy_server 2>/dev/null || true; rm -rf "$work"' EXIT
for p in "$port" "$copy_port"; do
	for _ in $(seq 50); do
		curl -fsS "http://127.0.0.1:$p/v2/" >/dev/null 2>&1 && break
		sleep 0.2
	done
done

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

VERSION=v0.0.0-dryrun.1 REGISTRY="$registry" COPY_TO="$copy_registry" OUT="$work/out" PLAIN_HTTP=1 "$root/hack/release.sh"
release="$work/out/release.json"
get() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$release" "$1"; }
copied() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["copies"][sys.argv[2]][sys.argv[3]])' "$release" "$copy_registry" "$1"; }

for c in controller agent cli; do
	ref="$(get "$c")"
	echo "== $c $ref"
	platforms="$(crane manifest "$ref" | python3 -I -c 'import json,sys; print(" ".join(sorted(m["platform"]["architecture"] for m in json.load(sys.stdin)["manifests"] if m["platform"]["os"] == "linux")))')"
	[[ "$platforms" == "amd64 arm64" ]] || fail "$c is built for '$platforms', not amd64 and arm64"
	sbom="${ref%@*}:sha256-${ref##*sha256:}.sbom"
	crane manifest "$sbom" >/dev/null || fail "$c has no SBOM at $sbom"
	# The release string exists nowhere in the image but the stamped binary.
	crane export --platform linux/amd64 "$ref" "$work/$c.tar"
	grep -aq v0.0.0-dryrun.1 "$work/$c.tar" ||
		fail "$c is not stamped with its release"
	grep -q '"architecture":"arm64"' <<<"$(crane config --platform linux/arm64 "$ref")" || fail "$c arm64 image is not arm64"
done

echo "== chart"
mkdir -p "$work/pull"
helm pull "oci://$registry/charts/natterjack" --version 0.0.0-dryrun.1 --plain-http -d "$work/pull" >/dev/null
rendered="$(helm template e2e "$work/pull/natterjack-0.0.0-dryrun.1.tgz" --set clusterName=x --set controller.aws.region=us-east-1)"
grep -qF "image: $(get controller)" <<<"$rendered" || fail "the chart does not install the released controller"
grep -qF "image: $(get agent)" <<<"$rendered" || fail "the chart does not install the released agent"
grep -qF "image: $(get cli)" <<<"$rendered" || fail "the chart's doctor test does not run the released CLI"
grep -qx "appVersion: v0.0.0-dryrun.1" <<<"$(helm show chart "$work/pull/natterjack-0.0.0-dryrun.1.tgz")" || fail "chart appVersion is not the release"

echo "== copies in $copy_registry"
for c in controller agent cli chart; do
	ref="$(get "$c")" copy="$(copied "$c")"
	[[ "$copy" == "$copy_registry/${ref#"$registry/"}" ]] || fail "$c was copied to $copy, not beside $ref"
	[[ "$(crane digest "$copy")" == "${ref##*@}" ]] || fail "$copy is not the digest released"
done
for c in controller agent cli; do
	copy="$(copied "$c")"
	# The index's digest matching proves the index came along, not the
	# manifests it names: fetch each architecture's manifest and config
	# from the copy.
	for arch in amd64 arm64; do
		[[ "$(crane digest --platform "linux/$arch" "$copy")" == "$(crane digest --platform "linux/$arch" "$(get "$c")")" ]] ||
			fail "$copy has no linux/$arch image, or another one"
		crane config --platform "linux/$arch" "$copy" >/dev/null || fail "$copy's linux/$arch config did not come along"
	done
	sbom="${copy%@*}:sha256-${copy##*sha256:}.sbom"
	[[ "$(crane digest "$sbom")" == "$(crane digest "$(get "$c" | sed 's/@.*//'):sha256-${copy##*sha256:}.sbom")" ]] ||
		fail "$c's SBOM is not at $sbom"
	crane manifest "${copy%@*}:v0.0.0-dryrun.1" >/dev/null || fail "$c has no release tag in $copy_registry"
done
mkdir -p "$work/pull-copy"
helm pull "oci://$copy_registry/charts/natterjack" --version 0.0.0-dryrun.1 --plain-http -d "$work/pull-copy" >/dev/null
cmp -s "$work/pull/natterjack-0.0.0-dryrun.1.tgz" "$work/pull-copy/natterjack-0.0.0-dryrun.1.tgz" ||
	fail "the chart in $copy_registry is not the chart released"

echo "== CLI archives"
want=6
[[ "$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["cliArchives"]))' "$release")" == "$want" ]] ||
	fail "release.json does not list $want CLI archives"
# Built again from the same commit, every archive is byte-identical.
VERSION=v0.0.0-dryrun.1 OUT="$work/again" "$root/hack/cli-dist.sh" >/dev/null
for f in "$work"/again/*; do
	cmp -s "$f" "$work/out/${f##*/}" || fail "${f##*/} is not reproducible"
done
host="$(go env GOOS)_$(go env GOARCH)"
mkdir -p "$work/cli"
tar -xzf "$work/out/natterjack_v0.0.0-dryrun.1_$host.tar.gz" -C "$work/cli"
[[ "$("$work/cli/natterjack_v0.0.0-dryrun.1_$host/natterjack" version)" == v0.0.0-dryrun.1 ]] ||
	fail "the $host CLI does not report its release"
for f in LICENSE NOTICE; do
	[[ -f "$work/cli/natterjack_v0.0.0-dryrun.1_$host/$f" ]] || fail "the $host archive has no $f"
done

echo "== a rerun publishes the same digests"
# A publish job that fails after the copies (signing, attesting) is rerun:
# the rerun must push the same images, SBOMs and chart, so it finds them
# already copied and finishes.
VERSION=v0.0.0-dryrun.1 REGISTRY="$registry" COPY_TO="$copy_registry" OUT="$work/again-release" PLAIN_HTTP=1 \
	"$root/hack/release.sh" >"$work/again-release.log" 2>&1 ||
	fail "a rerun of the same release failed: $(grep -v '^[0-9]\{4\}/' "$work/again-release.log" | tail -3)"
for k in controller agent cli chart; do
	[[ "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$work/again-release/release.json" "$k")" == "$(get "$k")" ]] ||
		fail "a rerun pushed $k under another digest"
done
cmp -s <(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["copies"])' "$work/again-release/release.json") \
	<(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["copies"])' "$release") ||
	fail "a rerun recorded other copies"
# The chart's created time is UTC, so a push from a machine in another zone
# gives the same digest.
[[ "$(crane manifest "$(get chart)" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["annotations"]["org.opencontainers.image.created"])')" == *Z ]] ||
	fail "the chart's created time is not UTC"

echo "== a copy registry that does not answer stops the release"
# A registry that fails, rather than saying a tag is not there, may hold a
# release under that tag: never copy over it blind.
down="localhost:$((port + 2))/tessarac"
if VERSION=v0.0.0-dryrun.1 REGISTRY="$registry" COPY_TO="$down" OUT="$work/down" PLAIN_HTTP=1 \
	"$root/hack/release.sh" >"$work/down.log" 2>&1; then
	fail "a release copied to $down, which does not answer"
fi
grep -q "cannot tell whether $down/natterjack-controller:v0.0.0-dryrun.1 exists" "$work/down.log" ||
	fail "the release failed for another reason: $(grep -v '^[0-9]\{4\}/' "$work/down.log" | tail -3)"

echo "== a rerun never overwrites a release in the copy"
# Point the copy's controller tag at other bytes, as a registry holding a
# different release under the same tag would, then publish again: the
# release must stop rather than replace it.
crane copy "$(copied agent)" "$copy_registry/natterjack-controller:v0.0.0-dryrun.1"
if VERSION=v0.0.0-dryrun.1 REGISTRY="$registry" COPY_TO="$copy_registry" OUT="$work/rerun" PLAIN_HTTP=1 \
	"$root/hack/release.sh" >"$work/rerun.log" 2>&1; then
	fail "a rerun replaced a different release in $copy_registry"
fi
grep -q "natterjack-controller:v0.0.0-dryrun.1 is already" "$work/rerun.log" ||
	fail "the rerun failed for another reason: $(tail -3 "$work/rerun.log")"
[[ "$(crane digest "$copy_registry/natterjack-controller:v0.0.0-dryrun.1")" == "$(crane digest "$(copied agent)")" ]] ||
	fail "the rerun changed the copy's tag"
for bad in "$registry" "quay.io" "Quay.io/Tessarac"; do
	if VERSION=v0.0.0-dryrun.1 REGISTRY="$registry" COPY_TO="$bad" OUT="$work/bad" PLAIN_HTTP=1 \
		"$root/hack/release.sh" >"$work/bad.log" 2>&1; then
		fail "COPY_TO=$bad was accepted"
	fi
	grep -q "is not a registry prefix" "$work/bad.log" || fail "COPY_TO=$bad failed for another reason: $(tail -3 "$work/bad.log")"
done

echo "PASS"
