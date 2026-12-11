#!/usr/bin/env bash
# Builds the release images locally, as the release does, and scans them
# before anything is published:
#   1. Trivy: known vulnerabilities in every package and binary in each
#      image; fixed HIGH or CRITICAL ones fail the scan. It also looks for
#      secrets baked into the images.
#   2. ClamAV: malware signatures over every file in each image.
# Both run from their official images, pinned by digest. Nothing is pushed.
#
# Usage: hack/image-scan.sh [platform...]   (default: linux/amd64 linux/arm64)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# Pinned scanner images: versions released at least two weeks before they
# were pinned. ClamAV's image carries the signature database of its build;
# freshclam brings it up to date when the mirror answers.
trivy="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
clamav="clamav/clamav:1.5.4@sha256:7054e3f34308c384ea43cd786ea17abf899bd44af40af9f1b099853d7a5c214e"
platforms=("$@")
[[ ${#platforms[@]} -gt 0 ]] || platforms=(linux/amd64 linux/arm64)

work="$(mktemp -d)"
mkdir -p "$work/trivy-cache"
# Cleanup must not change the result.
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work" 2>/dev/null || true' EXIT
step() { printf '\n== %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

export KO_DOCKER_REPO=ko.local GOWORK=off VERSION=v0.0.0-scan
images=()
for p in "${platforms[@]}"; do
	arch="${p#linux/}"
	for c in controller agent natterjack; do
		step "build $c for $p"
		(cd "$root" && ko build --local --platform="$p" --base-import-paths --tags "scan-$arch" "./cmd/$c" >/dev/null)
		images+=("ko.local/$c:scan-$arch")
	done
done

status=0
for img in "${images[@]}"; do
	name="${img#ko.local/}"
	name="${name//:/-}"
	step "trivy: $img"
	docker save -o "$work/$name.tar" "$img"
	# As the invoking user, so its cache is not left root-owned on Linux.
	if ! docker run --rm --user "$(id -u):$(id -g)" -v "$work:/work:ro" -v "$work/trivy-cache:/cache" -e TRIVY_CACHE_DIR=/cache -e HOME=/cache "$trivy" image \
		--input "/work/$name.tar" --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed \
		--exit-code 1 --no-progress --skip-version-check; then
		echo "trivy found fixed HIGH or CRITICAL vulnerabilities, or a secret, in $img" >&2
		status=1
	fi

	step "clamav: $img"
	# Every file of the image, as one archive, which ClamAV opens itself.
	cid="$(docker create "$img")"
	docker export -o "$work/fs-$name.tar" "$cid"
	docker rm "$cid" >/dev/null
	# clamscan exits 1 when it finds something and 2 on an error; both fail.
	# The limits are raised past the images' size, and anything beyond them
	# is reported rather than skipped.
	# ClamAV publishes its image for amd64 only; elsewhere it runs emulated.
	if ! docker run --rm --platform linux/amd64 -v "$work:/scan:ro" --entrypoint sh "$clamav" -c \
		'freshclam --stdout --quiet || echo "freshclam failed; scanning with the image'"'"'s own signatures"
		clamscan --infected --stdout --scan-archive=yes --alert-exceeds-max=yes \
			--max-filesize=1000M --max-scansize=4000M --max-files=100000 "/scan/fs-'"$name"'.tar"'; then
		echo "clamav flagged, or could not scan, $img" >&2
		status=1
	fi
done

[[ "$status" == 0 ]] || fail "the image scan found problems; see above"
step "PASS: ${#images[@]} images, no fixed HIGH or CRITICAL vulnerabilities, no secrets, no malware signatures"
