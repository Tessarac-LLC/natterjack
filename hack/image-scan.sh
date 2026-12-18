#!/usr/bin/env bash
# Builds the release images locally, as the release does, and scans them
# before anything is published:
#   1. Trivy: known vulnerabilities in every package and binary in each
#      image; fixed HIGH or CRITICAL ones fail the scan. Any secret baked
#      into an image fails it too, at every severity.
#   2. ClamAV: malware signatures, brought up to date first, over every
#      file in each image.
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

# VERSION, when set (the release's own tag), is built into the binaries as
# the release builds it.
export KO_DOCKER_REPO=ko.local GOWORK=off VERSION="${VERSION:-v0.0.0-scan}"
# The base the release builds on, pinned in .ko.yaml: its signature first.
step "base image"
"$root/hack/base-image.sh" verify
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
	trivy_run() {
		docker run --rm --user "$(id -u):$(id -g)" -v "$work:/work:ro" -v "$work/trivy-cache:/cache" \
			-e TRIVY_CACHE_DIR=/cache -e HOME=/cache "$trivy" image --input "/work/$name.tar" \
			--exit-code 1 --no-progress --skip-version-check "$@"
	}
	if ! trivy_run --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed; then
		echo "trivy found fixed HIGH or CRITICAL vulnerabilities in $img" >&2
		status=1
	fi
	# Secrets at every severity: none belongs in an image.
	if ! trivy_run --scanners secret; then
		echo "trivy found a secret in $img" >&2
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
	# Signatures are brought up to date first, or the scan fails: the image's
	# own are as old as the image, and a scan with them would pass silently.
	# freshclam drops to a user that cannot write the image's database
	# directory, so it updates a copy as root, and clamscan reads that.
	if ! docker run --rm --platform linux/amd64 -v "$work:/scan:ro" --entrypoint sh "$clamav" -c \
		'mkdir -p /tmp/db && cp /var/lib/clamav/* /tmp/db/ 2>/dev/null
		for i in 1 2 3; do freshclam --stdout --quiet --user=root --datadir=/tmp/db && break; [ "$i" = 3 ] && { echo "freshclam could not update the signatures"; exit 2; }; sleep 15; done
		clamscan --version --database=/tmp/db
		clamscan --database=/tmp/db --infected --stdout --scan-archive=yes --alert-exceeds-max=yes \
			--max-filesize=1000M --max-scansize=4000M --max-files=100000 "/scan/fs-'"$name"'.tar"'; then
		echo "clamav flagged, or could not scan, $img" >&2
		status=1
	fi
done

[[ "$status" == 0 ]] || fail "the image scan found problems; see above"
step "PASS: ${#images[@]} images, no fixed HIGH or CRITICAL vulnerabilities, no secrets, no malware signatures (current database)"
