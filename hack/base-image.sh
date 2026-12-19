#!/usr/bin/env bash
# The images' base, cgr.dev/chainguard/static, is pinned by digest in
# .ko.yaml, so a change to it is reviewed like any other and the images a
# pull request scans are built on the base a release publishes.
#
#   hack/base-image.sh verify   check the pinned base's signature: signed by
#                               Chainguard's release workflow, through
#                               GitHub's OIDC issuer (cosign, keyless)
#   hack/base-image.sh bump     pin the base's current :latest, once its
#                               signature checks, and print the change
#   hack/base-image.sh ref      print the pinned reference
#
# A base with a fixed HIGH or CRITICAL vulnerability fails the image scan
# (hack/image-scan.sh): bump it then, and let the scan prove the new one.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
config="$root/.ko.yaml"
identity="https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
issuer="https://token.actions.githubusercontent.com"
# The base is public: an empty Docker config keeps a credential helper set
# up for cgr.dev (Chainguard's, which waits for a browser login) out of it.
DOCKER_CONFIG="$(mktemp -d)"
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
echo '{}' >"$DOCKER_CONFIG/config.json"

ref() {
	local r
	r="$(sed -n 's/^defaultBaseImage: *//p' "$config")"
	[[ "$r" =~ ^[a-z0-9./-]+@sha256:[0-9a-f]{64}$ ]] || {
		echo "defaultBaseImage in .ko.yaml is $r; want <repository>@sha256:<digest>" >&2
		exit 1
	}
	echo "$r"
}

verify() { # reference
	command -v cosign >/dev/null || {
		echo "cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2
		exit 1
	}
	cosign verify "$1" --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null || {
		echo "$1 is not signed by $identity" >&2
		exit 1
	}
	echo "base image $1: signed by Chainguard's release workflow"
}

case "${1:-}" in
ref) ref ;;
verify) verify "$(ref)" ;;
bump)
	old="$(ref)"
	repo="${old%@*}"
	digest="$(crane digest "$repo:latest")"
	verify "$repo@$digest"
	if [[ "$old" == "$repo@$digest" ]]; then
		echo "already at $repo:latest ($digest)"
		exit 0
	fi
	sed -i.bak "s|^defaultBaseImage: .*|defaultBaseImage: $repo@$digest|" "$config" && rm -f "$config.bak"
	echo "base image $old -> $repo@$digest"
	;;
*)
	echo "usage: $0 verify|bump|ref" >&2
	exit 2
	;;
esac
