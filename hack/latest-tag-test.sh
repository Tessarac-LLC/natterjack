#!/usr/bin/env bash
# Tests hack/latest-tag.sh against two throwaway local registries (the roles
# GHCR and Quay.io play in a release), with images signed by a throwaway
# cosign key: latest follows the newest complete stable release, never a
# backport, a pre-release, an unsigned or half-copied release, and a
# registry that does not answer stops the run.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
port="${PORT:-5065}"
copy_port=$((port + 1))
registry="localhost:$port/tessarac-llc"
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
# No credential helper: an empty config, as an anonymous user has.
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG"
export COSIGN_PASSWORD=""
(cd "$work" && cosign generate-key-pair --output-key-prefix release >/dev/null 2>&1 &&
	cosign generate-key-pair --output-key-prefix other >/dev/null 2>&1)

repos=(natterjack-controller natterjack-agent natterjack)
fail() {
	printf 'FAIL: %s\n' "$*" >&2; [[ -n "${KEEP:-}" ]] && cp -R "$work" "$KEEP"
	exit 1
}
sign() { # sign REF [KEY]
	cosign sign --yes --key "$work/${2:-release}.key" --use-signing-config=false --tlog-upload=false \
		--allow-http-registry --allow-insecure-registry "$1" >/dev/null 2>&1 || fail "could not sign $1"
}
# publish VERSION [REGISTRY...]: a distinct image per repository under
# VERSION, copied by digest to each registry and signed there. With no
# registries, both.
publish() {
	local v="$1" repo f digest reg
	shift
	local regs=("$@")
	((${#regs[@]})) || regs=("$registry" "$copy_registry")
	for repo in "${repos[@]}"; do
		f="$work/$repo-$v"
		echo "$repo $v" >"$f"
		tar -cf "$f.tar" -C "$work" "${f##*/}"
		crane append -f "$f.tar" -t "$registry/$repo:$v" >/dev/null 2>&1
		digest="$(crane digest "$registry/$repo:$v")"
		for reg in "${regs[@]}"; do
			[[ "$reg" == "$registry" ]] || crane copy "$registry/$repo@$digest" "$reg/$repo:$v" >/dev/null 2>&1
			sign "$reg/$repo@$digest"
		done
	done
}
run() { # run LOG VERSION [KEY]: hack/latest-tag.sh against both registries, as VERSION's release
	VERSION="$2" REGISTRY="$registry" COPY_TO="$copy_registry" SIGNING_KEY="${3:-$work/release.pub}" PLAIN_HTTP=1 \
		"$root/hack/latest-tag.sh" >"$work/$1.log" 2>&1
}
latest_is() { # latest_is VERSION: every image's latest, in both registries, is VERSION's
	local repo reg
	for repo in "${repos[@]}"; do
		for reg in "$registry" "$copy_registry"; do
			[[ "$(crane digest "$reg/$repo:latest" 2>/dev/null)" == "$(crane digest "$registry/$repo:$1")" ]] ||
				fail "$reg/$repo:latest is not $1 ($2)"
		done
	done
}

echo "== a repository that does not exist stops the run"
if run norepo v1.0.0-rc.1; then fail "the run succeeded with no repository"; fi
grep -q "NAME_UNKNOWN" "$work/norepo.log" || fail "no repository failed for another reason: $(tail -3 "$work/norepo.log")"

echo "== only a pre-release: latest is not created"
publish v1.0.0-rc.1
run rc v1.0.0-rc.1 || fail "pre-release only: $(tail -3 "$work/rc.log")"
grep -q "no complete stable release" "$work/rc.log" || fail "pre-release only: $(tail -3 "$work/rc.log")"
crane digest "$registry/natterjack:latest" >/dev/null 2>&1 && fail "a pre-release created latest"

echo "== the first release becomes latest"
publish v1.0.0
run first v1.0.0 || fail "first release: $(tail -3 "$work/first.log")"
latest_is v1.0.0 "first release"

echo "== a rerun changes nothing"
run again v1.0.0 || fail "rerun: $(tail -3 "$work/again.log")"
[[ "$(grep -c 'already' "$work/again.log")" == 6 ]] || fail "a rerun moved a tag: $(cat "$work/again.log")"
latest_is v1.0.0 "rerun"

echo "== a newer release moves latest; versions compare as numbers"
publish v1.9.0
publish v1.10.0
run newer v1.10.0 || fail "newer release: $(tail -3 "$work/newer.log")"
latest_is v1.10.0 "v1.10.0 is newer than v1.9.0"

echo "== a backport leaves latest alone"
publish v1.9.1
run backport v1.9.1 || fail "backport: $(tail -3 "$work/backport.log")"
latest_is v1.10.0 "backport v1.9.1"

echo "== a pre-release never becomes latest"
publish v2.0.0-rc.1
run prerelease v2.0.0-rc.1 || fail "pre-release: $(tail -3 "$work/prerelease.log")"
latest_is v1.10.0 "pre-release v2.0.0-rc.1"

echo "== a newer release not yet copied is passed over"
publish v1.11.0 "$registry"
run uncopied v1.9.1 || fail "uncopied: $(tail -3 "$work/uncopied.log")"
latest_is v1.10.0 "v1.11.0 is not in the copy registry"
grep -q "v1.11.0: $copy_registry/natterjack-controller has no v1.11.0 yet" "$work/uncopied.log" ||
	fail "uncopied release passed over for another reason: $(cat "$work/uncopied.log")"
if run own-uncopied v1.11.0; then fail "v1.11.0's own run succeeded with its images not copied"; fi
grep -q "v1.11.0 is not a complete release" "$work/own-uncopied.log" ||
	fail "v1.11.0's own run failed for another reason: $(tail -3 "$work/own-uncopied.log")"
latest_is v1.10.0 "v1.11.0's own run, not copied"

echo "== a newer release not yet signed in the copy is passed over"
for repo in "${repos[@]}"; do
	crane copy "$registry/$repo:v1.11.0" "$copy_registry/$repo:v1.11.0" >/dev/null 2>&1
done
run unsigned v1.9.1 || fail "unsigned: $(tail -3 "$work/unsigned.log")"
latest_is v1.10.0 "v1.11.0 is unsigned in the copy registry"
grep -q "v1.11.0: $copy_registry/natterjack-controller@sha256:[0-9a-f]* is not signed" "$work/unsigned.log" ||
	fail "unsigned release passed over for another reason: $(cat "$work/unsigned.log")"

echo "== once signed everywhere, it becomes latest"
for repo in "${repos[@]}"; do
	sign "$copy_registry/$repo@$(crane digest "$registry/$repo:v1.11.0")"
done
run signed v1.11.0 || fail "signed: $(tail -3 "$work/signed.log")"
latest_is v1.11.0 "v1.11.0 complete"

echo "== a release signed by another key is passed over"
publish v1.12.0 "$registry"
for repo in "${repos[@]}"; do
	d="$(crane digest "$registry/$repo:v1.12.0")"
	crane copy "$registry/$repo@$d" "$copy_registry/$repo:v1.12.0" >/dev/null 2>&1
	sign "$copy_registry/$repo@$d" other
done
run otherkey v1.9.1 || fail "other key: $(tail -3 "$work/otherkey.log")"
latest_is v1.11.0 "v1.12.0 signed by another key in the copy"
if run own-otherkey v1.12.0; then fail "v1.12.0's own run succeeded signed by another key"; fi
grep -q "v1.12.0 is not a complete release" "$work/own-otherkey.log" ||
	fail "v1.12.0's own run failed for another reason: $(tail -3 "$work/own-otherkey.log")"

echo "== a release whose copy is other bytes is passed over"
publish v1.13.0 "$registry"
for repo in "${repos[@]}"; do
	crane copy "$registry/$repo:v1.0.0" "$copy_registry/$repo:v1.13.0" >/dev/null 2>&1
done
run otherbytes v1.9.1 || fail "other bytes: $(tail -3 "$work/otherbytes.log")"
latest_is v1.11.0 "v1.13.0's copy is another image"
grep -q "v1.13.0: $copy_registry/natterjack-controller:v1.13.0 is sha256:" "$work/otherbytes.log" ||
	fail "mismatched copy passed over for another reason: $(cat "$work/otherbytes.log")"

echo "== one image missing a release holds all three back"
publish v1.14.0
crane delete "$copy_registry/natterjack-agent:v1.14.0" >/dev/null 2>&1 ||
	crane delete "$copy_registry/natterjack-agent@$(crane digest "$copy_registry/natterjack-agent:v1.14.0")" >/dev/null 2>&1
run partial v1.9.1 || fail "partial: $(tail -3 "$work/partial.log")"
latest_is v1.11.0 "v1.14.0 lacks the agent in the copy"

echo "== latest moved by hand is put back"
crane tag "$registry/natterjack@$(crane digest "$registry/natterjack:v1.0.0")" latest >/dev/null 2>&1
run handmoved v1.11.0 || fail "hand-moved: $(tail -3 "$work/handmoved.log")"
latest_is v1.11.0 "latest moved by hand"

echo "== a signature check that cannot answer stops the run, never falls back"
# A broken check must not read as "v1.11.0 is unsigned" and send latest back
# to v1.10.0.
if run nocheck v1.9.1 "$work/missing.pub"; then fail "the run succeeded with no way to check signatures"; fi
grep -q "cannot tell whether .* is signed" "$work/nocheck.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/nocheck.log")"
latest_is v1.11.0 "a failed signature check"

echo "== a copy registry that does not answer stops the run"
down="localhost:$((port + 2))/tessarac"
if VERSION=v1.9.1 REGISTRY="$registry" COPY_TO="$down" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/down.log" 2>&1; then
	fail "the run succeeded with $down not answering"
fi
grep -q "cannot tell whether $down/natterjack-controller:" "$work/down.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/down.log")"

echo "== a source registry that does not answer stops the run"
if VERSION=v1.9.1 REGISTRY="$down" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 "$root/hack/latest-tag.sh" >"$work/srcdown.log" 2>&1; then
	fail "the run succeeded with the source registry not answering"
fi

echo "== bad settings are refused"
for env in "VERSION=v1.9.1 SIGNER=x SIGNING_KEY=$work/release.pub" "VERSION=v1.9.1" "SIGNING_KEY=$work/release.pub" \
	"VERSION=1.9.1 SIGNING_KEY=$work/release.pub" "VERSION=v1.9 SIGNING_KEY=$work/release.pub" \
	"VERSION=v1.9.1 COPY_TO=$registry SIGNING_KEY=$work/release.pub" "VERSION=v1.9.1 COPY_TO=Quay.io/Tessarac SIGNING_KEY=$work/release.pub"; do
	# shellcheck disable=SC2086 # each case is a list of assignments
	if env REGISTRY="$registry" PLAIN_HTTP=1 $env "$root/hack/latest-tag.sh" >"$work/bad.log" 2>&1; then
		fail "accepted: $env"
	fi
done
latest_is v1.11.0 "after the refused runs"

echo "PASS"
