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

# A proxy in front of a registry: it answers 503 to any request whose path
# holds a string listed in $work/block (a registry outage). To stage the
# races between two releases without depending on timing, it holds a write
# of natterjack:latest for as long as $work/holdput exists, touching
# $work/held first, and every blob read (the signature checks) for as long
# as $work/slowcheck exists, touching $work/checking first; right after
# forwarding a write of natterjack:latest it writes $work/flip.body (of type
# $work/flip.type) over it, once, before answering (another run's write
# landing just after).
# A hold gives up after 120 seconds.
cat >"$work/proxy.py" <<'PY'
import http.server, os, sys, time, urllib.error, urllib.request
port, upstream, work = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
opener = urllib.request.build_opener(NoRedirect)
class Proxy(http.server.BaseHTTPRequestHandler):
    def handle_one(self):
        def hold(gate, marker):
            open(work + marker, "w").close()
            for _ in range(1200):
                if not os.path.exists(work + gate):
                    return
                time.sleep(0.1)
        if self.path.endswith("/natterjack/manifests/latest") and self.command == "PUT" and os.path.exists(work + "/holdput"):
            hold("/holdput", "/held")
        if "/blobs/" in self.path and self.command == "GET" and os.path.exists(work + "/slowcheck"):
            hold("/slowcheck", "/checking")
        blocked = open(work + "/block").read().split() if os.path.exists(work + "/block") else []
        if any(b in self.path for b in blocked):
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length") or 0)
        req = urllib.request.Request(upstream + self.path, data=self.rfile.read(n) if n else None, method=self.command,
                                     headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length")})
        try:
            r = opener.open(req)
        except urllib.error.HTTPError as e:
            r = e
        data = r.read()
        # The other run's write lands before this one is answered, so the
        # run that wrote can only read the other run's tag afterwards.
        if self.path.endswith("/natterjack/manifests/latest") and self.command == "PUT" and os.path.exists(work + "/flip.body"):
            body, kind = open(work + "/flip.body", "rb").read(), open(work + "/flip.type").read().strip()
            os.remove(work + "/flip.body")
            urllib.request.urlopen(urllib.request.Request(upstream + self.path, data=body, method="PUT",
                                                          headers={"Content-Type": kind}))
        self.send_response(r.code)
        for k, v in r.headers.items():
            if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
    do_GET = do_HEAD = do_PUT = do_POST = do_PATCH = do_DELETE = handle_one
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), Proxy).serve_forever()
PY
proxied_registry="localhost:$((port + 3))/tessarac-llc"
proxied_copy="localhost:$((port + 4))/tessarac"
python3 -I "$work/proxy.py" "$((port + 3))" "http://127.0.0.1:$port" "$work" &
proxy=$!
python3 -I "$work/proxy.py" "$((port + 4))" "http://127.0.0.1:$copy_port" "$work" &
copy_proxy=$!
trap 'kill $server $copy_server $proxy $copy_proxy 2>/dev/null || true; rm -rf "$work"' EXIT
for p in $((port + 3)) $((port + 4)); do
	for _ in $(seq 50); do
		curl -fsS "http://127.0.0.1:$p/v2/" >/dev/null 2>&1 && break
		sleep 0.2
	done
done

repos=(natterjack-controller natterjack-agent natterjack)
fail() {
	printf 'FAIL: %s\n' "$*" >&2; [[ -n "${KEEP:-}" ]] && cp -R "$work" "$KEEP"
	exit 1
}
echo '{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{"id":"test"}}}' >"$work/provenance.json"
sign_only() { # sign_only REF [KEY]: a signature, no provenance
	cosign sign --yes --key "$work/${2:-release}.key" --use-signing-config=false --tlog-upload=false \
		--allow-http-registry --allow-insecure-registry "$1" >/dev/null 2>&1 || fail "could not sign $1"
}
attest() { # attest REF [KEY]: SLSA provenance, as the release workflow attaches
	cosign attest --yes --key "$work/${2:-release}.key" --use-signing-config=false --tlog-upload=false \
		--type https://slsa.dev/provenance/v1 --predicate "$work/provenance.json" \
		--allow-http-registry --allow-insecure-registry "$1" >/dev/null 2>&1 || fail "could not attest $1"
}
sign() { # sign REF [KEY]: signed and attested, as a release publishes it
	sign_only "$@"
	attest "$@"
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
prun() { # prun LOG VERSION: run, with the copy registry behind the proxy
	VERSION="$2" REGISTRY="$registry" COPY_TO="$proxied_copy" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
		"$root/hack/latest-tag.sh" >"$work/$1.log" 2>&1
}
block_signatures() { # block_signatures VERSION: the copy registry answers 503 for VERSION's signatures
	local repo digest index m
	: >"$work/block"
	for repo in "${repos[@]}"; do
		digest="$(crane digest "$registry/$repo:$1")"
		index="$(crane manifest "$copy_registry/$repo:sha256-${digest#sha256:}")"
		for m in $(python3 -I -c 'import json,sys; print(" ".join(x["digest"] for x in json.loads(sys.argv[1])["manifests"]))' "$index"); do
			crane manifest "$copy_registry/$repo@$m" |
				python3 -I -c 'import json,sys; print("\n".join(l["digest"] for l in json.load(sys.stdin)["layers"]))' >>"$work/block"
		done
	done
	[[ -s "$work/block" ]] || fail "found no signature blobs to block for $1"
}
run() { # run LOG VERSION [KEY]: hack/latest-tag.sh against both registries, as VERSION's release
	VERSION="$2" REGISTRY="$registry" COPY_TO="$copy_registry" SIGNING_KEY="${3:-$work/release.pub}" PLAIN_HTTP=1 \
		"$root/hack/latest-tag.sh" >"$work/$1.log" 2>&1
}
latest_is() { # latest_is VERSION: every image's latest, in both registries, is VERSION's
	local repo reg want
	for repo in "${repos[@]}"; do
		for reg in "$registry" "$copy_registry"; do
			want="$(crane digest "$registry/$repo:$1")"
			[[ -n "$want" && "$(crane digest "$reg/$repo:latest" 2>/dev/null)" == "$want" ]] ||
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
grep -q "v1.11.0: $copy_registry/natterjack-controller has no v1.11.0 tag" "$work/uncopied.log" ||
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
grep -q "v1.14.0: $copy_registry/natterjack-agent has no v1.14.0 tag" "$work/partial.log" ||
	fail "partial release passed over for another reason: $(cat "$work/partial.log")"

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

echo "== an outage on a newer release's signatures holds latest"
publish v1.15.0
block_signatures v1.15.0
prun outage-backport v1.9.1 || fail "backport during an outage: $(tail -3 "$work/outage-backport.log")"
latest_is v1.11.0 "v1.15.0's signatures answer 503"
if prun outage-own v1.15.0; then fail "v1.15.0's own run succeeded with its signatures unreadable"; fi
grep -q "v1.15.0 is not a complete release" "$work/outage-own.log" ||
	fail "v1.15.0's own run failed for another reason: $(tail -3 "$work/outage-own.log")"
latest_is v1.11.0 "v1.15.0's own run during an outage"
rm "$work/block"
prun outage-over v1.15.0 || fail "after the outage: $(tail -3 "$work/outage-over.log")"
latest_is v1.15.0 "after the outage"

echo "== an outage on the current release's signatures never sends latest back"
# cosign reports the 503 as "no signatures found": without the floor this
# run would move latest back to v1.11.0 and succeed.
block_signatures v1.15.0
if prun outage-current v1.9.1; then fail "a backport succeeded with latest's own signatures unreadable"; fi
grep -q "v1.15.0, which latest names, no longer checks as complete" "$work/outage-current.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/outage-current.log")"
if prun outage-current-rc v2.0.0-rc.1; then fail "a pre-release succeeded with latest's own signatures unreadable"; fi
rm "$work/block"
latest_is v1.15.0 "an outage on the current release"

echo "== a copy tag deleted in one registry never sends latest back"
crane delete "$copy_registry/natterjack-agent:v1.15.0" >/dev/null 2>&1 ||
	crane delete "$copy_registry/natterjack-agent@$(crane digest "$copy_registry/natterjack-agent:v1.15.0")" >/dev/null 2>&1
if run deleted v2.0.0-rc.1; then fail "a run succeeded with latest's copy tag deleted"; fi
grep -q "v1.15.0, which latest names, no longer checks as complete" "$work/deleted.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/deleted.log")"
latest_is v1.15.0 "a deleted copy tag"
crane copy "$registry/natterjack-agent:v1.15.0" "$copy_registry/natterjack-agent:v1.15.0" >/dev/null 2>&1
run restored v1.15.0 || fail "restored: $(tail -3 "$work/restored.log")"
latest_is v1.15.0 "the copy tag restored"

echo "== two releases at once: the slower one does not leave latest on the older"
# Run A publishes v1.16.0. It finds v1.17.0 not yet copied, and is held
# while it checks v1.16.0's signatures; meanwhile v1.17.0 completes and run B
# moves latest to it. A must notice and start over rather than finish its
# stale plan.
publish v1.16.0
publish v1.17.0 "$registry"
rm -f "$work/checking"
: >"$work/slowcheck"
VERSION=v1.16.0 REGISTRY="$registry" COPY_TO="$proxied_copy" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/A.log" 2>&1 &
a=$!
for _ in $(seq 600); do
	[[ -e "$work/checking" ]] && break
	sleep 0.1
done
[[ -e "$work/checking" ]] || fail "run A never checked a signature: $(cat "$work/A.log")"
for repo in "${repos[@]}"; do
	d="$(crane digest "$registry/$repo:v1.17.0")"
	crane copy "$registry/$repo@$d" "$copy_registry/$repo:v1.17.0" >/dev/null 2>&1
	sign "$copy_registry/$repo@$d"
done
run B v1.17.0 || fail "run B: $(tail -3 "$work/B.log")"
rm "$work/slowcheck"
wait "$a" || fail "run A: $(tail -3 "$work/A.log")"
latest_is v1.17.0 "two releases at once"
grep -q "moved since this run read it; checking again from scratch" "$work/A.log" || fail "run A did not start over: $(cat "$work/A.log")"

echo "== a 503 on reading latest stops the run"
echo "natterjack-agent/manifests/latest" >"$work/block"
if prun latest-503 v1.9.1; then fail "the run succeeded with latest unreadable"; fi
grep -q "cannot read $proxied_copy/natterjack-agent:latest" "$work/latest-503.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/latest-503.log")"
rm "$work/block"
latest_is v1.17.0 "latest unreadable"

echo "== a 503 on a release tag while reading the floor stops the run"
echo "natterjack-agent/manifests/v1.16.0" >"$work/block"
if VERSION=v1.9.1 REGISTRY="$proxied_registry" COPY_TO="$copy_registry" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/floor-503.log" 2>&1; then
	fail "the run succeeded with a release tag unreadable"
fi
grep -q "cannot read $proxied_registry/natterjack-agent:v1.16.0" "$work/floor-503.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/floor-503.log")"
rm "$work/block"
latest_is v1.17.0 "a release tag unreadable"

echo "== an image ahead of the others is never sent back"
# A run that dies after its first write leaves the controller's latest on
# v1.18.0 and the others on v1.17.0. With v1.18.0's signatures unreadable,
# the next run must fail, not move the controller back.
publish v1.18.0
for reg in "$registry" "$copy_registry"; do
	crane tag "$reg/natterjack-controller@$(crane digest "$registry/natterjack-controller:v1.18.0")" latest >/dev/null 2>&1
done
block_signatures v1.18.0
if prun ahead v1.9.1; then fail "a run succeeded with an image ahead and its release unreadable"; fi
grep -q "v1.18.0, which latest names, no longer checks as complete" "$work/ahead.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/ahead.log")"
rm "$work/block"
for reg in "$registry" "$copy_registry"; do
	[[ "$(crane digest "$reg/natterjack-controller:latest")" == "$(crane digest "$registry/natterjack-controller:v1.18.0")" ]] ||
		fail "$reg/natterjack-controller:latest moved back from v1.18.0"
done
run ahead-over v1.9.1 || fail "after the outage: $(tail -3 "$work/ahead-over.log")"
latest_is v1.18.0 "the others brought up to the controller"

echo "== a latest that names no release stops the run"
echo stray >"$work/stray"
tar -cf "$work/stray.tar" -C "$work" stray
crane append -f "$work/stray.tar" -t "$copy_registry/natterjack:latest" >/dev/null 2>&1
if run stray v1.9.1; then fail "the run succeeded with a latest that names no release"; fi
grep -q "$copy_registry/natterjack:latest is sha256:[0-9a-f]*, which no release tag" "$work/stray.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/stray.log")"
crane tag "$copy_registry/natterjack@$(crane digest "$registry/natterjack:v1.18.0")" latest >/dev/null 2>&1
latest_is v1.18.0 "the stray latest put back by hand"

echo "== a write that lands after another run finished is put right"
# Run B plans the older v1.19.0 while v1.20.0 is not yet copied; its write
# of the copy's natterjack:latest is held until run A has moved every latest
# to v1.20.0. B's write then lands on top; B's check after its writes must
# find it and put it right.
publish v1.19.0
publish v1.20.0 "$registry"
: >"$work/holdput"
rm -f "$work/held"
VERSION=v1.19.0 REGISTRY="$registry" COPY_TO="$proxied_copy" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/late-B.log" 2>&1 &
b=$!
for _ in $(seq 300); do
	[[ -e "$work/held" ]] && break
	sleep 0.1
done
[[ -e "$work/held" ]] || fail "run B never wrote the copy's natterjack:latest: $(cat "$work/late-B.log")"
for repo in "${repos[@]}"; do
	d="$(crane digest "$registry/$repo:v1.20.0")"
	crane copy "$registry/$repo@$d" "$copy_registry/$repo:v1.20.0" >/dev/null 2>&1
	sign "$copy_registry/$repo@$d"
done
run late-A v1.20.0 || fail "run A: $(tail -3 "$work/late-A.log")"
rm "$work/holdput"
wait "$b" || fail "run B: $(tail -3 "$work/late-B.log")"
latest_is v1.20.0 "a late write from an older run"
grep -q "moved latest to v1.19.0; checking again from scratch" "$work/late-B.log" ||
	fail "run B did not check again after its writes: $(cat "$work/late-B.log")"

echo "== a release signed but without provenance is passed over"
# A publish that died after signing, before its provenance steps.
publish v1.21.0 "$registry"
for repo in "${repos[@]}"; do
	d="$(crane digest "$registry/$repo:v1.21.0")"
	crane copy "$registry/$repo@$d" "$copy_registry/$repo:v1.21.0" >/dev/null 2>&1
	sign_only "$copy_registry/$repo@$d"
done
run unattested v1.9.1 || fail "unattested: $(tail -3 "$work/unattested.log")"
latest_is v1.20.0 "v1.21.0 has no provenance in the copy"
grep -q "v1.21.0: $copy_registry/natterjack-controller@sha256:[0-9a-f]* has no build provenance from the v1.21.0 release" "$work/unattested.log" ||
	fail "unattested release passed over for another reason: $(cat "$work/unattested.log")"
if run own-unattested v1.21.0; then fail "v1.21.0's own run succeeded without provenance"; fi
grep -q "v1.21.0 is not a complete release" "$work/own-unattested.log" ||
	fail "v1.21.0's own run failed for another reason: $(tail -3 "$work/own-unattested.log")"
for repo in "${repos[@]}"; do
	attest "$copy_registry/$repo@$(crane digest "$registry/$repo:v1.21.0")"
done
run attested v1.21.0 || fail "attested: $(tail -3 "$work/attested.log")"
latest_is v1.21.0 "v1.21.0 attested"

echo "== a latest that names no release is replaced by the newest release"
# Its release's tags deleted, or set by hand: a backport stops (above), but
# the newest release, once complete, replaces it.
crane append -f "$work/stray.tar" -t "$registry/natterjack-agent:latest" >/dev/null 2>&1
publish v1.22.0
if run stray-backport v1.9.1; then fail "a backport replaced a latest that names no release"; fi
grep -q "crane tag $registry/natterjack-agent@" "$work/stray-backport.log" ||
	fail "the backport did not say how to recover: $(tail -3 "$work/stray-backport.log")"
run stray-newest v1.22.0 || fail "the newest release: $(tail -3 "$work/stray-newest.log")"
latest_is v1.22.0 "the newest release replaces a stray latest"

echo "== a run gives up after five attempts rather than loop"
crane tag "$copy_registry/natterjack@$(crane digest "$registry/natterjack:v1.21.0")" latest >/dev/null 2>&1
if LATEST_TAG_ATTEMPT=5 run give-up v1.9.1; then fail "a fifth attempt that wrote did not give up"; fi
grep -q "giving up after 5 attempts" "$work/give-up.log" || fail "the run failed for another reason: $(tail -3 "$work/give-up.log")"
run after-give-up v1.9.1 || fail "after giving up: $(tail -3 "$work/after-give-up.log")"
latest_is v1.22.0 "after a run gave up"

echo "== a run that finds another run already wrote its target does not start over"
# Run A checks v1.23.0 slowly; meanwhile run B moves every latest there.
publish v1.23.0
rm -f "$work/checking"
: >"$work/slowcheck"
VERSION=v1.23.0 REGISTRY="$registry" COPY_TO="$proxied_copy" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/same-A.log" 2>&1 &
a=$!
for _ in $(seq 300); do
	[[ -e "$work/checking" ]] && break
	sleep 0.1
done
[[ -e "$work/checking" ]] || fail "run A never checked a signature: $(cat "$work/same-A.log")"
run same-B v1.23.0 || fail "run B: $(tail -3 "$work/same-B.log")"
latest_is v1.23.0 "run B"
rm "$work/slowcheck"
wait "$a" || fail "run A: $(tail -3 "$work/same-A.log")"
latest_is v1.23.0 "run A after run B"
[[ "$(grep -c "already" "$work/same-A.log")" == 6 ]] || fail "run A wrote or skipped a tag: $(cat "$work/same-A.log")"
if grep -q "checking again" "$work/same-A.log"; then fail "run A started over for a latest already where it wanted: $(cat "$work/same-A.log")"; fi

echo "== a latest moved between this run's write and its read starts over"
# Run A writes the copy's natterjack:latest to v1.23.0 while v1.24.0, newer,
# completes; another run's write of v1.24.0 lands right after A's. A's read
# then sees v1.24.0: it must start over, not fail.
publish v1.24.0 "$registry"
for repo in natterjack-controller natterjack-agent; do
	for reg in "$registry" "$copy_registry"; do
		crane tag "$reg/$repo@$(crane digest "$registry/$repo:v1.22.0")" latest >/dev/null 2>&1
	done
done
crane tag "$registry/natterjack@$(crane digest "$registry/natterjack:v1.22.0")" latest >/dev/null 2>&1
crane tag "$copy_registry/natterjack@$(crane digest "$registry/natterjack:v1.22.0")" latest >/dev/null 2>&1
crane manifest "$registry/natterjack:v1.24.0" >"$work/flip.body"
python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["mediaType"])' "$work/flip.body" >"$work/flip.type"
rm -f "$work/held"
: >"$work/holdput"
VERSION=v1.23.0 REGISTRY="$registry" COPY_TO="$proxied_copy" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/moved-A.log" 2>&1 &
a=$!
for _ in $(seq 300); do
	[[ -e "$work/held" ]] && break
	sleep 0.1
done
[[ -e "$work/held" ]] || fail "run A never wrote the copy's natterjack:latest: $(cat "$work/moved-A.log")"
for repo in "${repos[@]}"; do
	d="$(crane digest "$registry/$repo:v1.24.0")"
	crane copy "$registry/$repo@$d" "$copy_registry/$repo:v1.24.0" >/dev/null 2>&1
	sign "$copy_registry/$repo@$d"
done
# Only now, with v1.24.0 complete, may A's write and the other run's land.
rm "$work/holdput"
wait "$a" || fail "run A: $(tail -3 "$work/moved-A.log")"
[[ ! -e "$work/flip.body" ]] || fail "the proxy never wrote v1.24.0 over run A's write"
grep -q "natterjack:latest moved since this run wrote it; checking again from scratch" "$work/moved-A.log" ||
	fail "run A did not start over: $(cat "$work/moved-A.log")"
latest_is v1.24.0 "a latest moved between write and read"

echo "== a copy registry that does not answer stops the run"
down="localhost:$((port + 2))/tessarac"
if VERSION=v1.9.1 REGISTRY="$registry" COPY_TO="$down" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 \
	"$root/hack/latest-tag.sh" >"$work/down.log" 2>&1; then
	fail "the run succeeded with $down not answering"
fi
grep -qE "cannot (read|tell whether) $down/natterjack-controller:" "$work/down.log" ||
	fail "the run failed for another reason: $(tail -3 "$work/down.log")"

echo "== a source registry that does not answer stops the run"
if VERSION=v1.9.1 REGISTRY="$down" SIGNING_KEY="$work/release.pub" PLAIN_HTTP=1 "$root/hack/latest-tag.sh" >"$work/srcdown.log" 2>&1; then
	fail "the run succeeded with the source registry not answering"
fi
grep -q "localhost:$((port + 2))" "$work/srcdown.log" || fail "the run failed for another reason: $(tail -3 "$work/srcdown.log")"

echo "== bad settings are refused"
for env in "VERSION=v1.9.1 SIGNER=x SIGNING_KEY=$work/release.pub" "VERSION=v1.9.1" "SIGNING_KEY=$work/release.pub" \
	"VERSION=1.9.1 SIGNING_KEY=$work/release.pub" "VERSION=v1.9 SIGNING_KEY=$work/release.pub" \
	"VERSION=v1.9.1 COPY_TO=$registry SIGNING_KEY=$work/release.pub" "VERSION=v1.9.1 COPY_TO=Quay.io/Tessarac SIGNING_KEY=$work/release.pub"; do
	# shellcheck disable=SC2086 # each case is a list of assignments
	if env REGISTRY="$registry" PLAIN_HTTP=1 $env "$root/hack/latest-tag.sh" >"$work/bad.log" 2>&1; then
		fail "accepted: $env"
	fi
done
latest_is v1.24.0 "after the refused runs"

echo "PASS"
