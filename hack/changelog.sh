#!/usr/bin/env bash
# Reads CHANGELOG.md, which every published release must have an entry in.
#
#   hack/changelog.sh check VERSION   fail unless CHANGELOG.md has an entry for VERSION
#   hack/changelog.sh notes VERSION   print VERSION's entry, for the release notes
#   hack/changelog.sh docs            fail unless the version the install guide
#                                     names has an entry (run in CI on every change)
#
# VERSION may carry a leading v. An entry is a "## [VERSION] - YYYY-MM-DD"
# heading with at least one line of text before the next entry.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
changelog="$root/CHANGELOG.md"
install_guide="$root/site/content/docs/install/_index.md"

die() {
	echo "changelog: $*" >&2
	exit 1
}

# entry VERSION prints the entry's body: the lines after its heading, up to the
# next "## [" heading or the link references at the end.
entry() {
	awk -v want="## [$1] - " '
		index($0, "## [") == 1 { if (on) exit; on = (index($0, want) == 1); next }
		on && /^\[[^]]+\]: / { exit }
		on { print }
	' "$changelog" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}'
}

check() {
	local v="${1#v}" body
	[[ -n "$v" ]] || die "no version given"
	grep -qE "^## \[${v//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" "$changelog" ||
		die "CHANGELOG.md has no '## [$v] - YYYY-MM-DD' entry; add one before releasing v$v"
	body="$(entry "$v")"
	[[ -n "${body//[[:space:]]/}" ]] || die "CHANGELOG.md's entry for $v is empty"
	grep -qE "^\[${v//./\\.}\]: https://" "$changelog" ||
		die "CHANGELOG.md has no '[$v]: <compare link>' reference at the end"
}

case "${1:-}" in
check)
	check "${2:-}"
	;;
notes)
	check "${2:-}"
	v="${2#v}"
	link="$(grep -E "^\[${v//./\\.}\]: " "$changelog" | sed -e 's/^[^ ]* //')"
	# GitHub shows a release's single newlines as line breaks, so each wrapped
	# paragraph and list item is joined onto one line.
	entry "$v" | awk '
		/^$/ || /^#/ || /^- / || /^```/ { if (buf != "") print buf; buf = ""; if (/^$/ || /^#/) print; else buf = $0; next }
		{ sub(/^ +/, ""); buf = (buf == "" ? $0 : buf " " $0) }
		END { if (buf != "") print buf }
	'
	printf '\n**Full changelog:** %s\n' "$link"
	;;
docs)
	v="$(grep -oE -- '--version [0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' "$install_guide" | head -n 1 | awk '{print $2}')"
	[[ -n "$v" ]] || die "found no '--version X.Y.Z' in $install_guide"
	check "$v"
	echo "changelog: the install guide's version $v has an entry"
	;;
*)
	die "usage: $0 check VERSION | notes VERSION | docs"
	;;
esac
