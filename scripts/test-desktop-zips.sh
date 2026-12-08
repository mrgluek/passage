#!/usr/bin/env bash
# Checks desktop-zips.sh on local fixtures. Usage: test-desktop-zips.sh
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
targets="windows-amd64 darwin-arm64 darwin-amd64"

mkdir "$tmp/src" "$tmp/dest" "$tmp/dest2" "$tmp/dest3"
for v in 0.9.9 0.9.10 0.9.12 0.9.13 0.9.14 0.9.15 0.9.16; do
  for t in $targets; do : > "$tmp/src/passage-$v-$t.zip"; done
done
rm "$tmp/src/passage-0.9.13-darwin-arm64.zip" # an old one is missing
: > "$tmp/src/passage-0.9.16-arm64.apk"       # not a desktop ZIP

# names lists the files in a directory, one per line.
names() { (cd "$1" && printf '%s\n' *); }
versions() { names "$1" | sed -E 's/-(windows|darwin)-.*//' | sort -uV | tr '\n' ' '; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# 0.9.16 is the latest: it and the three before it stay, older ones do not.
"$root/desktop-zips.sh" 0.9.16 "$tmp/src" "$tmp/dest" 2> "$tmp/warn"
got=$(versions "$tmp/dest")
[ "$got" = "passage-0.9.13 passage-0.9.14 passage-0.9.15 passage-0.9.16 " ] || fail "versions kept: $got"
[ "$(names "$tmp/dest" | wc -l)" -eq 11 ] || fail "file count $(names "$tmp/dest" | wc -l)"
grep -q "passage-0.9.13-darwin-arm64.zip is missing" "$tmp/warn" || fail "no warning for the missing old ZIP"

# A rebuild of an older tag keeps the three before that one.
"$root/desktop-zips.sh" 0.9.14 "$tmp/src" "$tmp/dest3" 2> /dev/null
[ "$(versions "$tmp/dest3")" = "passage-0.9.10 passage-0.9.12 passage-0.9.13 passage-0.9.14 " ] || fail "older tag"

# A missing ZIP of the latest release is an error.
rm "$tmp/src/passage-0.9.16-darwin-amd64.zip"
if "$root/desktop-zips.sh" 0.9.16 "$tmp/src" "$tmp/dest2" 2> /dev/null; then fail "accepted a missing latest ZIP"; fi

# A pre-release name and no numeric versions in the directory is not an error.
mkdir "$tmp/rc" "$tmp/rcdest"
for t in $targets; do : > "$tmp/rc/passage-0.9.18-rc1-$t.zip"; done
"$root/desktop-zips.sh" 0.9.18-rc1 "$tmp/rc" "$tmp/rcdest" 2> /dev/null || fail "pre-release with no older versions"
[ "$(names "$tmp/rcdest" | wc -l)" -eq 3 ] || fail "pre-release file count"

echo ok
