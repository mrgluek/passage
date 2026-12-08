#!/usr/bin/env bash
# Copies the desktop app ZIPs of a release and of the releases before it.
# Usage: desktop-zips.sh <version> <zip-dir> <dest-dir>
# The ZIPs of <version> must all be there. Of the versions found in <zip-dir>
# that precede it, the newest KEEP_OLD (default 3) are copied; one of their
# ZIPs that is missing only gives a warning. A client that was offered an
# earlier release a few days ago can still download its file.
set -euo pipefail

version=$1
src=$2
dest=$3
keep_old=${KEEP_OLD:-3}
targets="windows-amd64 darwin-arm64 darwin-amd64"

for target in $targets; do
  test -f "$src/passage-$version-$target.zip" || { echo "missing passage-$version-$target.zip" >&2; exit 1; }
  cp "$src/passage-$version-$target.zip" "$dest/"
done

old_versions=$(
  for f in "$src"/passage-*.zip; do
    [ -f "$f" ] || continue
    f=${f##*/passage-}
    for target in $targets; do
      if [[ $f == *-"$target".zip ]]; then echo "${f%-"$target".zip}"; fi
    done
  done | { grep -E '^[0-9][0-9.]*$' || true; } | sort -uV | awk -v v="$version" '$0 == v { exit } { print }' | tail -n "$keep_old"
)
for old in $old_versions; do
  for target in $targets; do
    if [ -f "$src/passage-$old-$target.zip" ]; then
      cp "$src/passage-$old-$target.zip" "$dest/"
    else
      echo "warning: passage-$old-$target.zip is missing, left out" >&2
    fi
  done
done
