#!/usr/bin/env bash
# Copies the desktop app archives of a release and of the releases before it.
# Usage: desktop-zips.sh <version> <zip-dir> <dest-dir>
# The archives of <version> must all be there. Of the versions found in
# <zip-dir> that precede it, the newest KEEP_OLD (default 3) are copied; one of
# their archives that is missing only gives a warning. A client that was
# offered an earlier release a few days ago can still download its file.
set -euo pipefail

version=$1
src=$2
dest=$3
keep_old=${KEEP_OLD:-3}
targets="windows-amd64 darwin-arm64 darwin-amd64"

# files <version> lists the archives of a release. There are Linux apps from
# 0.9.27 on.
files() {
  local t
  for t in $targets; do echo "passage-$1-$t.zip"; done
  if [[ $(printf '%s\n' 0.9.27 "${1%%-*}" | sort -V | head -n 1) == 0.9.27 ]]; then
    for t in linux-amd64 linux-arm64; do echo "passage-$1-$t.tar.gz"; done
  fi
}

for name in $(files "$version"); do
  test -f "$src/$name" || { echo "missing $name" >&2; exit 1; }
  cp "$src/$name" "$dest/"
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
  for name in $(files "$old"); do
    if [ -f "$src/$name" ]; then
      cp "$src/$name" "$dest/"
    else
      echo "warning: $name is missing, left out" >&2
    fi
  done
done
