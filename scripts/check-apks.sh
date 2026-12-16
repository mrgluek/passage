#!/usr/bin/env bash
# Checks the release APKs in <dir> (default android/app/build/outputs/apk/release):
# the universal APK holds libpassage.so and libpassage_iroh.so for all three
# ABIs, and each split APK holds only its own ABI, with both libraries.
set -euo pipefail

dir=${1:-"$(cd "$(dirname "$0")/.." && pwd)/android/app/build/outputs/apk/release"}
abis="arm64-v8a armeabi-v7a x86_64"

# Signed builds are app-<abi>-release.apk, unsigned ones app-<abi>-release-unsigned.apk.
apk() { local f="$dir/app-$1-release.apk"; [ -f "$f" ] || f="$dir/app-$1-release-unsigned.apk"; echo "$f"; }
list() { unzip -Z1 "$1"; }
fail() { echo "$1" >&2; exit 1; }

universal=$(list "$(apk universal)")
for abi in $abis; do
  for lib in libpassage.so libpassage_iroh.so; do
    grep -qx "lib/$abi/$lib" <<<"$universal" || fail "universal APK misses $abi/$lib"
  done
  files=$(list "$(apk "$abi")")
  for lib in libpassage.so libpassage_iroh.so; do
    grep -qx "lib/$abi/$lib" <<<"$files" || fail "$abi APK misses $lib"
  done
  other=$(grep '^lib/' <<<"$files" | grep -v "^lib/$abi/" || true)
  [ -z "$other" ] || fail "$abi APK holds other ABIs: $other"
done
echo "APK check passed"
