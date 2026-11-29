#!/bin/sh
# Checks scripts/sums-sig.sh with a throwaway key.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/other"
printf 'passage-release namespaces="passage-release" %s\n' "$(cut -d' ' -f1,2 "$tmp/key.pub")" > "$tmp/allowed_signers"
printf 'passage-release namespaces="passage-release" %s\n' "$(cut -d' ' -f1,2 "$tmp/other.pub")" > "$tmp/allowed_other"
echo "0123  file.apk" > "$tmp/SHA256SUMS"

"$here/sums-sig.sh" sign "$tmp/key" "$tmp/SHA256SUMS"
"$here/sums-sig.sh" verify "$tmp/allowed_signers" "$tmp/SHA256SUMS"

echo "0124  file.apk" > "$tmp/changed"
cp "$tmp/SHA256SUMS.sig" "$tmp/changed.sig"
if "$here/sums-sig.sh" verify "$tmp/allowed_signers" "$tmp/changed" >/dev/null 2>&1; then
	echo "FAIL: changed file verified" >&2; exit 1
fi
if "$here/sums-sig.sh" verify "$tmp/allowed_other" "$tmp/SHA256SUMS" >/dev/null 2>&1; then
	echo "FAIL: wrong key verified" >&2; exit 1
fi
echo "ok"
