#!/bin/sh
# Prints the public keys of a keys file as NAME=value lines for $GITHUB_ENV.
# Only the known names with empty or 43-character base64url values pass.
#   load-keys.sh release/keys.env >> "$GITHUB_ENV"
set -eu

[ $# -eq 1 ] || { echo "usage: $0 <keys.env>" >&2; exit 2; }
bad=$(grep -Ev -e '^#' -e '^$' -e '^(PASSAGE_LINK_AUTHOR_KEY|PASSAGE_UPDATE_PUBLIC_KEY|PASSAGE_UPDATE_NEXT_PUBLIC_KEY)=([A-Za-z0-9_-]{43})?$' "$1" || true)
[ -z "$bad" ] || { echo "invalid line in $1" >&2; exit 1; }
grep -E '^PASSAGE_[A-Z_]+=' "$1"
