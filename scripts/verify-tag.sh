#!/bin/sh
# Checks that a release tag is an annotated tag signed by a key in the
# allowed signers file (namespace git) and that its commit is on main.
#   verify-tag.sh <tag> <allowed_signers> [main-ref]   (main-ref: origin/main)
set -eu

[ $# -ge 2 ] || { echo "usage: $0 <tag> <allowed_signers> [main-ref]" >&2; exit 2; }
tag=$1 signers=$2 main=${3:-origin/main}

[ "$(git cat-file -t "refs/tags/$tag")" = tag ] || { echo "$tag is not an annotated tag" >&2; exit 1; }
git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$signers" tag -v "$tag" || { echo "$tag is not signed by an allowed key" >&2; exit 1; }
commit=$(git rev-parse "refs/tags/$tag^{commit}")
git merge-base --is-ancestor "$commit" "$main" || { echo "$tag ($commit) is not on $main" >&2; exit 1; }
echo "$tag: signed, and $commit is on $main"
