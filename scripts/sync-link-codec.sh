#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
source_dir="${PASSAGE_LINK_DIR:-$root/../passage-link}"
target_dir="$root/core/third_party/passage-link/link"
for source in "$source_dir"/link/*.go; do
  case "$(basename "$source")" in
    # compat09*_test.go and compatz_test.go need testdata/legacy*, which only the private repo has.
    compat07_test.go|format08_test.go|compat0921_test.go|compat0922_test.go|compat0925_test.go|compat0926_test.go|compatz_test.go) continue ;;
  esac
  cp "$source" "$target_dir/"
done
rm -f "$target_dir/compat07_test.go" "$target_dir/format08_test.go" "$target_dir/compat0921_test.go" "$target_dir/compat0922_test.go" "$target_dir/compat0925_test.go" "$target_dir/compat0926_test.go" "$target_dir/compatz_test.go"
mkdir -p "$target_dir/testdata"
cp "$source_dir/link/testdata/sub-v1.json" "$source_dir/link/testdata/sub-v1-closed.json" "$source_dir/link/testdata/testsources-v1.json" "$source_dir/link/testdata/exitpub-v1.json" "$target_dir/testdata/"
cp "$source_dir/LICENSE" "$root/core/third_party/passage-link/LICENSE"
