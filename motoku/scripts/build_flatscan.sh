#!/usr/bin/env bash
# Build the FlatScan engine used by the APK Scanner into motoku/bin/.
#
#   scripts/build_flatscan.sh                 # pinned commit (same as the Dockerfile)
#   FLATSCAN_REF=<commit> scripts/build_flatscan.sh
#
# Needs Go >= 1.25. FlatScan has no Go module dependencies, so the build is offline
# apart from fetching the FlatScan source itself.
set -euo pipefail

FLATSCAN_REPO="${FLATSCAN_REPO:-https://github.com/dikaapf/FlatScan.git}"
FLATSCAN_REF="${FLATSCAN_REF:-add378f3536de98b2b90c20113e27a87298284aa}"

root="$(cd "$(dirname "$0")/.." && pwd)"
src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT

command -v go >/dev/null || { echo "go tidak ditemukan (butuh Go >= 1.25)" >&2; exit 1; }

git -C "$src" init -q
git -C "$src" fetch -q --depth 1 "$FLATSCAN_REPO" "$FLATSCAN_REF"
git -C "$src" checkout -q FETCH_HEAD
"$root/scripts/patch_flatscan.sh" "$src"

mkdir -p "$root/bin/flatscan-rules"
(cd "$src/source go" && CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o "$root/bin/flatscan" .)
cp "$src/plugins/android-risk.rule" "$root/bin/flatscan-rules/"

"$root/bin/flatscan" --version
echo "FlatScan terpasang di $root/bin/flatscan"
