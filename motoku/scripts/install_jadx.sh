#!/bin/sh
# Install jadx (github.com/skylot/jadx, Apache-2.0) for the APK Decompiler.
# Needs Java 11+ at runtime (see scripts/install_apk_converter.sh --with-jre).
#
#   scripts/install_jadx.sh                          # -> motoku/bin/jadx/jadx.jar
#   scripts/install_jadx.sh /usr/local/share/jadx
#
# The release archive is pinned by version and SHA-256; a mismatch aborts.
set -eu

JADX_VERSION="${JADX_VERSION:-1.5.7}"
JADX_SHA256="${JADX_SHA256:-1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3}"

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$root/bin/jadx}"
url="https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/jadx.zip" "$url"
echo "$JADX_SHA256  $work/jadx.zip" | sha256sum -c - >/dev/null || { echo "jadx: SHA-256 tidak cocok" >&2; exit 1; }

python3 - "$work/jadx.zip" "$work/jadx.jar" <<'EOF'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    jar = next(n for n in z.namelist() if n.startswith('lib/jadx-') and n.endswith('-all.jar'))
    with z.open(jar) as src, open(sys.argv[2], 'wb') as dst:
        shutil.copyfileobj(src, dst)
EOF
mkdir -p "$dest"
mv "$work/jadx.jar" "$dest/jadx.jar"
ls -l "$dest/jadx.jar"
