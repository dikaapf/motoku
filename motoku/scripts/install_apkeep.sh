#!/bin/sh
# Install apkeep (github.com/EFForg/apkeep, MIT) for the APK Downloader.
#
#   scripts/install_apkeep.sh                    # -> motoku/bin/apkeep
#   scripts/install_apkeep.sh /usr/local/bin/apkeep
#
# The release binary is pinned by version and SHA-256; a mismatch aborts.
set -eu

APKEEP_VERSION="${APKEEP_VERSION:-1.1.0}"
APKEEP_SHA256="${APKEEP_SHA256:-badd7ad9fa7d2f32abe01eaf33b7ff086361a95bbc000a33bf44b630d4bf2140}"

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$root/bin/apkeep}"
url="https://github.com/EFForg/apkeep/releases/download/${APKEEP_VERSION}/apkeep-x86_64-unknown-linux-gnu"

mkdir -p "$(dirname "$dest")"
tmp="$dest.download"
curl -fsSL -o "$tmp" "$url"
echo "$APKEEP_SHA256  $tmp" | sha256sum -c - >/dev/null || { rm -f "$tmp"; echo "apkeep: SHA-256 tidak cocok" >&2; exit 1; }
chmod 755 "$tmp"
mv "$tmp" "$dest"
"$dest" --version
