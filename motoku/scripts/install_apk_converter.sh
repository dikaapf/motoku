#!/bin/sh
# Install the tools behind the APK Converter's "merge + sign" mode:
#   APKEditor (github.com/REAndroid/APKEditor, Apache-2.0)  -> merges split APKs
#   apksigner + apksig (AOSP, Apache-2.0, from Debian/Ubuntu) -> re-signs the result
#   optionally a Temurin JRE 21 (when no Java is installed)
#
#   scripts/install_apk_converter.sh                 # -> motoku/bin/apk-converter/
#   scripts/install_apk_converter.sh --with-jre      # also -> motoku/bin/jre/
#   scripts/install_apk_converter.sh /usr/local/share/apk-converter
#
# Downloads are pinned by version and SHA-256; apksigner comes from the
# distro's signed apt repository (`apt-get download`, no root needed).
set -eu

APKEDITOR_VERSION="${APKEDITOR_VERSION:-1.4.9}"
APKEDITOR_SHA256="${APKEDITOR_SHA256:-a9cd40df818845456be6d696de6110c89edf4b0a0580cb83438ed6b25a366e67}"
JRE_URL="https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz"
JRE_SHA256="18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0"

root="$(cd "$(dirname "$0")/.." && pwd)"
with_jre=0
dest="$root/bin/apk-converter"
for arg in "$@"; do
    case "$arg" in
        --with-jre) with_jre=1 ;;
        *) dest="$arg" ;;
    esac
done

fetch() {  # fetch URL SHA256 DEST
    curl -fsSL -o "$3.download" "$1"
    echo "$2  $3.download" | sha256sum -c - >/dev/null || { rm -f "$3.download"; echo "SHA-256 tidak cocok: $1" >&2; exit 1; }
    mv "$3.download" "$3"
}

mkdir -p "$dest"
fetch "https://github.com/REAndroid/APKEditor/releases/download/V${APKEDITOR_VERSION}/APKEditor-${APKEDITOR_VERSION}.jar" \
      "$APKEDITOR_SHA256" "$dest/APKEditor.jar"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && apt-get download apksigner libapksig-java >/dev/null)
for deb in "$work"/*.deb; do dpkg-deb -x "$deb" "$work/x"; done
cp -L "$work/x/usr/share/java/apksigner.jar" "$dest/apksigner.jar"
cp -L "$work/x/usr/share/java/apksig.jar" "$dest/apksig.jar"

if [ "$with_jre" = 1 ]; then
    fetch "$JRE_URL" "$JRE_SHA256" "$work/jre.tar.gz"
    rm -rf "$root/bin/jre"
    mkdir -p "$root/bin/jre"
    tar -xzf "$work/jre.tar.gz" -C "$root/bin/jre" --strip-components=1
fi

java="${JAVA:-$( [ -x "$root/bin/jre/bin/java" ] && echo "$root/bin/jre/bin/java" || command -v java || true)}"
if [ -n "$java" ]; then
    "$java" -jar "$dest/APKEditor.jar" --version 2>/dev/null | head -1 || true
    "$java" -cp "$dest/apksigner.jar:$dest/apksig.jar" com.android.apksigner.ApkSignerTool --version
else
    echo "Java belum ada — jalankan ulang dengan --with-jre atau pasang JRE 17+" >&2
fi
ls -l "$dest"
