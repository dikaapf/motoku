#!/bin/sh
# Motoku-specific changes applied to the pinned FlatScan source before it is built
# (used by the Dockerfile and scripts/build_flatscan.sh).
#
#   scripts/patch_flatscan.sh <flatscan-source-root>
set -eu

pdf="$1/source go/pdf.go"

# PDF report title (cover page + running page header) for the APK Scanner.
old='"FlatScan Malware Analysis Report"'
new='"Mobile Apps Analysis Report"'
found=$(grep -cF "$old" "$pdf" || true)
if [ "$found" -ne 2 ]; then
    echo "patch_flatscan: expected the PDF title twice in pdf.go, found $found — review the patch for this FlatScan version" >&2
    exit 1
fi
sed "s/$old/$new/" "$pdf" > "$pdf.tmp"
mv "$pdf.tmp" "$pdf"
