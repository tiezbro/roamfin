#!/bin/sh
# Build all ICNS key sizes from the master and menu template, without network access.
set -eu
cd "$(dirname "$0")"
scratch=$(mktemp -d "$PWD/.icon-build.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/Icon.iconset"
xcrun swiftc -O DrawIcon.swift -o "$scratch/draw"
"$scratch/draw" "$scratch/Icon.iconset"
iconutil -c icns "$scratch/Icon.iconset" -o "$scratch/Icon.icns"
cp "$scratch/Icon.iconset/icon_512x512@2x.png" Icon.png
cp "$scratch/Icon.iconset/icon_256x256.png" Preview.png
mv "$scratch/Icon.icns" Icon.icns
mv "$scratch/Menu.png" Menu.png
