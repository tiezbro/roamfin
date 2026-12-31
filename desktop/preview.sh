#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
version=$(plutil -extract CFBundleShortVersionString raw -o - Resources/Info.plist)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
./Icon/build.sh
dest="$PWD/build/$version/Roamfin Preview.app/Contents"
mkdir -p "$dest/Resources" "$dest/MacOS"
cp Resources/Info.plist "$dest/"
plutil -replace CFBundleIdentifier -string io.github.tiezbro.roamfin.preview020 "$dest/Info.plist"
plutil -replace CFBundleName -string 'Roamfin Preview' "$dest/Info.plist"
plutil -replace CFBundleDisplayName -string 'Roamfin Preview' "$dest/Info.plist"
cp Icon/Icon.icns Icon/Menu.png Resources/Surf.png Resources/SurfDark.png "$dest/Resources/"
swiftc -swift-version 5 -D RENDER -target arm64-apple-macosx26.0 Sources/*.swift Tests/Preview.swift Tests/PreviewFixture.swift -o "$dest/MacOS/Roamfin"
codesign -s - --force "$dest/.."
