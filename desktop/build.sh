#!/bin/bash
set -euo pipefail
umask 022
cd "$(dirname "$0")"
version=$(plutil -extract CFBundleShortVersionString raw -o - Resources/Info.plist)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
out="$PWD/build/$version"
mkdir -p "$out" "$out/optional"
app="$out/Roamfin.app"
work=$(mktemp -d "$out/stage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Rebuild all privileged inputs from the current checkout. The resulting
# manifest pins these exact bytes for app packaging and the uninstall checks.
./Icon/build.sh
(
    cd ..
    go build -trimpath -buildvcs=false -o roamfin ./mac
    make -B -C route msroute
    plutil -lint mac/worker.plist mac/agent.plist
    shasum -a 256 roamfin route/msroute mac/worker.plist > "$work/helpers.sha256"
)
mv "$work/helpers.sha256" "$out/optional/helpers.sha256"
dest="$work/Roamfin.app/Contents"
res="$dest/Resources"
mkdir -p "$res/zh-Hans.lproj" "$dest/MacOS"
cp Resources/Info.plist "$dest/"
cp Resources/Guide.html Resources/Surf.png Resources/SurfDark.png Icon/Icon.icns Icon/Menu.png ../mac/agent.plist "$res/"
cp ../data/cn4.txt "$res/cn4-seed.txt"
cp "$out/optional/helpers.sha256" "$res/"
awk 'NR==1{print $1}' "$res/helpers.sha256" > "$res/legacy.sha256"
Packaging/build-helper.sh "$res/RouteHelper.pkg"
Packaging/build-uninstall.sh "$res/UninstallRoutes.pkg"
go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$res/agent-v2" ./Agent
codesign --force --sign - --identifier io.github.tiezbro.roamfin.agent.v2 "$res/agent-v2"
go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$res/roamfinctl" ../cmd/roamfinctl
codesign --force --sign - --identifier io.github.tiezbro.roamfin.ctl "$res/roamfinctl"
swiftc -swift-version 5 -parse-as-library -O -whole-module-optimization -target arm64-apple-macosx26.0 -framework SwiftUI -framework AppKit -framework ServiceManagement Sources/*.swift -o "$dest/MacOS/Roamfin"
plutil -lint "$dest/Info.plist"
chmod -R a+rX,go-w "$dest"
codesign --force --sign - --options runtime "$work/Roamfin.app"
codesign --verify --deep --strict --verbose=2 "$work/Roamfin.app"
if [ -d "$app" ]; then mv "$app" "$work/previous.app"; fi
mv "$work/Roamfin.app" "$app"
echo "Built $app"
