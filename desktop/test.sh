#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
version=$(plutil -extract CFBundleShortVersionString raw -o - Resources/Info.plist)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
app="$PWD/build/$version/Roamfin.app"
dist="$app/Contents/Resources"
if [ ! -x "$app/Contents/MacOS/Roamfin" ] || [ ! -f "$PWD/build/$version/optional/helpers.sha256" ]; then
    ./build.sh
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/roamfin-tests.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
go test -race -count=1 ./Agent
go vet ./Agent
swiftc -swift-version 5 -warnings-as-errors Sources/Tailnet.swift Tests/TailnetTests.swift -o "$tmp/tailnet"
"$tmp/tailnet"
swiftc -swift-version 5 -warnings-as-errors Sources/LocalLink.swift Tests/LocalLinkTests.swift -o "$tmp/link"
"$tmp/link"
swiftc -swift-version 5 -warnings-as-errors -target arm64-apple-macosx26.0 -typecheck Sources/*.swift
swiftc -swift-version 5 -D SERVICE_CONTROLLER_TESTS Sources/ServiceController.swift Tests/ServiceControllerTests.swift -o "$tmp/service"
"$tmp/service"
swiftc -swift-version 5 Sources/{NetworkModel,Store,ServiceController,Tailnet,LocalLink}.swift Tests/ModelTests.swift -o "$tmp/models"
"$tmp/models" "$dist/agent-v2"
swiftc -swift-version 5 -warnings-as-errors Sources/BaseOrigin.swift Tests/BaseOriginTests.swift -o "$tmp/origin"
"$tmp/origin"
swiftc -swift-version 5 Sources/{NetworkModel,Store,ServiceController,Tailnet,LocalLink,Topology}.swift Tests/TopologyTests.swift -o "$tmp/topology"
"$tmp/topology"
python3 -IB Packaging/test_packages.py -v
python3 -IB Packaging/test_generic.py -v
codesign --verify --deep --strict --verbose=2 "$app"
codesign --verify --strict --verbose=2 "$dist/agent-v2"
codesign --verify --strict --verbose=2 "$dist/roamfinctl"
test "$("$dist/roamfinctl" version)" = '{"protocol":1}'
plutil -lint "$app/Contents/Info.plist" "$dist/agent.plist"
test "$(plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")" = io.github.tiezbro.roamfin
test "$(plutil -extract CFBundleExecutable raw -o - "$app/Contents/Info.plist")" = Roamfin
test -x "$app/Contents/MacOS/Roamfin"
cmp "$dist/helpers.sha256" "$PWD/build/$version/optional/helpers.sha256"
(cd .. && shasum -a 256 -c "$dist/helpers.sha256")
cmp "$app/Contents/Info.plist" Resources/Info.plist
cmp "$dist/Icon.icns" Icon/Icon.icns
cmp "$dist/Menu.png" Icon/Menu.png
cmp "$dist/Surf.png" Resources/Surf.png
cmp "$dist/SurfDark.png" Resources/SurfDark.png
cmp "$dist/agent.plist" ../mac/agent.plist
cmp "$dist/cn4-seed.txt" ../data/cn4.txt
test "$(shasum -a 256 ../roamfin|awk '{print $1}')" = "$(cat "$dist/legacy.sha256")"
echo 'PASS  release bundle'
