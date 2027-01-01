#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
# Requires an AppKit session. Keep headless CI independent of WindowServer.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/roamfin-native.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
swiftc -swift-version 5 -warnings-as-errors -D RENDER -target arm64-apple-macosx26.0 \
    -module-cache-path "$tmp/modules" \
    Sources/*.swift Tests/PreviewFixture.swift Tests/RenderPages.swift -o "$tmp/render"
"$tmp/render" "$tmp/modes" --modes
