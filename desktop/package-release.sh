#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
legacy=no
if [ "${1:-}" = --legacy-site ]; then legacy=yes; shift; fi
version=$(plutil -extract CFBundleShortVersionString raw -o - Resources/Info.plist)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
app="$PWD/build/$version/Roamfin.app"
vers=$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")
test "$version" = "$vers"
dest="${1:-$PWD/dist/$vers}"
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)
name="Roamfin-$vers-arm64"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/Roamfin-release.XXXXXXXX")
mounted=0
finish(){
  if [ "$mounted" = 1 ]; then hdiutil detach "$tmp/mounted" -quiet || return; fi
  rm -rf -- "$tmp"
}
trap finish EXIT
codesign --verify --deep --strict "$app"
cmp "$app/Contents/Resources/helpers.sha256" "$PWD/build/$version/optional/helpers.sha256"
if [ "$legacy" = yes ]; then
    Packaging/build-pkg.sh --legacy-site "$app" "$tmp/$name.pkg"
else
    Packaging/build-pkg.sh "$app" "$tmp/$name.pkg"
fi
pkgutil --expand-full "$tmp/$name.pkg" "$tmp/expanded"
installed=$(find "$tmp/expanded" -type d -name Roamfin.app | head -1)
test -n "$installed"
codesign --verify --deep --strict --verbose=2 "$installed"
diff -qr "$app/Contents" "$installed/Contents"
echo 'Verified app payload and signature'
mkdir "$tmp/image" "$tmp/mounted"
ditto --noextattr --norsrc --noacl "$app" "$tmp/image/Roamfin.app"
ln -s /Applications "$tmp/image/Applications"
hdiutil create -quiet -fs HFS+ -volname Roamfin -srcfolder "$tmp/image" -format UDZO "$tmp/$name.dmg"
hdiutil verify -quiet "$tmp/$name.dmg"
hdiutil attach -readonly -noautoopen -nobrowse -mountpoint "$tmp/mounted" "$tmp/$name.dmg" -quiet
mounted=1
test "$(readlink "$tmp/mounted/Applications")" = /Applications
codesign --verify --strict --deep --verbose=2 "$tmp/mounted/Roamfin.app"
diff -qr "$app/Contents" "$tmp/mounted/Roamfin.app/Contents"
hdiutil detach "$tmp/mounted" -quiet
mounted=0
for x in dmg pkg;do
 [ ! -L "$dest/$name.$x" ] && [ ! -e "$dest/$name.$x" ] || { echo "Existing output $name.$x" >&2; exit 1; }
 cp "$tmp/$name.$x" "$dest/$name.$x"
done
cd "$dest"
shasum -a 256 "$name.pkg" "$name.dmg" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
ls -lh "$name.pkg" "$name.dmg"
