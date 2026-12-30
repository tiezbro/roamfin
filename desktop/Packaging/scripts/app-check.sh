app=/Applications/Roamfin.app
[ -d /Applications ] && owned /Applications || die '应用程序目录不安全。'
if present "$app"; then
    [ -d "$app" ] && [ ! -L "$app" ] && [ -d "$app/Contents" ] && [ ! -L "$app/Contents" ] &&
        [ -f "$app/Contents/Info.plist" ] && [ ! -L "$app/Contents/Info.plist" ] &&
        [ "$(plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")" = io.github.tiezbro.roamfin ] ||
        die '发现同名的其他应用或链接，已保留。'
fi
