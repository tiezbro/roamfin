#!/bin/sh
set -eu
umask 022
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
mode=$1
dst=$2
root=$(cd "$(dirname "$0")" && pwd -P)
project=$(cd "$root/../.." && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/roamfin-pkg.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
scripts=$tmp/scripts
mkdir "$scripts" "$tmp/resources"
die() { echo "$*" >&2; exit 1; }
version=$(plutil -extract CFBundleShortVersionString raw -o - "$project/desktop/Resources/Info.plist")
case "$version" in ''|*[!0-9.]*) die 'Expected numeric version' ;; esac
manifest=$project/desktop/build/$version/optional/helpers.sha256
[ -f "$manifest" ] && [ ! -L "$manifest" ] || die 'Run desktop/build.sh to build the helper manifest first.'
# Treat the manifest as data. Only these fixed files may be packaged.
hash_for() {
    awk -v name="$1" '
        NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-f]+$/ { bad=1 }
        $2 == name { count++; hash=$1 }
        END { if (bad || NR!=3 || count!=1) exit 1; print hash }
    ' "$manifest" || die 'Invalid helper manifest'
}
worker_hash=$(hash_for roamfin)
route_hash=$(hash_for route/msroute)
plist_hash=$(hash_for mac/worker.plist)
check() {
    [ -f "$1" ] && [ ! -L "$1" ] || die "Missing or invalid: $1"
    actual=$(shasum -a 256 "$1")
    [ "${actual%% *}" = "$2" ] || die "Helper changed since build, refusing to package: $1"
}
header() {
    printf '%s\n' '#!/bin/sh' "worker_hash=$worker_hash" "route_hash=$route_hash" "plist_hash=$plist_hash"
    cat "$root/scripts/common.sh"
}
if [ "$mode" = site-app ] || [ "$mode" = helper ]; then
    check "$project/roamfin" "$worker_hash"
    check "$project/route/msroute" "$route_hash"
    check "$project/mac/worker.plist" "$plist_hash"
    install -m 644 "$project/roamfin" "$scripts/worker"
    install -m 644 "$project/route/msroute" "$scripts/msroute"
    install -m 644 "$project/mac/worker.plist" "$scripts/worker.plist"
    check "$scripts/worker" "$worker_hash"
    check "$scripts/msroute" "$route_hash"
    check "$scripts/worker.plist" "$plist_hash"
    { header; if [ "$mode" = site-app ]; then cat "$root/scripts/app-check.sh"; fi; echo prepare_install; } > "$scripts/preinstall"
    { header; cat "$root/scripts/install.sh"; } > "$scripts/postinstall"
fi
if [ "$mode" = app ]; then
    # A public application install never assumes a site account or creates a
    # service. Generic root installation is generated only after verification.
    cat > "$scripts/preinstall" <<'EOF'
#!/bin/sh
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
die() { printf '%s\n' "Roamfin: $*" >&2; exit 1; }
present() { [ -e "$1" ] || [ -L "$1" ]; }
owned() { [ ! -L "$1" ] && [ "$(stat -f '%u' "$1")" = 0 ]; }
[ "$(id -u)" = 0 ] && [ "${3:-}" = / ] || die '仅支持通过 macOS 安装器安装到当前启动卷。'
EOF
    cat "$root/scripts/app-check.sh" >> "$scripts/preinstall"
fi
case "$mode" in
    app|site-app)
        app=$3
        [ -d "$app" ] && [ ! -L "$app" ] || die 'Expected an application bundle'
        info=$app/Contents/Info.plist
        [ "$(plutil -extract CFBundleIdentifier raw -o - "$info")" = io.github.tiezbro.roamfin ] || die 'Unexpected app identifier'
        [ "$(plutil -extract CFBundleShortVersionString raw -o - "$info")" = "$version" ] || die 'Mismatched application version'
        cmp -s "$app/Contents/Resources/helpers.sha256" "$manifest" || die 'Mismatched application helpers'
        exe=$(plutil -extract CFBundleExecutable raw -o - "$info")
        [ "$exe" = Roamfin ] || die 'Unexpected executable name'
        [ -x "$app/Contents/MacOS/$exe" ] || die 'Missing executable'
        mkdir "$tmp/payload"
        ditto --norsrc --noextattr --noacl "$app" "$tmp/payload/Roamfin.app"
        # Preserve signed file contents, allow other local users to read the UI.
        chmod -R a+rX,u+w,go-w "$tmp/payload/Roamfin.app"
        cp "$root/component.plist" "$tmp/components.plist"
        set -- --root "$tmp/payload" --component-plist "$tmp/components.plist" --install-location /Applications
        title='Roamfin'
        intro='安装 Roamfin'
        if [ "$mode" = site-app ]; then
            copy='把 Roamfin 安装到“应用程序”文件夹。已有路由组件通过校验后会原样保留。'
            detail='此私有包使用构建时绑定的账户，并会安装缺失的旧版路由组件。'
        else
            copy='只把 Roamfin 安装到“应用程序”文件夹，不启动或修改网络服务。'
            detail='创建或加入 Base Network 后，可从已核验配置单独准备并授权安装路由组件。'
        fi
        ending='打开“应用程序”中的 Roamfin，查看网络状态和连接设置。'
        ;;
    helper)
        set -- --nopayload --install-location /
        title='Roamfin · 路由组件'
        intro='安装路由组件'
        copy='路由组件负责在异地连接时管理国内 IPv4 直连。'
        detail='安装器会检查已有版本。相同版本将继续运行，遇到不匹配的文件会停止。此操作不会选择出口或调整 DNS。'
        ending='请返回 Roamfin 查看路由组件状态。'
        ;;
    remove)
        { header; echo 'classify; if [ "$installed" = yes ]; then idle; fi'; } > "$scripts/preinstall"
        { header; cat "$root/scripts/uninstall.sh"; } > "$scripts/postinstall"
        set -- --nopayload --install-location /
        title='Roamfin · 卸载路由组件'
        intro='移除系统路由组件'
        copy='此操作将停止并移走 Roamfin 的系统路由组件。请先在应用中移除用户代理，等待国内直连路由清理完毕。'
        detail='原文件会移至管理员备份目录。保留用户设置、登录状态和 Tailscale。macOS 将显示“安装”按钮，点击该按钮会执行卸载。'
        ending='系统路由组件已移除。应用本身可在退出后通过访达移入废纸篓。'
        ;;
    *) die 'unknown package type' ;;
esac
for stage in preinstall postinstall; do
    [ -f "$scripts/$stage" ] || continue
    /bin/sh -n "$scripts/$stage"
    chmod 755 "$scripts/$stage"
done
id=io.github.tiezbro.roamfin.package.$mode
[ "$mode" != site-app ] || id=io.github.tiezbro.roamfin.package.app
pkgbuild --identifier "$id" --version "$version" --ownership recommended --scripts "$scripts" "$@" "$tmp/Payload.pkg"
for page in welcome conclusion; do
    if [ "$page" = welcome ]; then heading=$intro; body=$copy; secondary=$detail
    else heading='操作完成'; body=$ending; secondary=''; fi
    cat > "$tmp/resources/$page.html" <<EOF
<!doctype html><html lang="zh-Hans"><head><meta charset="utf-8"><style>
body { font: 13px -apple-system, "PingFang SC", sans-serif; line-height: 1.6; margin: 18px 12px }
h1 { font-size: 22px; font-weight: 600; margin-bottom: 10px }
p { margin-bottom: 14px }
</style></head><body><h1>$heading</h1><p>$body</p><p>$secondary</p></body></html>
EOF
done
cat > "$tmp/Distribution" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<installer-gui-script minSpecVersion="2">
  <title>$title</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64" rootVolumeOnly="true"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <volume-check><allowed-os-versions><os-version min="26.0"/></allowed-os-versions></volume-check>
  <welcome file="welcome.html" mime-type="text/html"/>
  <conclusion file="conclusion.html" mime-type="text/html"/>
  <choices-outline><line choice="main"/></choices-outline>
  <choice id="main" visible="false" title="$intro"><pkg-ref id="$id"/></choice>
  <pkg-ref id="$id" version="$version" onConclusion="none">Payload.pkg</pkg-ref>
</installer-gui-script>
EOF
# productbuild searches the working directory before --package-path. Use a private working directory.
(cd "$tmp" && productbuild --distribution Distribution --package-path "$tmp" --resources resources "$tmp/Result.pkg")
mkdir -p "$(dirname "$dst")"
[ ! -L "$dst" ] || die 'Refusing symbolic link output'
[ ! -e "$dst" ] || [ -f "$dst" ] || die 'Output is not a regular file'
mv -f "$tmp/Result.pkg" "$dst"
echo "$dst"
