# Concatenated into Installer's own preinstall/postinstall. There are no external scripts.
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset ENV BASH_ENV CDPATH PERL5LIB PERL5OPT
die() { printf '%s\n' "Roamfin: $*" >&2; exit 1; }
present() { [ -e "$1" ] || [ -L "$1" ]; }
owned() { [ ! -L "$1" ] && [ "$(stat -f '%u' "$1")" = 0 ]; }
trusted_dir() {
    [ -d "$1" ] && owned "$1" && [ -z "$(find "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) -print)" ] || die "目录不安全，已停止操作 $1"
}
trusted_file() {
    [ -f "$1" ] && owned "$1" && [ "$(stat -f '%l' "$1")" = 1 ] &&
        [ -z "$(find "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) -print)" ] || die "文件权限或类型不符 $1"
}
verify() {
    [ -f "$1" ] && [ ! -L "$1" ] || die "找不到常规文件 $1"
    actual=$(env -i PATH="$PATH" /usr/bin/shasum -a 256 "$1") || die "无法计算校验值 $1"
    [ "${actual%% *}" = "$2" ] || die "检测到其他版本，已保留原件 $1"
}
base=/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes
db=/private/var/db/roamfin
pl=/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist
job=system/io.github.tiezbro.roamfin.routes
login=/Users/roamfin-example
session=$login/.local/state/roamfin/auto
user_job=gui/60501/io.github.tiezbro.roamfin.agent
agent_plist=$login/Library/LaunchAgents/io.github.tiezbro.roamfin.agent.plist
logfile=/private/var/log/io.github.tiezbro.roamfin.routes.log
source_dir=$(cd -P "$(dirname "$0")" && pwd -P)
[ "$(id -u)" = 0 ] && [ "${3:-}" = / ] || die '仅支持通过 macOS 安装器安装到当前启动卷。'
[ "$(id -u roamfin-example 2>/dev/null)" = 60501 ] && [ -d "$login" ] &&
    [ ! -L "$login" ] && [ "$(stat -f '%u' "$login")" = 60501 ] || die '此版本仅供原有的 roamfin-example 账户使用。'
for top in /Library /Library/LaunchDaemons /Library/PrivilegedHelperTools /private /private/var /private/var/db /private/var/log; do
    trusted_dir "$top"
done
if present "$logfile"; then trusted_file "$logfile"; fi

# Probe the host installation before every mutation. Partial installations are never repaired implicitly.
classify() {
    if present "$base" || present "$pl" || present "$db"; then
        trusted_dir "$base"
        trusted_dir "$db"
        trusted_file "$db/attested"
        trusted_file "$base/roamfin"
        trusted_file "$base/msroute"
        trusted_file "$pl"
        verify "$base/roamfin" "$worker_hash"
        verify "$base/msroute" "$route_hash"
        verify "$pl" "$plist_hash"
        installed=yes
    else
        installed=no
    fi
}
check_sources() {
    verify "$source_dir/worker" "$worker_hash"
    verify "$source_dir/msroute" "$route_hash"
    verify "$source_dir/worker.plist" "$plist_hash"
    plutil -lint "$source_dir/worker.plist" >/dev/null || die '路由组件的启动描述无效。'
}
idle() {
    for path in "$login/Library" "$login/Library/LaunchAgents" "$login/.local" "$login/.local/state" "$login/.local/state/roamfin" "$session"; do
        [ ! -L "$path" ] || die "用户目录指向链接 $path"
    done
    if launchctl print "$user_job" >/dev/null 2>&1 || present "$agent_plist"; then
        die '请先在 Roamfin 中停用并移除用户代理。'
    fi
    for path in "$session/active" "$session/managed" "$session/testing" "$db/msroute.ledger"; do
        if present "$path"; then die '仍有活动的网络会话或路由，请先结束切换并等待自动恢复。'; fi
    done
}
prepare_install() {
    classify
    if [ "$installed" = no ]; then
        if launchctl print "$job" >/dev/null 2>&1; then die '同名系统任务正在运行，已保留现有服务。'; fi
        if present "$session/active" || present "$session/testing"; then die '网络切换正在进行，请稍后再试。'; fi
        check_sources
    fi
}
