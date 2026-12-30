classify
if [ "$installed" = no ]; then echo '路由组件未安装。'; exit 0; fi
idle
trusted_dir /private/var/backups
backup=$(mktemp -d /private/var/backups/io.github.tiezbro.roamfin.routes-XXXXXXXX)
started=no
if launchctl print "$job" >/dev/null 2>&1; then
    launchctl bootout "$job" || die '未能停止路由服务，保留原有文件。'
    started=yes
fi
recover() {
    if [ -d "$backup/state" ] && ! present "$db"; then mv "$backup/state" "$db"; fi
    if [ -d "$backup/tools" ] && ! present "$base"; then mv "$backup/tools" "$base"; fi
    if [ -f "$backup/worker.plist" ] && ! present "$pl"; then mv "$backup/worker.plist" "$pl"; fi
    if [ "$started" = yes ]; then launchctl bootstrap system "$pl" || :; fi
}
trap recover EXIT
n=0
while launchctl print "$job" >/dev/null 2>&1; do
    n=$((n+1))
    [ "$n" -le 45 ] || die '服务仍在退出中，未移走文件。'
    sleep 1
done
idle
classify
[ "$installed" = yes ] || die '系统安装状态有变化，已停止。'
mv "$pl" "$backup/worker.plist"
mv "$base" "$backup/tools"
mv "$db" "$backup/state"
trap - EXIT
echo "Roamfin: 系统路由组件已停用并备份至 $backup。用户配置和 Tailscale 均已保留。"
