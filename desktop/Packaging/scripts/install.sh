prepare_install
if [ "$installed" = yes ]; then
    echo "Roamfin: 已验证现有系统路由组件，原位保留，未触碰服务。"
    exit 0
fi

# Only fresh hosts reach this point. Installer extracts these resources into its own scripts area.
# No code, path or setting is taken from the logged-in user's home for privileged execution.
mkdir -m 755 "$base"
made_db=no
made_pl=no
loaded=no
undo_fresh() {
    if [ "$loaded" = yes ]; then
        launchctl bootout "$job" >/dev/null 2>&1 || return 0
    fi
    if [ "$made_pl" = yes ]; then unlink "$pl" || :; fi
    if [ "$made_db" = yes ]; then
        if [ -f "$db/attested" ]; then unlink "$db/attested" || :; fi
        rmdir "$db" || :
    fi
    for file in "$base/worker.plist" "$base/msroute" "$base/roamfin"; do
        if [ -f "$file" ]; then unlink "$file" || :; fi
    done
    rmdir "$base" || :
}
trap undo_fresh EXIT
mkdir -m 700 "$db"
made_db=yes
install -o root -g wheel -m 755 "$source_dir/worker" "$base/roamfin"
install -o root -g wheel -m 755 "$source_dir/msroute" "$base/msroute"
install -o root -g wheel -m 644 "$source_dir/worker.plist" "$base/worker.plist"
ln "$base/worker.plist" "$pl"
made_pl=yes
unlink "$base/worker.plist"
touch "$db/attested"
classify
launchctl bootstrap system "$pl"
loaded=yes
n=0
until launchctl print "$job" 2>/dev/null | awk '/^[[:space:]]*state = running$/ {run=1} /^[[:space:]]*pid = [1-9]/ {pid=1} END {exit !(run&&pid)}'; do
    n=$((n+1))
    [ "$n" -le 15 ] || die '新系统路由组件未就绪。'
    sleep 1
done
trap - EXIT
echo 'Roamfin: 已安装路由组件。请打开应用完成用户代理设置。'
