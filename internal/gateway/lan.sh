# Read-only, invoked as sh -s after setting canonical private CIDR arguments.
set -efu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
[ "$(uname -s)" = Linux ]
platform=linux
if [ -r /etc/openwrt_release ]; then
    platform=openwrt
    command -v jsonfilter >/dev/null
    command -v ifstatus >/dev/null
    command -v uci >/dev/null
    [ -r /etc/config/dhcp ] && [ -r /etc/config/network ] || exit 1
fi
printf 'lan-v1 %s\n' "$platform"

# Only on-link kernel routes with a preferred source can nominate a device.
# Never return the upstream address or use a default route as a client hint.
links=$({ ip -4 route show default && ip -4 route show scope link && echo done; } | awk -v wanted=" $* " '
$1=="nexthop" {exit 1}
$1=="default" {for (i=2;i<NF;i++) if ($i=="dev") wan[$(i+1)]=1}
$1~/^[0-9.]+\/[0-9]+$/ && (wanted=="  " || index(wanted, " " $1 " ")) {
    dev=src=scope=""
    for (i=2;i<NF;i++) {
        if ($i=="dev") dev=$(i+1)
        if ($i=="src") src=$(i+1)
        if ($i=="scope") scope=$(i+1)
    }
    if (dev!="" && src!="" && (scope=="" || scope=="link")) {
        if (++n>64) exit 1
        line[n]=dev " " $1 " " src
        device[n]=dev
    }
}
END {if ($0!="done") exit 1; for (i=1;i<=n;i++) print line[i], (device[i] in wan ? "upstream" : "local")}')
[ -n "$links" ] || { echo done; exit 0; }

# Only selected fields of explicit, enabled DHCP sections. A missing router
# option never implies that dnsmasq advertised the interface address.
openwrt_lans() {
    printf 'lan -\n'
    i=0
    while [ "$i" -lt 64 ]; do
        section="dhcp.@dhcp[$i]"
        uci -q get "$section" >/dev/null || return 0
        i=$((i+1))
        name=$(uci -q get "$section.interface") || continue
        case "$name" in ''|*[!a-zA-Z0-9_]*|wan*|loopback) continue;; esac
        [ "$#" -gt 0 ] || [ "$name" = lan ] || continue
        printf '%s %s\n' "$name" "$section"
    done
    exit 1
}
if [ "$platform" = openwrt ]; then
    configured=$(openwrt_lans "$@")
    # Resolve each logical interface once, even on a multi-VLAN router.
    lans=$(printf '%s\n' "$configured" | while read -r name section; do
        [ "$(uci -q get "network.$name.proto")" = static ] || continue
        state=$(ifstatus "$name") || continue
        [ "$(printf '%s\n' "$state" | jsonfilter -e '@.up')" = true ] || continue
        l3=$(printf '%s\n' "$state" | jsonfilter -e '@.l3_device') || continue
        printf '%s\n' "$l3" | awk 'NR!=1 || !/^[a-zA-Z0-9_.-]+$/ {exit 1}' || continue
        printf '%s %s %s\n' "$l3" "$name" "$section"
    done)
fi
printf '%s\n' "$links" | while read -r dev cidr src direction; do
    case "$dev" in ''|*[!a-zA-Z0-9_.-]*|-*|wan*|lo|tun*|tap*|wg*|tailscale*|docker*|veth*) continue;; esac
    router=-
    if [ "$platform" = openwrt ]; then
        # Resolve the logical network to netifd's actual L3 device. A bridge
        # port or the lower Ethernet device of a VLAN cannot supply its MAC.
        match=$(printf '%s\n' "$lans" | awk -v dev="$dev" '
            $1==dev {
                if (name!="" && name!=$2 || ($3!="-" && ++n>1)) exit 1
                name=$2; section=$3
            } END {if (name!="") print name,section}')
        [ -n "$match" ] || continue
        name=${match% *}
        section=${match#* }
        [ "$direction" != upstream ] || [ "$name" = lan ] || continue
        if [ "$section" = - ]; then
            router=section-missing
        elif [ "$(uci -q get "$section.ignore" || echo 0)" = 0 ] &&
           [ "$(uci -q get "$section.dhcpv4" || echo server)" = server ] && pidof dnsmasq >/dev/null; then
            options=$(uci -q -d '|' get "$section.dhcp_option" || true)
            router=$(printf '%s\n' "$options" | awk -F'|' '
                {for (i=1;i<=NF;i++) if ($i~/^(3|option:router)(,|$)/) {
                    if (++n>1 || $i!~/^(3|option:router),[0-9.]+$/) exit 1
                    sub(/^[^,]+,/,"",$i)
                    value=$i
                }} END {print n ? value : "option-missing"}')
        else
            router=disabled
        fi
    else
        # Linux without netifd: only explicitly scoped downstream interfaces.
        [ "$#" -gt 0 ] && [ "$direction" = local ] || continue
        case "$dev" in lan*|br-lan*) ;;
            *) [ -d "/sys/class/net/$dev/bridge" ] || [ -f "/proc/net/vlan/$dev" ] || continue;;
        esac
    fi
    addresses=$(ip -4 addr show dev "$dev" scope global)
    printf '%s\n' "$addresses" | awk -v expected="$src/${cidr#*/}" '
        $1=="inet" && $2==expected {n++} END {exit n!=1}' || exit 1
    link=$(ip link show dev "$dev")
    mac=$(printf '%s\n' "$link" | awk '
        /<([^>]*,)?UP(,|>)/ {up=1}
        / master / {exit 1}
        $1=="link/ether" {n++; mac=$2}
        END {if (!up || n!=1) exit 1; print mac}')
    printf 'lan %s %s %s %s %s\n' "$dev" "$cidr" "$src" "$mac" "$router"
done
# The SSH server supplies the endpoint of this authenticated connection.
# Only its own IPv4 and port are emitted; the client fields are discarded.
printf '%s\n' "${SSH_CONNECTION:-}" | awk 'NF==4 && $3~/^[0-9.]+$/ && $4~/^[0-9]+$/ { print "ssh-endpoint " $3 " " $4 }'
echo done
