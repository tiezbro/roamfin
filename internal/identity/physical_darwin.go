//go:build darwin

package identity

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func localRun(seconds int, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	c.WaitDelay = time.Second
	var out limitedBuffer
	c.Stdout = &out
	if e := c.Run(); e != nil {
		return "", e
	}
	return out.String(), nil
}

type PhysicalPath struct{ Gateway, Interface, MAC, Source, Prefix string }

func ParsePhysicalDefaults(text string) (string, string, error) {
	var gateway, device string
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" || !strings.HasPrefix(f[3], "en") || !strings.Contains(f[2], "U") {
			continue
		}
		g, e := netip.ParseAddr(f[1])
		if e != nil || !g.Is4() || !g.IsGlobalUnicast() || g.IsLinkLocalUnicast() {
			continue
		}
		if gateway != "" && (gateway != f[1] || device != f[3]) {
			return "", "", errors.New("ambiguous physical default")
		}
		gateway, device = f[1], f[3]
	}
	if gateway == "" {
		return "", "", errors.New("physical default unavailable")
	}
	return gateway, device, nil
}
func ObservePhysical() (PhysicalPath, error) {
	text, e := localRun(3, "/usr/sbin/netstat", "-rn", "-f", "inet")
	if e != nil {
		return PhysicalPath{}, e
	}
	gw, dev, e := ParsePhysicalDefaults(text)
	if e != nil {
		return PhysicalPath{}, e
	}
	iface, e := net.InterfaceByName(dev)
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return PhysicalPath{}, errors.New("physical interface unavailable")
	}
	addresses, e := iface.Addrs()
	if e != nil {
		return PhysicalPath{}, e
	}
	var out PhysicalPath
	for _, a := range addresses {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || !n.Contains(net.ParseIP(gw)) || n.IP.Equal(net.ParseIP(gw)) {
			continue
		}
		ones, total := n.Mask.Size()
		if total != 32 || ones < 1 || ones > 30 {
			continue
		}
		ip := netip.MustParseAddr(n.IP.To4().String())
		p := netip.PrefixFrom(ip, ones).Masked()
		if out.Source != "" && out.Source != ip.String() {
			return PhysicalPath{}, errors.New("ambiguous physical source")
		}
		out = PhysicalPath{Gateway: gw, Interface: dev, Source: ip.String(), Prefix: p.String()}
	}
	if out.Source == "" {
		return PhysicalPath{}, errors.New("physical source unavailable")
	}
	arp, e := localRun(2, "/usr/sbin/arp", "-n", gw)
	if e != nil {
		return PhysicalPath{}, e
	}
	for _, line := range strings.Split(arp, "\n") {
		w := strings.Fields(line)
		if len(w) < 6 || w[1] != "("+gw+")" || w[2] != "at" || w[4] != "on" || w[5] != dev {
			continue
		}
		parts := strings.Split(w[3], ":")
		if len(parts) != 6 {
			continue
		}
		for i := range parts {
			if len(parts[i]) == 1 {
				parts[i] = "0" + parts[i]
			}
		}
		m, e := net.ParseMAC(strings.Join(parts, ":"))
		if e == nil && len(m) == 6 {
			out.MAC = m.String()
			break
		}
	}
	if out.MAC == "" {
		return PhysicalPath{}, errors.New("physical gateway MAC unavailable")
	}
	return out, nil
}
func DefaultTunnel(ip string) bool { return defaultTunnel(ip) != "" }
func DualStackTunnel(ip string) bool {
	device := defaultTunnel(ip)
	if device == "" {
		return false
	}
	v6, e := localRun(3, "/sbin/route", "-n", "get", "-inet6", "default")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(v6, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "interface:" {
			if f[1] != device {
				return false
			}
			for _, family := range []string{"inet", "inet6"} {
				table, err := localRun(3, "/usr/sbin/netstat", "-rn", "-f", family)
				if err != nil || !publicRoutesTunneled(table, device, family == "inet6") {
					return false
				}
			}
			return true
		}
	}
	return false
}

// Default routes alone cannot rule out a more-specific public exception.
// Ignore interface-scoped entries (including the physical default) that do
// not participate in unbound lookups. Do not remove any foreign routes.
func publicRoutesTunneled(table, device string, v6 bool) bool {
	found := false
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "Routing" || f[0] == "Internet:" || f[0] == "Internet6:" || f[0] == "Destination" {
			continue
		}
		if len(f) < 4 {
			return false
		}
		if strings.Contains(f[2], "I") || !strings.Contains(f[2], "U") {
			continue
		}
		if f[0] == "default" {
			found = true
		} else {
			addr, length, explicit := strings.Cut(f[0], "/")
			addr, _, _ = strings.Cut(addr, "%")
			bits := 128
			if !v6 {
				// Darwin abbreviates network destinations, e.g. 172.16/12.
				octets := 1 + strings.Count(addr, ".")
				if octets > 4 {
					return false
				}
				bits = octets * 8
				addr += strings.Repeat(".0", 4-octets)
			}
			if explicit {
				var err error
				bits, err = strconv.Atoi(length)
				if err != nil {
					return false
				}
			}
			ip, err := netip.ParseAddr(addr)
			if err != nil || ip.Is6() != v6 || bits < 0 || bits > ip.BitLen() {
				return false
			}
			if nonPublic(ip, bits) {
				continue
			}
		}
		if f[3] != device || strings.ContainsAny(f[2], "RB") {
			return false
		}
	}
	return found
}

var localRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

func nonPublic(ip netip.Addr, bits int) bool {
	for _, local := range localRanges {
		if bits >= local.Bits() && local.Contains(ip) {
			return true
		}
	}
	return false
}

func defaultTunnel(ip string) string {
	r, e := localRun(3, "/sbin/route", "-n", "get", "default")
	if e != nil {
		return ""
	}
	for _, line := range strings.Split(r, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "interface:" || !strings.HasPrefix(f[1], "utun") {
			continue
		}
		i, e := net.InterfaceByName(f[1])
		if e != nil {
			return ""
		}
		a, e := i.Addrs()
		if e != nil {
			return ""
		}
		for _, v := range a {
			if strings.Split(v.String(), "/")[0] == ip {
				return f[1]
			}
		}
	}
	return ""
}
