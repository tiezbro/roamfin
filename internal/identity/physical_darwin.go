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
		_, indexErr := strconv.ParseUint(f[3][2:], 10, 16)
		if e != nil || !g.Is4() || !g.IsGlobalUnicast() || indexErr != nil || len(f[3]) > 5 ||
			!strings.Contains(f[2], "G") || strings.ContainsAny(f[2], "RB") {
			return "", "", errors.New("invalid physical default")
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
		if out.Source != "" && (out.Source != ip.String() || out.Prefix != p.String()) {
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
	out.MAC, e = physicalGatewayMAC(arp, gw, dev)
	if e != nil {
		return PhysicalPath{}, e
	}
	route, e := localRun(2, "/sbin/route", "-n", "get", gw)
	if e != nil || !directGateway(route, out) {
		return PhysicalPath{}, errors.New("physical gateway is not a direct neighbor")
	}
	return out, nil
}

// An ARP entry can outlive a more-specific route through another router.
func directGateway(route string, path PhysicalPath) bool {
	var device, flags, hop string
	for _, line := range strings.Split(route, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "interface:":
			if len(f) != 2 || device != "" {
				return false
			}
			device = f[1]
		case "flags:":
			if len(f) != 2 || flags != "" {
				return false
			}
			flags = f[1]
		case "gateway:":
			if len(f) != 2 || hop != "" {
				return false
			}
			hop = f[1]
		}
	}
	if device != path.Interface || !strings.HasPrefix(flags, "<") || !strings.HasSuffix(flags, ">") {
		return false
	}
	up := false
	for _, flag := range strings.Split(flags[1:len(flags)-1], ",") {
		switch flag {
		case "UP":
			up = true
		case "GATEWAY", "REJECT", "BLACKHOLE", "LOCAL":
			return false
		}
	}
	if !up || hop == "" {
		return up
	}
	if suffix, ok := strings.CutPrefix(hop, "link#"); ok {
		n, e := strconv.ParseUint(suffix, 10, 32)
		return e == nil && n > 0
	}
	mac, e := canonicalGatewayMAC(hop)
	return e == nil && mac == path.MAC
}

func physicalGatewayMAC(arp, gw, dev string) (string, error) {
	var mac string
	for _, line := range strings.Split(arp, "\n") {
		w := strings.Fields(line)
		if len(w) < 6 || w[1] != "("+gw+")" || w[2] != "at" || w[4] != "on" || w[5] != dev {
			continue
		}
		value, e := canonicalGatewayMAC(w[3])
		if e != nil {
			return "", e
		}
		if mac != "" && mac != value {
			return "", errors.New("ambiguous physical gateway MAC")
		}
		mac = value
	}
	if mac == "" {
		return "", errors.New("physical gateway MAC unavailable")
	}
	return mac, nil
}
func canonicalGatewayMAC(raw string) (string, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return "", errors.New("incomplete physical gateway MAC")
	}
	for i := range parts {
		if len(parts[i]) == 1 {
			parts[i] = "0" + parts[i]
		}
	}
	m, e := net.ParseMAC(strings.Join(parts, ":"))
	if e != nil || len(m) != 6 || m[0]&1 != 0 || m.String() == "00:00:00:00:00:00" {
		return "", errors.New("invalid physical gateway MAC")
	}
	return m.String(), nil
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
			addrs, err := net.InterfaceAddrs()
			if err != nil {
				return false
			}
			local := make(map[netip.Addr]struct{}, len(addrs))
			for _, addr := range addrs {
				if n, ok := addr.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(n.IP); ok {
						local[ip.Unmap()] = struct{}{}
					}
				}
			}
			for _, family := range []string{"inet", "inet6"} {
				table, err := localRun(3, "/usr/sbin/netstat", "-rn", "-f", family)
				if err != nil || !publicRoutesTunneled(table, device, family == "inet6", local) {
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
func publicRoutesTunneled(table, device string, v6 bool, local map[netip.Addr]struct{}) bool {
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
			// Darwin installs host routes to the Mac's own global addresses
			// on lo0. Receipt at a local address is not external egress.
			// Require exact assigned address, host/LLINFO flags and no
			// forwarding, reject or blackhole flag; never exempt a subnet.
			if _, own := local[ip]; own && bits == ip.BitLen() && f[3] == "lo0" &&
				strings.Contains(f[2], "H") && strings.Contains(f[2], "L") &&
				!strings.ContainsAny(f[2], "GRB") {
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
