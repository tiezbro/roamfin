//go:build darwin

package identity

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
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
func DefaultTunnel(ip string) bool {
	r, e := localRun(3, "/sbin/route", "-n", "get", "default")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(r, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "interface:" || !strings.HasPrefix(f[1], "utun") {
			continue
		}
		i, e := net.InterfaceByName(f[1])
		if e != nil {
			return false
		}
		a, e := i.Addrs()
		if e != nil {
			return false
		}
		for _, v := range a {
			if strings.Split(v.String(), "/")[0] == ip {
				return true
			}
		}
	}
	return false
}
