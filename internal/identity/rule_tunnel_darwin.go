//go:build darwin

package identity

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// TeamRuleDial obtains fresh peer evidence and binds the request to the actual
// utun interface owning the Tailscale address. No fallback to other interfaces.
func TeamRuleDial(ctx context.Context, u User, o Observation, id, ip, host string) (net.Conn, error) {
	current, err := CurrentUser()
	if err != nil || current != u {
		return nil, errors.New("login changed")
	}
	status, err := userCommand(u, "status", "--json")
	if err != nil {
		return nil, errors.New("rule peer not verified")
	}
	prefs, err := userCommand(u, "debug", "prefs")
	if err != nil || ParseRulePeer(status, prefs, o, id, ip) != nil {
		return nil, errors.New("rule peer not verified")
	}
	target, _, err := net.SplitHostPort(host)
	if err != nil || target != ip {
		return nil, errors.New("rules destination changed")
	}
	raw, err := localRun(3, "/sbin/route", "-n", "get", ip)
	if err != nil {
		return nil, errors.New("Tailnet route unavailable")
	}
	name, err := teamTunnelName(raw)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("Tailnet interface unavailable")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	found := false
	for _, a := range addresses {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr() == o.IPv4 {
			found = true
		}
	}
	if !found {
		return nil, errors.New("Tailnet interface identity mismatch")
	}
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(o.IPv4.String())}, Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if e := c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
		}); e != nil {
			return e
		}
		return bindErr
	}}
	return d.DialContext(ctx, "tcp4", host)
}
func teamTunnelName(raw string) (string, error) {
	var name string
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "interface:" {
			continue
		}
		if name != "" || !strings.HasPrefix(f[1], "utun") {
			return "", errors.New("not a unique Tailnet tunnel")
		}
		name = f[1]
	}
	if name == "" {
		return "", errors.New("Tailnet tunnel unavailable")
	}
	return name, nil
}
