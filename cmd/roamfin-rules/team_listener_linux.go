//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func teamInterface(ip netip.Addr) (string, error) {
	interfaces, e := net.Interfaces()
	if e != nil {
		return "", e
	}
	found := ""
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, e := i.Addrs()
		if e != nil {
			continue
		}
		for _, a := range addresses {
			p, e := netip.ParsePrefix(a.String())
			if e != nil || p.Addr() != ip {
				continue
			}
			// The reviewed gateway's official Tailscale daemon owns this address.
			// Confirm the kernel interface is a TUN, not a LAN Ethernet alias.
			raw, e := os.ReadFile(filepath.Join("/sys/class/net", i.Name, "tun_flags"))
			if e != nil {
				return "", errors.New("Tailnet address is not on a kernel tunnel")
			}
			flags, e := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
			if e != nil || flags&1 == 0 || found != "" {
				return "", errors.New("ambiguous Tailnet tunnel")
			}
			found = i.Name
		}
	}
	if found == "" {
		return "", errors.New("Tailnet tunnel not found")
	}
	return found, nil
}

// The first SO_BINDTODEVICE bind is supported without additional privileges
// on Linux 5.7+. If unsupported, fail closed; never broaden the listening scope.
func listenTeam(ctx context.Context, address string) (net.Listener, error) {
	host, _, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	ip, e := netip.ParseAddr(host)
	if e != nil || !ip.Is4() || !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || ip.String() == "100.100.100.100" {
		return nil, errors.New("invalid Tailnet listen address")
	}
	device, e := teamInterface(ip)
	if e != nil {
		return nil, e
	}
	cfg := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if e := c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		}); e != nil {
			return e
		}
		return bindErr
	}}
	return cfg.Listen(ctx, "tcp4", address)
}
