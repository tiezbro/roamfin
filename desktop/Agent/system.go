package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type system struct{}

func run(timeout int, name string, args ...string) (string, error) {
	c, stop := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer stop()
	cmd := exec.CommandContext(c, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=/Users/roamfin-example"}
	cmd.WaitDelay = time.Second
	out, e := cmd.Output()
	if e != nil {
		return "", fmt.Errorf("%s: %w", filepath.Base(name), e)
	}
	return strings.TrimSpace(string(out)), nil
}

type link struct{ Mode, Device, Gateway string }

func (system) network(s settings) link {
	// The en* default is scoped when an exit is selected. Never use utun as next hop.
	text, e := run(3, "/usr/sbin/netstat", "-rn", "-f", "inet")
	if e != nil {
		return link{Mode: "wait"}
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" || !strings.HasPrefix(f[3], "en") || !strings.Contains(f[2], "U") {
			continue
		}
		gw := f[1]
		mac := ""
		if gw == s.OfficeGateway {
			a, _ := run(2, "/usr/sbin/arp", "-n", gw)
			for _, row := range strings.Split(a, "\n") {
				words := strings.Fields(row)
				if len(words) >= 6 && words[2] == "at" && words[5] == f[3] {
					mac = words[3]
					break
				}
			}
		}
		return link{s.classify(gw, mac), f[3], gw}
	}
	return link{Mode: "wait"}
}
func (sys system) fetch(s settings) ([]string, error) {
	if sys.network(s).Mode != "office" {
		return nil, fmt.Errorf("请先连接办公室网络再同步")
	}
	out, e := run(9, "/usr/bin/ssh", "-F", "/dev/null", "-nT", "-oBatchMode=yes", "-oConnectTimeout=4", "-oForwardAgent=no", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no", "-oIdentitiesOnly=yes", "-i", "/Users/roamfin-example/.ssh/roamfin_key", "root@"+s.OfficeGateway, "set -e; cat /etc/openclash/china_ip_route.ipset; echo; echo EXCEPTIONS; nft list set inet fw4 china_ip_route_pass")
	if e != nil {
		return nil, e
	}
	return feed(out)
}

type Peer struct {
	ID                               string
	Online, ExitNode, ExitNodeOption bool
	TailscaleIPs, AllowedIPs         []string
}
type Status struct {
	BackendState   string
	Self           Peer
	Peer           map[string]Peer
	ExitNodeStatus *struct{ ID string }
}
type Prefs struct {
	RouteAll, CorpDNS, WantRunning bool
	ExitNodeIP, ExitNodeID         string
}

func exitTLS() bool {
	ch := make(chan bool, 2)
	for _, host := range []string{"www.google.com", "chatgpt.com"} {
		go func(h string) {
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp4", h+":443", &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12})
			if e == nil {
				c.Close()
			}
			ch <- e == nil
		}(host)
	}
	return <-ch || <-ch
}

func (system) routed() bool {
	r, err := run(3, "/sbin/route", "-n", "get", "default")
	if err != nil {
		return false
	}
	for _, li := range strings.Split(r, "\n") {
		f := strings.Fields(li)
		if len(f) != 2 || f[0] != "interface:" || !strings.HasPrefix(f[1], "utun") {
			continue
		}
		iface, e := net.InterfaceByName(f[1])
		if e != nil {
			return false
		}
		addrs, _ := iface.Addrs()
		for _, ip := range addrs {
			if strings.Split(ip.String(), "/")[0] == self {
				return true
			}
		}
	}
	return false
}

func (s settings) classify(gw, mac string) string {
	a, err := netip.ParseAddr(gw)
	if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
		return "wait"
	}
	if gw != s.OfficeGateway {
		return "away"
	}
	parts := strings.Split(strings.ToLower(mac), ":")
	if len(parts) != 6 {
		return "wait"
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	if strings.Join(parts, ":") == s.OfficeMAC {
		return "office"
	}
	return "away"
}

type view struct {
	Running, Offers, Ready, Accept, Mismatch bool
	ExitID                                   string
}

func (system) snapshot(c settings) (view, error) {
	var s Status
	var p Prefs
	status, e := run(4, ts, "status", "--json")
	if e != nil || json.Unmarshal([]byte(status), &s) != nil {
		return view{}, fmt.Errorf("无法读取 Tailscale 状态")
	}
	if s.BackendState != "Running" || !slices.Contains(s.Self.TailscaleIPs, self) {
		return view{}, nil
	}
	prefs, e := run(4, ts, "debug", "prefs")
	if e != nil || json.Unmarshal([]byte(prefs), &p) != nil {
		return view{}, fmt.Errorf("无法读取 Tailscale 偏好")
	}
	return parseState(c, s, p), nil
}
func parseState(c settings, s Status, p Prefs) view {
	v := view{Running: s.BackendState == "Running" && slices.Contains(s.Self.TailscaleIPs, self) && p.WantRunning, Accept: p.RouteAll, Mismatch: true}
	if p.ExitNodeID != "" || p.ExitNodeIP != "" || s.ExitNodeStatus != nil {
		v.ExitID = "unknown"
	}
	if s.ExitNodeStatus != nil && s.ExitNodeStatus.ID != "" {
		v.ExitID = s.ExitNodeStatus.ID
	}
	if p.ExitNodeID != "" {
		v.ExitID = p.ExitNodeID
	}
	for _, g := range s.Peer {
		if g.ID != c.ExitID || !slices.Contains(g.TailscaleIPs, c.ExitIP) {
			continue
		}
		v.Mismatch = false
		v.Offers = slices.Contains(g.AllowedIPs, c.OfficeCIDR)
		v.Ready = g.Online && g.ExitNodeOption && p.CorpDNS
		if v.ExitID == "unknown" && p.ExitNodeIP == c.ExitIP {
			v.ExitID = g.ID
		}
	}
	return v
}
func (system) still(id string) bool {
	if !idPattern.MatchString(id) {
		return false
	}
	r, e := run(4, ts, "debug", "prefs")
	var p Prefs
	return e == nil && json.Unmarshal([]byte(r), &p) == nil && p.WantRunning && p.ExitNodeID == id
}
func (system) healthy(s settings, through bool) bool {
	if _, e := run(6, ts, "ping", "--peerapi", "--c=1", "--timeout=4s", s.ExitIP); e != nil {
		return false
	}
	if !through {
		return true
	}
	r, e := run(6, ts, "dns", "query", "--json", "www.baidu.com", "A")
	var ans struct {
		ResponseCode string
		Answers      []json.RawMessage
	}
	return e == nil && json.Unmarshal([]byte(r), &ans) == nil && ans.ResponseCode == "RCodeSuccess" && len(ans.Answers) > 0 && exitTLS()
}
func (system) set(s settings, exit, accept bool) error {
	flags := []string{"set", fmt.Sprintf("--accept-routes=%t", accept)}
	if exit {
		flags = append(flags, "--exit-node="+s.ExitIP, "--exit-node-allow-lan-access=false")
	} else {
		flags = append(flags, "--exit-node=")
	}
	_, e := run(9, ts, flags...)
	return e
}
