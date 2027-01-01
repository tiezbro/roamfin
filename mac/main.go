// Roamfin: device-specific user agent and a narrowly scoped IPv4 route worker.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	rt "github.com/tiezbro/roamfin/internal/runtime"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const gatewayID = "nExampleGateway"
const (
	ts    = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
	state = "/Users/roamfin-example/.local/state/roamfin/auto"
	admin = "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes"
	db    = "/var/db/roamfin"
)

func run(timeout int, name string, args ...string) (string, error) {
	c, stop := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer stop()
	cmd := exec.CommandContext(c, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + os.Getenv("HOME")}
	cmd.WaitDelay = time.Second
	out, e := cmd.Output()
	if e != nil {
		if name == admin+"/msroute" {
			if ex, ok := e.(*exec.ExitError); ok {
				log.Printf("msroute: %.300s", ex.Stderr)
			}
		}
		return "", fmt.Errorf("%s: %w", filepath.Base(name), e)
	}
	return strings.TrimSpace(string(out)), nil
}
func atomic(path, s string) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(s)
	ec := f.Close()
	if e != nil {
		return e
	}
	if ec != nil {
		return ec
	}
	return os.Rename(f.Name(), path)
}
func exists(path string) bool { _, err := os.Stat(path); return err == nil }

type link struct{ Mode, Device, Gateway string }

func physical() link {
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
		if gw == officeGW {
			a, _ := run(2, "/usr/sbin/arp", "-n", gw)
			for _, row := range strings.Split(a, "\n") {
				words := strings.Fields(row)
				if len(words) >= 6 && words[2] == "at" && words[5] == f[3] {
					mac = words[3]
					break
				}
			}
		}
		return link{classify(gw, mac), f[3], gw}
	}
	return link{Mode: "wait"}
}
func syncFeed() error {
	if physical().Mode != "office" {
		return fmt.Errorf("sync requires office")
	}
	out, e := run(9, "/usr/bin/ssh", "-F", "/dev/null", "-nT", "-oBatchMode=yes", "-oConnectTimeout=4", "-oForwardAgent=no", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no", "-oIdentitiesOnly=yes", "-i", "/Users/roamfin-example/.ssh/roamfin_key", "root@"+officeGW, "set -e; cat /etc/openclash/china_ip_route.ipset; echo; echo EXCEPTIONS; nft list set inet fw4 china_ip_route_pass")
	if e != nil {
		return e
	}
	prefixes, e := feed(out)
	if e != nil {
		return e
	}
	if err := atomic(state+"/cn4.txt", strings.Join(prefixes, "\n")+"\n"); err != nil {
		return err
	}
	log.Println("OpenClash IPv4 prefixes refreshed:", len(prefixes))
	return nil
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
type view struct {
	Running, Offers, Ready, Accept bool
	Exit                           string
}

func parse(s Status, p Prefs) view {
	v := view{Running: s.BackendState == "Running" && p.WantRunning && slices.Contains(s.Self.TailscaleIPs, self), Accept: p.RouteAll}
	if p.ExitNodeID != "" || p.ExitNodeIP != "" || s.ExitNodeStatus != nil {
		v.Exit = "other"
	}
	for _, g := range s.Peer {
		if g.ID != gatewayID || !slices.Contains(g.TailscaleIPs, peerIP) {
			continue
		}
		v.Offers = slices.Contains(g.AllowedIPs, officeLAN)
		v.Ready = g.Online && g.ExitNodeOption && p.CorpDNS
		if (p.ExitNodeID == g.ID && g.ID != "") || p.ExitNodeIP == peerIP || (s.ExitNodeStatus != nil && s.ExitNodeStatus.ID == g.ID) {
			v.Exit = "office"
		}
	}
	return v
}
func snapshot() (view, error) {
	var s Status
	var p Prefs
	a, e := run(4, ts, "status", "--json")
	if e != nil {
		return view{}, e
	}
	if json.Unmarshal([]byte(a), &s) != nil {
		return view{}, fmt.Errorf("status unreadable")
	}
	if s.BackendState != "Running" {
		return view{}, nil
	}
	a, e = run(4, ts, "debug", "prefs")
	if e != nil {
		return view{}, e
	}
	if json.Unmarshal([]byte(a), &p) != nil {
		return view{}, fmt.Errorf("preferences unreadable")
	}
	return parse(s, p), nil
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

// A failed status request must not cause us to clear a manually selected exit.
func managedStillSelected() bool {
	r, err := run(4, ts, "debug", "prefs")
	var p Prefs
	return err == nil && json.Unmarshal([]byte(r), &p) == nil && p.WantRunning && p.ExitNodeID == gatewayID
}
func peerOK() bool {
	_, err := run(6, ts, "ping", "--peerapi", "--c=1", "--timeout=4s", peerIP)
	return err == nil
}
func set(args ...string) error { _, err := run(9, ts, append([]string{"set"}, args...)...); return err }
func defaultTS() bool {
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

type agent struct {
	last                                             link
	lastAction                                       string
	checkNext, retry, refresh, manual, timeToInspect time.Time
	failures                                         int
}

const active = state + "/active"
const owned = state + "/managed"

func (a *agent) say(s string) {
	if s == a.lastAction {
		return
	}
	a.lastAction = s
	log.Print(s)
	_ = atomic(state+"/status", time.Now().Format(time.RFC3339)+" "+s+"\n")
}
func (a *agent) step() {
	if info, err := os.Stat(state + "/testing"); err == nil && time.Since(info.ModTime()) < 90*time.Second {
		return
	}
	l := physical()
	if l != a.last {
		os.Remove(active)
		*a = agent{last: l}
		a.say("正在确认网络 " + l.Mode)
		return
	}
	paused := exists(state + "/pause")
	if l.Mode == "wait" {
		os.Remove(active)
		return
	}
	now := time.Now()
	if !paused && l.Mode == "office" && now.Before(a.timeToInspect) {
		return
	}
	v, e := snapshot()
	if e != nil || !v.Running {
		os.Remove(active)
		if exists(owned) && managedStillSelected() {
			a.failures++
			if (a.failures >= 3 || l.Mode == "office") && set("--exit-node=") == nil {
				os.Remove(owned)
				a.retry = now.Add(90 * time.Second)
				a.say("自动出口状态异常，已恢复当地网络")
				return
			}
		}
		a.say("等待 Tailscale 上线")
		return
	}
	mode := l.Mode
	if paused {
		mode = "paused"
	}
	if mode == "office" && v.Exit == "" && !v.Accept && now.After(a.refresh) {
		a.refresh = now.Add(6 * time.Hour)
		if err := syncFeed(); err != nil {
			log.Print("保留上次地址库，更新失败 ", err)
			a.refresh = now.Add(10 * time.Minute)
		}
	}
	if physical() != l {
		return
	}
	managed := exists(owned)
	if mode == "away" && v.Exit == "" && managed {
		os.Remove(owned)
		os.Remove(active)
		a.manual = now.Add(10 * time.Minute)
	}
	healthy := v.Ready
	if mode == "away" && v.Exit != "other" {
		if v.Exit == "" && (now.Before(a.manual) || now.Before(a.retry)) {
			a.say("保留当地出口，等待重试")
			return
		}
		if now.After(a.checkNext) {
			ok := v.Ready && peerOK()
			if ok && v.Exit == "office" && managed {
				// Check real DNS through the exit too. No user requests, credentials or IP reports.
				r, err := run(6, ts, "dns", "query", "--json", "www.baidu.com", "A")
				var ans struct {
					ResponseCode string
					Answers      []json.RawMessage
				}
				ok = err == nil && json.Unmarshal([]byte(r), &ans) == nil && ans.ResponseCode == "RCodeSuccess" && len(ans.Answers) > 0 && exitTLS()
			}
			if !ok {
				a.failures++
				a.checkNext = now.Add(9 * time.Second)
			} else {
				a.failures = 0
				a.checkNext = now.Add(45 * time.Second)
			}
		}
		healthy = healthy && a.failures == 0
	}
	action := decide(mode, v.Exit, v.Offers, v.Accept, healthy, managed)
	if action != "split" && action != "protect" {
		os.Remove(active)
	}
	if physical() != l {
		return
	}
	switch action {
	case "office":
		e = set("--exit-node=", "--accept-routes=false")
		if e == nil {
			os.Remove(owned)
			a.say("已恢复办公室直连")
		}
	case "keep":
		os.Remove(owned)
		a.timeToInspect = now.Add(30 * time.Second)
		a.say("办公室直连，保留 Tailscale 私网")
	case "away":
		if v.Exit == "" {
			if err := atomic(owned, "office\n"); err != nil {
				a.say("无法记录自动切换状态")
				return
			}
		}
		e = set("--accept-routes=true", "--exit-node="+peerIP, "--exit-node-allow-lan-access=false")
		if e != nil && v.Exit == "" {
			os.Remove(owned)
		}
		a.checkNext = time.Time{}
		if e == nil {
			a.say("已选择办公室出口，正在核对连通性")
		}
	case "split", "protect":
		if action == "protect" && managed && a.failures >= 3 && managedStillSelected() {
			e = set("--exit-node=")
			if e == nil {
				os.Remove(active)
				os.Remove(owned)
				a.retry = now.Add(90 * time.Second)
				a.say("办公室出口失联，已退回当地网络")
			}
		} else if defaultTS() {
			if err := atomic(active, l.Gateway+"\n"); err != nil {
				a.say("路由请求失败")
				return
			}
			if action == "protect" {
				a.say("办公室连接异常，正在重试")
			} else {
				a.say("异地出口已连接，已请求国内分流")
			}
		} else {
			os.Remove(active)
			a.say("等待出口路由")
		}
	case "release":
		e = set("--exit-node=", "--accept-routes="+fmt.Sprint(l.Mode != "office"))
		if e == nil {
			os.Remove(owned)
			a.say("已暂停并释放自动选择的出口")
		}
	case "respect":
		a.say("自动化暂停，保留手动设置")
	case "probe":
		if v.Offers && !v.Accept {
			e = set("--accept-routes=true")
		}
		a.say("等待办公室网关可达，保留当地上网")
	}
	if e != nil {
		a.say("Tailscale 设置失败，稍后重试")
		log.Print(e)
	}
}
func loop(tick func(), stop func()) {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for {
		tick()
		select {
		case <-quit:
			return
		case <-time.After(5 * time.Second):
		}
	}
}
func main() {
	log.SetFlags(log.Ldate | log.Ltime)
	if len(os.Args) == 4 && os.Args[1] == "prepare-rollback-v1" && os.Getuid() == 0 && os.Geteuid() == 0 {
		fp, e := prepareRollbackAttestationV1(os.Args[2], os.Args[3])
		if e != nil {
			log.Fatal(e)
		}
		fmt.Print(fp)
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "verify-upgrade-v1" && os.Getuid() == 0 && os.Geteuid() == 0 {
		epoch, e := strconv.ParseUint(os.Args[4], 10, 64)
		if e != nil {
			log.Fatal("invalid upgrade epoch")
		}
		if e = verifyGenericUpgradeV1(os.Args[2], os.Args[3], epoch); e != nil {
			log.Fatal(e)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "verify-legacy-idle-v1" && os.Getuid() == 0 && os.Geteuid() == 0 {
		uid, err := strconv.ParseUint(os.Args[2], 10, 32)
		if err != nil {
			log.Fatal("invalid migration UID")
		}
		if err = verifyLegacyIdleV1(uint32(uid)); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "verify-provision-v1" && os.Getuid() == 0 && os.Geteuid() == 0 {
		if err := verifyProvisionV1(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 2 {
		log.Fatal("use agent, status, sync, worker or cleanup")
	}
	if os.Args[1] == "protocol-v1" {
		printWorkerProtocol()
		return
	}
	if os.Getuid() == 0 {
		if os.Args[1] == "system-binding-fingerprint-v1" && os.Geteuid() == 0 {
			a, err := rt.LoadSystemAttestation()
			if err != nil {
				log.Fatal(err)
			}
			fmt.Print(rt.BindingFingerprint(a))
			return
		}
		if os.Args[1] == "claim-install-owner-v1" {
			if err := claimInstallOwner(os.Stdin); err != nil {
				log.Fatal(err)
			}
			return
		}
		if os.Args[1] == "worker-v1" {
			if err := workerV1(); err != nil {
				log.Fatal(err)
			}
			return
		}
		if os.Args[1] == "worker" {
			lock, err := rt.AcquireSystemController()
			if err != nil {
				log.Fatal(err)
			}
			defer lock.Close()
			worker()
			return
		}
		if os.Args[1] == "cleanup" {
			if err := clear(); err != nil {
				log.Fatal(err)
			}
			return
		}
		log.Fatal("user action requires unprivileged login")
	}
	if os.Getuid() != 60501 {
		log.Fatal("this build is for the designated Mac login")
	}
	if e := os.MkdirAll(state, 0700); e != nil {
		log.Fatal(e)
	}
	switch os.Args[1] {
	case "check-health":
		if !peerOK() || !exitTLS() {
			log.Fatal("probe failed")
		}
		fmt.Println("peerapi and external TLS ready")
	case "status":
		v, e := snapshot()
		fmt.Println(physical(), v, e, "exitRoute", defaultTS(), "paused", exists(state+"/pause"))
	case "sync":
		if err := syncFeed(); err != nil {
			log.Fatal(err)
		}
	case "agent":
		a := agent{}
		loop(a.step, func() { os.Remove(active) })
	default:
		log.Fatal("unknown mode")
	}
}
