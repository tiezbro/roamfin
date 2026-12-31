// User-only agent. Installed separately from the app by explicit user action.
// Never launches or writes a privileged helper. The existing worker reads
// active + cn4.txt and expires a lease if this agent goes away.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

type backend interface {
	network(settings) link
	snapshot(settings) (view, error)
	healthy(settings, bool) bool
	still(string) bool
	routed() bool
	fetch(settings) ([]string, error)
	set(settings, bool, bool) error
}
type agent struct {
	dir                                            string
	sys                                            backend
	cfg                                            settings
	last                                           link
	lastAction                                     string
	paused                                         bool
	checkNext, retry, refresh, manual, nextInspect time.Time
	failures                                       int
}

func (a *agent) path(file string) string { return filepath.Join(a.dir, file) }
func (a *agent) say(s string) {
	if a.lastAction == s {
		return
	}
	a.lastAction = s
	log.Print(s)
	_ = atomic(a.path("status"), time.Now().Format(time.RFC3339)+" "+s+"\n")
}
func (a *agent) clear() { _ = os.Remove(a.path("active")) }
func (a *agent) owns() string {
	b, e := readLimited(a.path("managed"), 128)
	if e != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if id == "office" {
		return defaultID
	}
	if idPattern.MatchString(id) {
		return id
	}
	return ""
}
func (a *agent) testing() bool {
	info, e := os.Stat(a.path("testing"))
	return e == nil && time.Since(info.ModTime()) < 90*time.Second
}
func (a *agent) unchanged() bool {
	if a.testing() || exists(a.path("pause")) != a.paused || a.sys.network(a.cfg) != a.last {
		return false
	}
	c, e := readSettings(a.dir)
	return e == nil && reflect.DeepEqual(c, a.cfg)
}
func (a *agent) change(exit, accept bool, expected string) bool {
	if !a.unchanged() {
		return false
	}
	// Probing can take several seconds. A manual selection made while a
	// health check was running always has priority over this stale cycle.
	if expected == "" {
		v, err := a.sys.snapshot(a.cfg)
		if err != nil || !v.Running || v.ExitID != "" || (exit && !v.Ready) {
			return false
		}
	} else if !a.sys.still(expected) {
		return false
	}
	if !a.unchanged() {
		return false
	}
	if exit && expected == "" {
		if err := atomic(a.path("managed"), a.cfg.ExitID+"\n"); err != nil {
			a.say("无法记录自动选择的出口")
			return false
		}
	}
	if err := a.sys.set(a.cfg, exit, accept); err != nil {
		if exit && expected == "" && !a.sys.still(a.cfg.ExitID) {
			os.Remove(a.path("managed"))
		}
		a.say("Tailscale 设置失败，稍后重试")
		return false
	}
	if !exit {
		os.Remove(a.path("managed"))
		a.clear()
	}
	return true
}
func (a *agent) sync() (int, error) {
	source, err := a.sys.fetch(a.cfg)
	if err != nil {
		return 0, err
	}
	if !a.unchanged() {
		return 0, errors.New("网络或配置已变化，取消同步")
	}
	return updateFeed(a.dir, a.cfg, source)
}
func (a *agent) step(now time.Time) {
	if a.testing() {
		return
	}
	c, e := readSettings(a.dir)
	if e != nil {
		a.say("配置未通过校验，已暂停应用更改")
		return
	}
	paused := exists(a.path("pause"))
	if !reflect.DeepEqual(c, a.cfg) || a.paused != paused {
		if !paused && (!reflect.DeepEqual(c.ViaOffice, a.cfg.ViaOffice) || a.paused) {
			_, e = updateFeed(a.dir, c, nil)
			if e != nil && (!os.IsNotExist(e) || len(c.ViaOffice) > 0) {
				if !os.IsNotExist(e) || !c.AutoSync || a.sys.network(c).Mode != "office" {
					a.say("无法生成国内地址库，请在办公室同步后重试")
					return
				}
			}
		}
		*a = agent{cfg: c, dir: a.dir, sys: a.sys, paused: paused}
	}
	l := a.sys.network(c)
	if l != a.last {
		a.clear()
		*a = agent{cfg: c, dir: a.dir, sys: a.sys, paused: paused, last: l}
		if l.Mode == "office" {
			a.say("正在确认办公室网络")
		} else if l.Mode == "away" {
			a.say("正在确认外部网络")
		} else {
			a.say("等待网络连接")
		}
		return
	}
	if l.Mode == "wait" {
		a.clear()
		return
	}
	if now.Before(a.nextInspect) {
		return
	}
	office := l.Mode == "office"
	wantExit := c.Mode == "full" || !office && (c.Mode == "split" || c.Mode == "auto")
	split := !office && (c.Mode == "split" || c.Mode == "auto")
	// The installed privileged worker still knows the original office.
	// A replacement office identity must not silently produce a full tunnel
	// while the Mac is on the original physical LAN.
	original := defaults()
	workerConflict := split && l.Gateway == original.OfficeGateway && (c.OfficeGateway != original.OfficeGateway || c.OfficeMAC != original.OfficeMAC) && a.sys.network(original).Mode != "away"
	if workerConflict {
		wantExit = false
		split = false
	}
	owned := a.owns()
	v, err := a.sys.snapshot(c)
	if err != nil || !v.Running {
		a.clear()
		if owned != "" && a.sys.still(owned) {
			a.failures++
			if !wantExit || paused || (c.Fallback && a.failures >= c.Failures) {
				if a.change(false, c.LANEnabled && !office, owned) {
					a.retry = now.Add(time.Duration(c.RetrySeconds) * time.Second)
					a.say("出口状态异常，已恢复当地网络")
					return
				}
			}
		}
		a.say("等待 Tailscale 上线")
		return
	}
	accept := !workerConflict && v.Offers && c.LANEnabled && (!office || wantExit)
	if v.ExitID != "" && v.ExitID != c.ExitID {
		a.clear()
		if owned != "" && v.ExitID == owned && a.change(false, accept, owned) {
			a.say("已释放旧出口，准备切换")
			return
		}
		a.say("保留手动选择的其他出口")
		return
	}
	if paused {
		a.clear()
		if owned != "" && v.ExitID == owned {
			if a.change(false, !office && c.LANEnabled && v.Offers, owned) {
				a.say("已暂停并释放自动选择的出口")
			}
		} else {
			a.say("已暂停自动切换")
		}
		return
	}
	if v.Mismatch {
		a.clear()
		if owned != "" && v.ExitID == owned && a.sys.still(owned) {
			a.change(false, false, owned)
		}
		a.say("出口节点 ID 与地址未匹配，请检查 Tailscale 节点")
		return
	}
	lanWarning := !office && c.LANEnabled && !v.Offers
	if !wantExit {
		a.clear()
		if v.ExitID != "" || v.Accept != accept {
			if a.change(false, accept, v.ExitID) {
				a.say("已切换至本地直连")
			}
			return
		}
		os.Remove(a.path("managed"))
		if office && c.AutoSync && !now.Before(a.refresh) {
			a.refresh = now.Add(time.Duration(c.SyncHours) * time.Hour)
			if count, err := a.sync(); err != nil {
				log.Println("同步失败，保留原有地址库", err)
				a.refresh = now.Add(10 * time.Minute)
			} else {
				log.Println("已同步国内 IPv4 前缀", count)
			}
		}
		if workerConflict {
			a.say("当前网络仍被路由服务识别为原办公室，保留本地直连")
		} else if lanWarning {
			a.say("本地直连，未发现指定的办公室子网")
		} else if office {
			a.say("办公室直连，保留 Tailscale 私网")
		} else {
			a.say("本地直连，未选择出口")
		}
		a.nextInspect = now.Add(25 * time.Second)
		return
	}
	if !split {
		a.clear()
	}
	if v.ExitID == "" && owned != "" {
		a.clear()
		os.Remove(a.path("managed"))
		a.manual = now.Add(10 * time.Minute)
	}
	if v.ExitID == "" && (now.Before(a.manual) || now.Before(a.retry)) {
		a.say("保留当地出口，等待重试")
		return
	}
	if !now.Before(a.checkNext) {
		if v.Ready && a.sys.healthy(c, v.ExitID == c.ExitID && owned == c.ExitID) {
			a.failures = 0
			a.checkNext = now.Add(45 * time.Second)
		} else {
			a.failures++
			a.checkNext = now.Add(9 * time.Second)
		}
	}
	if !a.unchanged() {
		return
	}
	if v.ExitID == "" {
		if !v.Ready || a.failures > 0 {
			if v.Accept != accept && !a.change(false, accept, "") {
				return
			}
			a.say("等待办公室网关可达，保留当地上网")
			return
		}
		if a.change(true, accept, "") {
			a.checkNext = time.Time{}
			a.say("已选择办公室出口，正在核对连通性")
		}
		return
	}
	if owned == c.ExitID && a.failures >= c.Failures && c.Fallback {
		if a.change(false, accept, owned) {
			a.retry = now.Add(time.Duration(c.RetrySeconds) * time.Second)
			a.say("办公室出口失联，已退回当地网络")
		}
		return
	}
	if v.Accept != accept && v.Ready && !a.change(true, accept, v.ExitID) {
		return
	}
	if !a.sys.routed() {
		a.clear()
		a.say("等待办公室出口路由")
		return
	}
	if split {
		if !exists(a.path("cn4.txt")) {
			a.clear()
			a.say("缺少国内地址库，流量通过办公室")
			return
		}
		if e := atomic(a.path("active"), l.Gateway+"\n"); e != nil {
			a.say("国内分流请求失败")
			return
		}
	}
	if a.failures > 0 {
		a.say("出口连接异常，正在重试")
	} else if lanWarning {
		a.say("出口已连接，未发现指定的办公室子网")
	} else if split {
		a.say("异地出口已连接，已请求国内分流")
	} else {
		a.say("全部通过办公室出口")
	}
}

func cli(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("需要指定 agent、sync、validate 或 defaults")
	}
	switch args[0] {
	case "defaults":
		return json.NewEncoder(out).Encode(defaults())
	case "profile-status":
		if len(args) != 1 {
			return errors.New("unexpected profile-status arguments")
		}
		return profileStatus(out, identity.ObserveLocal, time.Now())
	case "validate":
		b, e := io.ReadAll(io.LimitReader(stdin, maxSettings+1))
		if e != nil {
			return e
		}
		s, e := decode(b)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(s)
	case "agent-v1":
		if len(args) != 1 {
			return errors.New("unexpected agent-v1 arguments")
		}
		return runAgentV1()
	case "agent", "sync":
	default:
		return errors.New("未知的操作")
	}
	if os.Getuid() != 60501 || os.Geteuid() != 60501 {
		return errors.New("代理仅支持此 Mac 配置的登录用户")
	}
	if e := os.MkdirAll(state, 0700); e != nil {
		return e
	}
	if info, e := os.Lstat(state); e != nil || !info.IsDir() || info.Mode().Perm()&022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 60501 {
		return errors.New("状态目录权限异常")
	}
	a := agent{dir: state, sys: system{}}
	if args[0] == "sync" {
		c, e := readSettings(state)
		if e != nil {
			return e
		}
		a.cfg = c
		a.last = a.sys.network(c)
		a.paused = exists(a.path("pause"))
		n, e := a.sync()
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, n)
		return e
	}
	lock, err := os.OpenFile(a.path("desktop-agent.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("已有用户代理正在运行")
	}
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	defer func() {
		if !a.testing() {
			a.clear()
		}
	}()
	for {
		a.step(time.Now())
		select {
		case <-quit:
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}

// profileStatus reads the same private profile as roamfinctl. The legacy
// agent remains guarded until the privileged v1 protocol is installed.
func profileStatus(out io.Writer, probe func() (identity.User, identity.Observation, error), now time.Time) error {
	u, o, e := probe()
	state := "identity-unavailable"
	if e == nil && o.Online {
		state = "unbound"
		st, e := config.UserStore(u.Home, uint32(u.UID), false)
		if e == nil {
			if _, e = st.Load(uint32(u.UID), o, now); e == nil {
				state = "saved-not-activated"
			} else if !os.IsNotExist(e) {
				state = "profile-invalid"
			}
		} else if !os.IsNotExist(e) {
			state = "profile-invalid"
		}
	}
	return json.NewEncoder(out).Encode(struct {
		Protocol int    `json:"protocol"`
		State    string `json:"state"`
	}{1, state})
}
func main() {
	if err := cli(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
