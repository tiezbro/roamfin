//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

const (
	txnDir       = "/etc/roamfin-gateway-transaction"
	guardBinary  = txnDir + "/guard"
	guardService = "roamfin-gateway-guard"
)

type outputLimit struct {
	bytes.Buffer
	limit int
}

func (b *outputLimit) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("command output limit")
	}
	return b.Buffer.Write(p)
}
func trustedCommand(ctx context.Context, path string, args []string, cred *syscall.Credential, timeout time.Duration) ([]byte, error) {
	return trustedInput(ctx, path, args, cred, timeout, nil)
}
func trustedInput(ctx context.Context, path string, args []string, cred *syscall.Credential, timeout time.Duration, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	var out outputLimit
	out.limit = 65536
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return nil, errors.New("gateway command failed")
	}
	return out.Bytes(), nil
}
func readBounded(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute file required")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > limit || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("invalid input file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("input size limit")
	}
	return raw, nil
}
func hashBytes(raw []byte) string { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func executableImage() ([]byte, error) {
	path, e := os.Executable()
	if e != nil {
		return nil, e
	}
	return readBounded(path, 32<<20)
}
func gatewayManager() string {
	if st, e := os.Stat("/sbin/procd"); e == nil && st.Mode().IsRegular() {
		return "procd"
	}
	if st, e := os.Stat("/usr/bin/systemctl"); e == nil && st.Mode().IsRegular() {
		return "systemd"
	}
	return ""
}
func hostObservation(ctx context.Context, c gs.Config) (string, error) {
	bind, e := c.Bind()
	if e != nil {
		return "", e
	}
	host, _, e := net.SplitHostPort(bind)
	if e != nil {
		return "", e
	}
	path := "/usr/bin/tailscale"
	if _, e = os.Stat(path); e != nil {
		path = "/usr/sbin/tailscale"
	}
	raw, e := trustedCommand(ctx, path, []string{"ip", "-4"}, nil, 5*time.Second)
	if e != nil || strings.TrimSpace(string(raw)) != host {
		return "", errors.New("configured Tailnet IP not observed on host")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || len(boot) == 0 || len(boot) > 256 {
		return "", errors.New("host boot identity unavailable")
	}
	// A plan is invalidated by reboot or a changed local Tailnet address.
	return hashBytes([]byte(strings.TrimSpace(string(boot)) + "|" + host + "|" + runtime.GOARCH)), nil
}
func dedicatedAccount() (*syscall.Credential, error) {
	u, e := user.Lookup(gs.ServiceUser)
	if e != nil {
		return nil, errors.New("create dedicated unprivileged roamfin account before installation")
	}
	g, e := user.LookupGroup(gs.ServiceUser)
	if e != nil {
		return nil, errors.New("dedicated service group missing")
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || uid == 0 {
		return nil, errors.New("invalid service UID")
	}
	gid, e := strconv.ParseUint(g.Gid, 10, 32)
	if e != nil || gid == 0 || g.Gid != u.Gid {
		return nil, errors.New("invalid service GID")
	}
	raw, e := readBounded("/etc/passwd", 1<<20)
	if e != nil {
		return nil, e
	}
	groups, e := readBounded("/etc/group", 1<<20)
	if e != nil {
		return nil, e
	}
	if !dedicatedAccountEntries(raw, groups, uint32(uid), uint32(gid)) {
		return nil, errors.New("service account must be non-login with unique UID and GID")
	}
	return publisherCredential(uint32(uid), uint32(gid)), nil
}

// Account allocators differ by distribution. Reject duplicate numeric
// identities, including a conflicting allocation by another package manager.
func dedicatedAccountEntries(passwd, group []byte, uid, gid uint32) bool {
	valid, users, groups := false, 0, 0
	for _, line := range strings.Split(string(passwd), "\n") {
		p := strings.Split(line, ":")
		if len(p) != 7 {
			continue
		}
		u, ue := strconv.ParseUint(p[2], 10, 32)
		g, ge := strconv.ParseUint(p[3], 10, 32)
		if ue == nil && u == uint64(uid) {
			users++
			if p[0] == gs.ServiceUser && ge == nil && g == uint64(gid) {
				valid = p[6] == "/bin/false" || p[6] == "/sbin/nologin" || p[6] == "/usr/sbin/nologin"
			}
		} else if p[0] == gs.ServiceUser {
			return false
		}
	}
	for _, line := range strings.Split(string(group), "\n") {
		p := strings.Split(line, ":")
		if len(p) != 4 {
			continue
		}
		g, e := strconv.ParseUint(p[2], 10, 32)
		if e == nil && g == uint64(gid) {
			if p[0] != gs.ServiceUser {
				return false
			}
			groups++
		} else if p[0] == gs.ServiceUser {
			return false
		}
	}
	return valid && users == 1 && groups == 1
}

// Drop inherited supplementary groups as well as effective UID/GID. A
// root SSH session must not lend its privileged groups to publisher commands.
func publisherCredential(uid, gid uint32) *syscall.Credential {
	return &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}
}

func unitPath(manager, name string) string {
	if manager == "systemd" {
		return "/etc/systemd/system/" + name
	}
	return "/etc/init.d/" + name
}
func guardFile(manager string) gs.ServiceFile {
	if manager == "systemd" {
		return gs.ServiceFile{Name: guardService + ".service", Contents: "[Unit]\nDescription=Roamfin independent installation recovery\nBefore=roamfin-gateway-serve.service roamfin-gateway-watch.service roamfin-gateway-capture.service\n[Service]\nType=simple\nExecStart=" + guardBinary + " gateway-guard\nRestart=on-failure\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n", Mode: 0644}
	}
	return gs.ServiceFile{Name: guardService, Contents: "#!/bin/sh /etc/rc.common\nSTART=94\nUSE_PROCD=1\nstart_service() {\n procd_open_instance\n procd_set_param command " + guardBinary + " gateway-guard\n procd_set_param respawn 3600 2 0\n procd_close_instance\n}\n", Mode: 0755}
}
func absent(path string) bool { _, e := os.Lstat(path); return os.IsNotExist(e) }
func writeNew(path string, raw []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return e
	}
	// The SSH transport deliberately inherits umask 077. Public program and
	// config modes must not be silently narrowed by the caller's umask.
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// Create with an initially private mode and set permissions on the opened
// directory, independent of the caller's umask; never chmod existing paths.
func mkdirNew(path string, mode os.FileMode) error {
	if e := os.Mkdir(path, 0700); e != nil {
		return e
	}
	d, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer d.Close()
	if e = d.Chmod(mode); e != nil {
		return e
	}
	return d.Sync()
}

func rootDirectory(path string) error {
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("unsafe root directory")
	}
	return nil
}
func unitOp(ctx context.Context, manager, name, op string) error {
	if manager == "systemd" {
		_, e := trustedCommand(ctx, "/usr/bin/systemctl", []string{op, name}, nil, 12*time.Second)
		return e
	}
	_, e := trustedCommand(ctx, unitPath(manager, name), []string{op}, nil, 12*time.Second)
	return e
}
func reload(ctx context.Context, manager string) error {
	if manager == "systemd" {
		_, e := trustedCommand(ctx, "/usr/bin/systemctl", []string{"daemon-reload"}, nil, 12*time.Second)
		return e
	}
	return nil
}

type LinuxInstaller struct {
	ctx       context.Context
	image     []byte
	cred      *syscall.Credential
	lock      *os.File
	priorLock *os.File
	health    []byte
}

func (l *LinuxInstaller) close() {
	if l.lock != nil {
		l.lock.Close()
		l.lock = nil
	}
	if l.priorLock != nil {
		l.priorLock.Close()
		l.priorLock = nil
	}
}
func (l *LinuxInstaller) preflight(p gs.InstallPlan) error {
	if p.Previous != nil {
		_, _, _, e := upgradeBaseline(p)
		return e
	}
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return e
	}
	for _, path := range []string{txnDir, filepath.Dir(gs.ConfigPath), filepath.Dir(gs.Binary), gs.CaptureDir, unitPath(p.Manager, guardFile(p.Manager).Name)} {
		if !absent(path) {
			return errors.New("existing gateway installation or recovery state; clean install blocked")
		}
	}
	for _, f := range files {
		if !absent(unitPath(p.Manager, f.Name)) {
			return errors.New("existing service file; clean install blocked")
		}
	}
	for _, path := range []string{"/etc", filepath.Dir(unitPath(p.Manager, files[0].Name)), "/usr/lib"} {
		if e = rootDirectory(path); e != nil {
			return errors.New("required root-owned parent missing")
		}
	}
	for _, path := range []string{"/etc", "/usr/lib"} {
		var stat syscall.Statfs_t
		if e = syscall.Statfs(path, &stat); e != nil || uint64(stat.Bavail)*uint64(stat.Bsize) < uint64(len(l.image)*2+10*1024*1024) {
			return errors.New("gateway needs sufficient persistent space for binary and recovery")
		}
	}
	return nil
}
func (l *LinuxInstaller) Arm(p gs.InstallPlan, deadline time.Time) (err error) {
	if e := l.preflight(p); e != nil {
		return e
	}
	var previousImage, previousConfig []byte
	var created os.FileInfo
	if p.Previous != nil {
		var archive string
		archive, previousImage, previousConfig, err = l.archiveUpgrade(p)
		if archive != "" {
			defer func() {
				if err != nil {
					if l.lock != nil {
						l.lock.Close()
						l.lock = nil
					}
					restoreUnarmed(context.Background(), p, archive, created)
				}
			}()
		}
		if err != nil {
			return err
		}
	}
	if e := os.Mkdir(txnDir, 0700); e != nil {
		return e
	}
	var e error
	created, e = os.Lstat(txnDir)
	if e != nil {
		return e
	}
	l.lock, e = os.OpenFile(txnDir+"/lock", os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	if e = syscall.Flock(int(l.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	plan, _ := json.Marshal(p)
	for _, file := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{txnDir + "/plan.json", plan, 0600}, {txnDir + "/deadline", []byte(strconv.FormatInt(deadline.Unix(), 10)), 0600}, {guardBinary, l.image, 0700},
	} {
		if e = writeNew(file.path, file.data, file.mode); e != nil {
			return e
		}
	}
	guard := guardFile(p.Manager)
	if p.Previous != nil {
		if e = writeNew(txnDir+"/previous-binary", previousImage, 0600); e != nil {
			return e
		}
		if e = writeNew(txnDir+"/previous-config", previousConfig, 0600); e != nil {
			return e
		}
	} else if e = writeNew(unitPath(p.Manager, guard.Name), []byte(guard.Contents), os.FileMode(guard.Mode)); e != nil {
		return e
	}
	if e = reload(l.ctx, p.Manager); e != nil {
		return e
	}
	if e = unitOp(l.ctx, p.Manager, guard.Name, "enable"); e != nil {
		return e
	}
	if e = unitOp(l.ctx, p.Manager, guard.Name, "start"); e != nil {
		return e
	}
	// Marker is produced by the separately supervised tool before it waits.
	for at := time.Now(); time.Since(at) < 10*time.Second; {
		if data, e := readBounded(txnDir+"/guard-ready", 128); e == nil && string(data) == p.Task {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("rollback guard did not acknowledge")
}
func (l *LinuxInstaller) Install(p gs.InstallPlan) error {
	if p.Previous != nil {
		return l.installUpgrade(p)
	}
	if e := mkdirNew(filepath.Dir(gs.Binary), 0755); e != nil {
		return e
	}
	if e := mkdirNew(filepath.Dir(gs.ConfigPath), 0755); e != nil {
		return e
	}
	if e := mkdirNew(gs.StateDir, 0700); e != nil {
		return e
	}
	if e := os.Chown(gs.StateDir, int(l.cred.Uid), int(l.cred.Gid)); e != nil {
		return e
	}
	if e := writeNew(gs.Binary, l.image, 0755); e != nil {
		return e
	}
	config, _ := json.Marshal(p.Config)
	if e := writeNew(gs.ConfigPath, config, 0644); e != nil {
		return e
	}
	if _, e := trustedCommand(l.ctx, gs.Binary, []string{"init-key", "--state", gs.StateDir}, l.cred, 8*time.Second); e != nil {
		return e
	}
	if !p.Config.TeamTransport() {
		if _, e := trustedCommand(l.ctx, gs.Binary, []string{"init-tls", "--state", gs.StateDir, "--endpoint", p.Config.Endpoint}, l.cred, 8*time.Second); e != nil {
			return e
		}
	}
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return e
	}
	for _, f := range files {
		if e = writeNew(unitPath(p.Manager, f.Name), []byte(f.Contents), os.FileMode(f.Mode)); e != nil {
			return e
		}
	}
	return reload(l.ctx, p.Manager)
}
func (l *LinuxInstaller) Start(p gs.InstallPlan) error {
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return e
	}
	for _, f := range files {
		if e = unitOp(l.ctx, p.Manager, f.Name, "start"); e != nil {
			return e
		}
	}
	return nil
}
func (l *LinuxInstaller) Verify(p gs.InstallPlan, deadline time.Time) error {
	for time.Now().Before(deadline.Add(-20 * time.Second)) {
		raw, e := trustedCommand(l.ctx, gs.Binary, []string{"service", "--component", "health"}, l.cred, 12*time.Second)
		if e == nil {
			l.health = raw
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("gateway signed rule health not verified")
}
func (l *LinuxInstaller) Enable(p gs.InstallPlan) error {
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return e
	}
	for _, f := range files {
		if e = unitOp(l.ctx, p.Manager, f.Name, "enable"); e != nil {
			return e
		}
	}
	return nil
}
func (l *LinuxInstaller) Commit(p gs.InstallPlan) error {
	if len(l.health) == 0 {
		return errors.New("no service health evidence")
	}
	if e := writeNew(txnDir+"/health.json", l.health, 0600); e != nil {
		return e
	}
	if e := writeNew(txnDir+"/committed", []byte(p.Task), 0600); e != nil {
		return e
	}
	// Once the terminal receipt is durable the guard must never roll back.
	// A failed disable leaves it inert on later boots; no success is undone.
	guard := guardFile(p.Manager)
	_ = unitOp(context.Background(), p.Manager, guard.Name, "stop")
	_ = unitOp(context.Background(), p.Manager, guard.Name, "disable")
	return nil
}
func (l *LinuxInstaller) Rollback(p gs.InstallPlan) error {
	// The original SSH context may have disappeared. Recovery is independent.
	return rollbackGateway(context.Background(), p)
}

// Move only a newly owned directory. The fallback is a fixed same-parent
// path for the confirmed task, never a copy or an overwrite. Return the
// observed archive path even when recovery is resumed after the rename.
func archiveDirectory(src, primary, fallback string, rename func(string, string) error) (string, error) {
	hasPrimary := !absent(primary)
	hasFallback := fallback != "" && !absent(fallback)
	if (hasPrimary && rootDirectory(primary) != nil) || (hasFallback && rootDirectory(fallback) != nil) || (hasPrimary && hasFallback) {
		return "", errors.New("recovery archive conflict")
	}
	if absent(src) {
		if hasPrimary {
			return primary, nil
		}
		if hasFallback {
			return fallback, nil
		}
		return "", nil
	}
	if hasPrimary || hasFallback || rootDirectory(src) != nil {
		return "", errors.New("recovery archive conflict")
	}
	if e := rename(src, primary); e != nil {
		if !errors.Is(e, syscall.EXDEV) || fallback == "" {
			return "", e
		}
		if e = rename(src, fallback); e != nil {
			return "", e
		}
		return fallback, nil
	}
	return primary, nil
}

func rollbackGateway(ctx context.Context, p gs.InstallPlan) error {
	if !absent(txnDir + "/committed") {
		return errors.New("successful installation is not an interrupted transaction")
	}
	if p.Previous != nil {
		return rollbackUpgrade(ctx, p)
	}
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return e
	}
	// Refuse to stop, disable or remove unknown/changed service definitions.
	for _, f := range files {
		path := unitPath(p.Manager, f.Name)
		if absent(path) {
			continue
		}
		if raw, e := readBounded(path, 65536); e != nil || !bytes.Equal(raw, []byte(f.Contents)) {
			return errors.New("service definition changed; manual review")
		}
	}
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		path := unitPath(p.Manager, f.Name)
		if absent(path) {
			continue
		}
		if e = unitOp(ctx, p.Manager, f.Name, "stop"); e != nil {
			return e
		}
		if e = unitOp(ctx, p.Manager, f.Name, "disable"); e != nil {
			return e
		}
		if e = os.Remove(path); e != nil {
			return e
		}
	}
	if e = reload(ctx, p.Manager); e != nil {
		return e
	}
	// Preserve generated keys/config and binary for inspection. Never remove
	// another installation or recursively delete data from an unknown path.
	if _, e = archiveDirectory(filepath.Dir(gs.ConfigPath), txnDir+"/archived-config", "", os.Rename); e != nil {
		return e
	}
	// /usr and /etc need not share a filesystem. On EXDEV, retain the exact
	// binary tree beside its original path on the same filesystem and record
	// that deterministic, task-scoped location in the private transaction.
	binaryDir := filepath.Dir(gs.Binary)
	fallback := filepath.Join(filepath.Dir(binaryDir), ".roamfin-gateway-archive-"+p.Task)
	archived, e := archiveDirectory(binaryDir, txnDir+"/archived-binary", fallback, os.Rename)
	if e != nil {
		return e
	}
	if archived == fallback {
		receipt := txnDir + "/binary-archive"
		if absent(receipt) {
			if e = writeNew(receipt, []byte(fallback), 0600); e != nil {
				return e
			}
		} else if b, e := readBounded(receipt, 4096); e != nil || string(b) != fallback {
			return errors.New("recovery archive receipt conflict")
		}
	}
	if absent(txnDir + "/rolled-back") {
		return writeNew(txnDir+"/rolled-back", []byte(p.Task), 0600)
	}
	return nil
}
func guardRun(ctx context.Context) error {
	raw, e := readBounded(txnDir+"/plan.json", 32768)
	if e != nil {
		return e
	}
	p, e := gs.DecodePlan(raw)
	if e != nil {
		return e
	}
	image, e := executableImage()
	if e != nil || hashBytes(image) != p.Artifact {
		return errors.New("guard artifact mismatch")
	}
	if !absent(txnDir+"/committed") || !absent(txnDir+"/rolled-back") {
		return idleGuard(ctx)
	}
	deadlineRaw, e := readBounded(txnDir+"/deadline", 128)
	if e != nil {
		return e
	}
	deadline, e := strconv.ParseInt(string(deadlineRaw), 10, 64)
	if e != nil {
		return e
	}
	if absent(txnDir + "/guard-ready") {
		if e = writeNew(txnDir+"/guard-ready", []byte(p.Task), 0600); e != nil {
			return e
		}
	}
	// Cap the waiting interval even after clock changes or reboot.
	limit := time.Now().Add(gs.GuardDuration)
	for time.Now().Unix() < deadline && time.Now().Before(limit) {
		if !absent(txnDir+"/committed") || !absent(txnDir+"/rolled-back") {
			return idleGuard(ctx)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	f, e := os.OpenFile(txnDir+"/lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	for {
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
			break
		}
		if !absent(txnDir+"/committed") || !absent(txnDir+"/rolled-back") {
			return idleGuard(ctx)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if !absent(txnDir+"/committed") || !absent(txnDir+"/rolled-back") {
		f.Close()
		return idleGuard(ctx)
	}
	if e = rollbackGateway(context.Background(), p); e != nil {
		return e
	}
	f.Close()
	return idleGuard(ctx)
}
func idleGuard(ctx context.Context) error { <-ctx.Done(); return nil }

// Stock OpenWrt does not ship BusyBox adduser/addgroup. Its package
// manager uses the distribution's /lib/functions.sh account helpers.
// Keep the existing BusyBox path for installations which supply both tools.
// Distribution helpers use optional, unset package environment variables.
const openWrtAccountScript = `set -e
. /lib/functions.sh
command -v lock >/dev/null
test -d /var/lock
lock /var/lock/roamfin-account
trap 'lock -u /var/lock/roamfin-account' EXIT
if user_exists roamfin || group_exists roamfin; then exit 1; fi
gid="$(group_add_next roamfin)"
case "$gid" in ''|*[!0-9]*) exit 1;; esac
test "$gid" -gt 0
user_add roamfin "" "$gid" roamfin /nonexistent /bin/false
`

type accountRunner func(context.Context, string, []string, *syscall.Credential, time.Duration) ([]byte, error)

func procdAccountCommands(ctx context.Context, busybox, native bool, run accountRunner) error {
	if busybox {
		if _, e := run(ctx, "/usr/sbin/addgroup", []string{"-S", gs.ServiceUser}, nil, 10*time.Second); e != nil {
			return e
		}
		if _, e := run(ctx, "/usr/sbin/adduser", []string{"-S", "-D", "-H", "-s", "/bin/false", "-G", gs.ServiceUser, gs.ServiceUser}, nil, 10*time.Second); e != nil {
			return errors.New("service account creation incomplete; inspect dedicated group")
		}
		return nil
	}
	if !native {
		return errors.New("OpenWrt account helpers unavailable; create dedicated non-login account explicitly")
	}
	if _, e := run(ctx, "/bin/sh", []string{"-c", openWrtAccountScript}, nil, 20*time.Second); e != nil {
		return errors.New("OpenWrt service account creation incomplete; inspect dedicated account and group")
	}
	return nil
}

func provisionProcdAccount(ctx context.Context) error {
	available := func(path string) bool {
		st, e := os.Stat(path)
		return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
	}
	st, e := os.Lstat("/lib/functions.sh")
	native := e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
	return procdAccountCommands(ctx, available("/usr/sbin/addgroup") && available("/usr/sbin/adduser"), native, trustedCommand)
}

func provisionAccount(ctx context.Context, manager string) error {
	if _, e := dedicatedAccount(); e == nil {
		return nil
	}
	// No replacement, password changes, or account repair. A name conflict
	// requires the administrator to inspect it rather than overwriting it.
	if _, e := user.Lookup(gs.ServiceUser); e == nil {
		return errors.New("existing account is not suitable")
	}
	if _, e := user.LookupGroup(gs.ServiceUser); e == nil {
		return errors.New("existing group needs explicit review")
	}
	switch manager {
	case "systemd":
		shell := "/usr/sbin/nologin"
		if _, e := os.Stat(shell); e != nil {
			shell = "/sbin/nologin"
		}
		if _, e := trustedCommand(ctx, "/usr/sbin/useradd", []string{"--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", shell, gs.ServiceUser}, nil, 15*time.Second); e != nil {
			return e
		}
	case "procd":
		if e := provisionProcdAccount(ctx); e != nil {
			return e
		}
	default:
		return errors.New("unsupported service manager")
	}
	_, e := dedicatedAccount()
	return e
}
func transactionStatus(digest string) (map[string]any, error) {
	dir := txnDir
	p, e := planAt(dir)
	if e != nil {
		return nil, e
	}
	actual, e := p.Digest()
	if e != nil || actual != digest {
		previous, previousDir, err := activeCommit()
		if err != nil {
			return nil, errors.New("transaction differs from confirmed plan")
		}
		d, _ := previous.Digest()
		if d != digest {
			return nil, errors.New("transaction differs from confirmed plan")
		}
		p, dir = previous, previousDir
	}
	status := "guard-not-acknowledged"
	if !absent(dir + "/guard-ready") {
		status = "pending-recovery-or-install"
	}
	if !absent(dir + "/rolled-back") {
		status = "rolled-back"
	}
	result := map[string]any{"status": status, "taskId": p.Task}
	if !absent(dir + "/committed") {
		result["status"] = "committed"
		health, e := readBounded(dir+"/health.json", 65536)
		if e != nil {
			return nil, e
		}
		var v json.RawMessage
		if e = json.Unmarshal(health, &v); e != nil {
			return nil, e
		}
		result["health"] = v
	}
	return result, nil
}
func gatewayInstallCommand(ctx context.Context, command string, args []string, out io.Writer) error {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("gateway transaction requires explicit root authorization")
	}
	if command == "gateway-admin" {
		f := flag.NewFlagSet(command, flag.ContinueOnError)
		f.SetOutput(io.Discard)
		d := f.String("digest", "", "exact committed plan digest")
		if e := f.Parse(args); e != nil || f.NArg() != 0 || *d == "" {
			return errors.New("gateway-admin requires committed plan digest")
		}
		status, e := transactionStatus(*d)
		if e != nil || status["status"] != "committed" {
			return errors.New("gateway install not committed")
		}
		p, _, e := activeCommit()
		if e != nil {
			return e
		}
		planDigest, _ := p.Digest()
		if planDigest != *d {
			return errors.New("active committed gateway differs")
		}
		cfg, e := readServiceConfig()
		if e != nil || cfg != p.Config {
			return errors.New("installed gateway configuration changed")
		}
		image, e := readBounded(gs.Binary, 32<<20)
		if e != nil || hashBytes(image) != p.Artifact {
			return errors.New("installed gateway artifact changed")
		}
		request, e := io.ReadAll(io.LimitReader(os.Stdin, 128*1024+1))
		if e != nil {
			return e
		}
		if _, e = gs.DecodeAdmin(request, cfg, time.Now()); e != nil {
			return e
		}
		cred, e := dedicatedAccount()
		if e != nil {
			return e
		}
		result, e := trustedInput(ctx, gs.Binary, []string{"gateway-admin-wire"}, cred, 20*time.Second, request)
		if e != nil {
			return e
		}
		_, e = out.Write(result)
		return e
	}
	if command == "gateway-account" {
		if len(args) != 1 || args[0] != "--create-roamfin" {
			return errors.New("explicit dedicated account creation confirmation required")
		}
		if e := provisionAccount(ctx, gatewayManager()); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "dedicated-account-verified"})
	}
	if command == "gateway-status" {
		f := flag.NewFlagSet(command, flag.ContinueOnError)
		f.SetOutput(io.Discard)
		d := f.String("digest", "", "exact gateway plan digest")
		if e := f.Parse(args); e != nil || f.NArg() != 0 || *d == "" {
			return errors.New("gateway-status requires plan digest")
		}
		v, e := transactionStatus(*d)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(v)
	}
	if command == "gateway-guard" {
		if len(args) != 0 {
			return errors.New("invalid guard arguments")
		}
		return guardRun(ctx)
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "canonical gateway config")
	plan := f.String("plan", "", "canonical gateway plan")
	digest := f.String("digest", "", "confirmed gateway plan digest")
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid gateway transaction arguments")
	}
	image, e := executableImage()
	if e != nil {
		return e
	}
	manager := gatewayManager()
	if manager == "" {
		return errors.New("unsupported gateway service manager")
	}
	cred, e := dedicatedAccount()
	if e != nil {
		return e
	}
	l := &LinuxInstaller{ctx: ctx, image: image, cred: cred}
	defer l.close()
	switch command {
	case "gateway-plan":
		if *config == "" || *plan != "" || *digest != "" {
			return errors.New("gateway-plan requires config only")
		}
		raw, e := readBounded(*config, 16384)
		if e != nil {
			return e
		}
		c, e := gs.Decode(raw)
		if e != nil {
			return e
		}
		target, e := hostObservation(ctx, c)
		if e != nil {
			return e
		}
		var p gs.InstallPlan
		if !absent(txnDir) {
			old, _, err := activeCommit()
			if err != nil {
				return err
			}
			p, e = gs.NewTransportUpgrade(old, manager, runtime.GOARCH, target, hashBytes(image), c, time.Now())
		} else {
			p, e = gs.NewInstallPlan(manager, runtime.GOARCH, target, hashBytes(image), c, time.Now())
		}
		if e != nil {
			return e
		}
		if e = l.preflight(p); e != nil {
			return e
		}
		raw, e = json.Marshal(p)
		if e != nil {
			return e
		}
		_, e = out.Write(raw)
		return e
	case "gateway-apply":
		if *config != "" || *plan == "" || *digest == "" {
			return errors.New("gateway-apply requires exact approved plan and digest")
		}
		raw, e := readBounded(*plan, 32768)
		if e != nil {
			return e
		}
		p, e := gs.DecodePlan(raw)
		if e != nil {
			return e
		}
		target, e := hostObservation(ctx, p.Config)
		if e != nil {
			return e
		}
		if e = gs.ExecuteClean(p, *digest, manager, runtime.GOARCH, target, hashBytes(image), time.Now, l); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, string(l.health))
		return e
	default:
		return errors.New("unknown gateway command")
	}
}
