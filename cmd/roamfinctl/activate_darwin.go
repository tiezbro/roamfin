//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

const userAgentLabel = "io.github.tiezbro.roamfin.agent"
const installedAgent = "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/agent-v2"
const agentPlistXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>io.github.tiezbro.roamfin.agent</string>
<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/agent-v2</string><string>agent-v1</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>12</integer>
<key>ProcessType</key><string>Background</string>
</dict></plist>`

func launchctl(args ...string) error {
	_, err := launchctlOutput(args...)
	return err
}

func launchctlOutput(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	return cmd.Output()
}

// Legacy uninstall disables the same label persistently. Only an explicit
// activation, after verifying absence and creating our own plist, may enable
// it again. Return an undo action only for a setting we actually changed.
func enableForActivation(domain string, run func(...string) ([]byte, error)) (func() error, error) {
	raw, err := run("print-disabled", domain)
	if err != nil || !bytes.Contains(raw, []byte("disabled services")) {
		return nil, errors.New("cannot verify launch agent enablement")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=>")
		if strings.TrimSpace(key) != strconv.Quote(userAgentLabel) {
			continue
		}
		if ok {
			switch strings.TrimSpace(value) {
			case "enabled", "false":
				return nil, nil
			case "disabled", "true":
				job := domain + "/" + userAgentLabel
				if _, err := run("enable", job); err != nil {
					return nil, errors.New("cannot enable user agent")
				}
				return func() error { _, err := run("disable", job); return err }, nil
			}
		}
		return nil, errors.New("unknown launch agent enablement")
	}
	return nil, nil
}

// launchctl bootout may return while a GUI job is still registered / exiting.
// Only a definite "service not found" (113), with the exact prior PID gone,
// permits lease/descriptor cleanup. A replaced job is never stopped again.
type launchAgentObservation struct {
	present bool
	program string
	pid     int
}

func observeLaunchAgent(ctx context.Context, job string) (launchAgentObservation, error) {
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "print", job)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	raw, err := cmd.Output()
	if err != nil {
		var x *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &x) && x.ExitCode() == 113 {
			return launchAgentObservation{}, nil
		}
		return launchAgentObservation{}, err
	}
	result := launchAgentObservation{present: true}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		switch key {
		case "program":
			if result.program == "" {
				result.program = value
			}
		case "pid":
			if result.pid == 0 {
				n, err := strconv.Atoi(value)
				if err != nil || n <= 1 {
					return launchAgentObservation{}, errors.New("invalid launch agent PID")
				}
				result.pid = n
			}
		}
	}
	if result.program == "" {
		return launchAgentObservation{}, errors.New("launch agent program unavailable")
	}
	return result, nil
}

func priorAgentAlive(ctx context.Context, uid int, pid int) (bool, error) {
	if pid == 0 {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "uid=,comm=")
	cmd.WaitDelay = time.Second
	raw, err := cmd.Output()
	if err != nil {
		var x *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &x) && x.ExitCode() == 1 && len(bytes.TrimSpace(raw)) == 0 {
			return false, nil
		}
		return false, err
	}
	return strings.Join(strings.Fields(string(raw)), " ") == fmt.Sprintf("%d %s", uid, installedAgent), nil
}

func waitStoppedAgent(ctx context.Context, initial launchAgentObservation, observe func() (launchAgentObservation, error), alive func(int) (bool, error), pause func() error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		latest, err := observe()
		if err != nil {
			return err
		}
		if latest.present {
			if latest.program != initial.program || (latest.pid != 0 && latest.pid != initial.pid) {
				return errors.New("launch agent was replaced while stopping")
			}
		} else {
			running, err := alive(initial.pid)
			if err != nil {
				return err
			}
			if !running {
				return nil
			}
		}
		if err := pause(); err != nil {
			return err
		}
	}
}

func stopExactUserAgent(job string, uid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	observe := func() (launchAgentObservation, error) { return observeLaunchAgent(ctx, job) }
	alive := func(pid int) (bool, error) { return priorAgentAlive(ctx, uid, pid) }
	initial, err := observe()
	if err != nil {
		return err
	}
	if !initial.present {
		return nil
	}
	if initial.program != installedAgent {
		return errors.New("registered launch agent program changed")
	}
	if initial.pid != 0 {
		running, err := alive(initial.pid)
		if err != nil || !running {
			return errors.New("registered launch agent process changed")
		}
	}
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "bootout", job)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	if err = cmd.Run(); err != nil {
		return err
	}
	return waitStoppedAgent(ctx, initial, observe, alive, func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	})
}

func installedAgentTrusted() bool {
	for path := filepath.Dir(installedAgent); ; path = filepath.Dir(path) {
		fi, e := os.Lstat(path)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if path == "/" {
			break
		}
	}
	fi, e := os.Lstat(installedAgent)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", installedAgent).Run() == nil
}
func userLaunchDir(home string, uid uint32) (string, error) {
	for _, path := range []string{home, filepath.Join(home, "Library")} {
		fi, e := os.Lstat(path)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uid {
			return "", errors.New("untrusted user Library")
		}
	}
	dir := filepath.Join(home, "Library", "LaunchAgents")
	fi, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		if e = os.Mkdir(dir, 0700); e != nil {
			return "", e
		}
		fi, e = os.Lstat(dir)
	}
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uid {
		return "", errors.New("untrusted LaunchAgents directory")
	}
	return dir, nil
}
func removeUnchangedPlist(path string) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	f.Close()
	if e == nil && bytes.Equal(raw, []byte(agentPlistXML)) {
		_ = os.Remove(path)
	}
}

// activateAgent is a separate explicit ordinary-user operation after the
// root installer has actually produced a fresh matching worker response.
func activateAgent(out io.Writer, probe identityProbe, now time.Time) error {
	u, o, e := probe()
	if e != nil || !o.Online || u.UID != os.Getuid() || u.UID < 501 {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil {
		return e
	}
	fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
	if e != nil {
		return e
	}
	w, e := rt.ReadSystemStatus(now)
	if e != nil || w.BindingFingerprint != fp || w.State == "stopped" || w.State == "attestation-changed" || !installedAgentTrusted() {
		return errors.New("matching installed worker not ready")
	}
	domain := fmt.Sprintf("gui/%d", u.UID)
	job := domain + "/" + userAgentLabel
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	initial, e := observeLaunchAgent(ctx, job)
	if e != nil {
		return errors.New("cannot verify existing user agent")
	}
	if initial.present {
		if a, e := st.AgentStatus(uint32(u.UID), fp, now); e == nil && initial.program == installedAgent && a.Build == w.Build {
			return json.NewEncoder(out).Encode(map[string]string{"status": "already-active", "agentBuild": a.Build})
		}
		return errors.New("existing agent requires migration or recovery")
	}
	dir, e := userLaunchDir(u.Home, uint32(u.UID))
	if e != nil {
		return e
	}
	path := filepath.Join(dir, userAgentLabel+".plist")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return errors.New("existing user agent plist requires migration")
	}
	if _, e = f.WriteString(agentPlistXML); e != nil {
		f.Close()
		removeUnchangedPlist(path)
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		removeUnchangedPlist(path)
		return e
	}
	if e = f.Close(); e != nil {
		removeUnchangedPlist(path)
		return e
	}
	restoreDisabled, e := enableForActivation(domain, launchctlOutput)
	if e != nil {
		removeUnchangedPlist(path)
		return e
	}
	startedAt := time.Now()
	rollback := func() error {
		if err := stopExactUserAgent(job, u.UID); err != nil {
			return err
		}
		removeUnchangedPlist(path)
		if restoreDisabled != nil {
			return restoreDisabled()
		}
		return nil
	}
	if e = launchctl("bootstrap", domain, path); e != nil {
		return errors.Join(errors.New("user agent bootstrap failed"), rollback())
	}
	for time.Since(startedAt) < 30*time.Second {
		if a, e := st.AgentStatus(uint32(u.UID), fp, time.Now()); e == nil && a.Build == w.Build && !a.ObservedAt.Before(startedAt) && launchctl("print", job) == nil {
			latest, e := rt.ReadSystemStatus(time.Now())
			if e != nil || latest.BindingFingerprint != fp || latest.Build != w.Build || latest.State == "stopped" || latest.State == "attestation-changed" {
				break
			}
			return json.NewEncoder(out).Encode(map[string]string{"status": "active", "agentBuild": a.Build, "workerBuild": w.Build, "agentState": a.State})
		}
		time.Sleep(time.Second)
	}
	return errors.Join(errors.New("expected user agent did not respond; activation rolled back or requires recovery"), rollback())
}

// deactivateAgent stops only the exact generated v1 user service. Ownership
// is consulted after the process has stopped, so a manually selected or
// uncertain exit is never cleared. Saved configuration remains untouched.
func deactivateAgent(out io.Writer, probe identityProbe, now time.Time, preserve bool) error {
	u, o, e := probe()
	if u.UID != os.Getuid() || u.UID < 501 || (!preserve && (e != nil || !o.Online)) {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), preserve)
	if e != nil {
		return e
	}
	var p config.Profile
	var fp string
	if !preserve {
		p, e = st.Load(uint32(u.UID), o, now)
		if e != nil {
			return e
		}
		fp, e = rt.ProfileFingerprint(p.Base, p.Binding)
		if e != nil {
			return e
		}
	}

	dir, e := userLaunchDir(u.Home, uint32(u.UID))
	if e != nil {
		return e
	}
	path := filepath.Join(dir, userAgentLabel+".plist")
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errors.New("v1 launch agent not found")
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Uid != uint32(u.UID) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return errors.New("untrusted launch agent")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	f.Close()
	if e != nil || !bytes.Equal(raw, []byte(agentPlistXML)) {
		return errors.New("legacy or modified launch agent requires separate migration")
	}
	job := fmt.Sprintf("gui/%d/%s", u.UID, userAgentLabel)
	if e = stopExactUserAgent(job, u.UID); e != nil {
		return errors.New("user agent could not be stopped; lease and descriptor preserved")
	}
	if e = st.RemoveLease(uint32(u.UID)); e != nil {
		return errors.New("user agent stopped; lease removal failed")
	}
	disposition := "manual-or-unselected-preserved"
	if !preserve {
		owned, e := st.ReadOwnership(uint32(u.UID))
		if e == nil && owned.Phase == "owned" && owned.BindingFingerprint == fp && owned.ExitID == p.Base.ExitID {
			session, e := identity.ReadSession(u, p.Base.ExitID, p.Base.ExitIPv4)
			if e != nil {
				return errors.New("user agent stopped; cannot verify owned exit, retry recovery")
			}
			if session.SelectedID == p.Base.ExitID {
				ready := func() bool {
					at := time.Now()
					latest, err := st.Load(uint32(u.UID), o, at)
					if err != nil || latest.Preferences != p.Preferences || latest.TeamRevision != p.TeamRevision {
						return false
					}
					current, err := rt.ProfileFingerprint(latest.Base, latest.Binding)
					if err != nil || current != fp {
						return false
					}
					w, err := rt.ReadSystemStatus(at)
					if err != nil || !w.Ready(at) || w.BindingFingerprint != fp || w.Epoch == 0 || owned.PolicyEpoch != w.Epoch {
						return false
					}
					r, err := st.ReadOwnership(uint32(u.UID))
					return err == nil && r == owned && r.PreferenceRevision <= p.Preferences.Revision
				}
				if e = identity.ChangeExitChecked(u, o, p.Base.ExitID, p.Base.ExitIPv4, p.Base.ExitID, false, ready); e != nil {
					return errors.New("user agent stopped; release of owned exit failed")
				}
				disposition = "owned-exit-release-requested"
			}
			if e = st.RemoveOwnership(uint32(u.UID)); e != nil {
				return errors.New("user agent stopped; ownership record retained")
			}
		} else if e != nil && !os.IsNotExist(e) {
			return errors.New("user agent stopped; uncertain ownership retained")
		}
	}
	// Retain the exact inactive LaunchAgent in the private user profile
	// directory rather than deleting it; never overwrite another archive.
	archive, e := os.MkdirTemp(st.Dir, "launch-agent-backup-")
	if e != nil {
		return e
	}
	if e = os.Link(path, filepath.Join(archive, userAgentLabel+".plist")); e != nil {
		return errors.New("user agent stopped; launch agent backup failed")
	}
	// Verify it still refers to exactly the file we approved before unlinking.
	prior, e := os.Lstat(path)
	backup, be := os.Lstat(filepath.Join(archive, userAgentLabel+".plist"))
	if e != nil || be != nil || !os.SameFile(prior, backup) || !os.SameFile(fi, prior) {
		return errors.New("launch agent changed; backup retained")
	}
	if e = os.Remove(path); e != nil {
		return errors.New("user agent stopped; login descriptor still present")
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "agent-deactivated", "exit": disposition})
}

// detachOwnership is a deliberate management-only action after the agent has
// been stopped. The selected exit remains untouched and becomes manual.
func detachOwnership(out io.Writer, probe identityProbe) error {
	return detachOwnershipWithObserver(out, probe, observeLaunchAgent)
}

func detachOwnershipWithObserver(out io.Writer, probe identityProbe, observe func(context.Context, string) (launchAgentObservation, error)) error {
	u, _, _ := probe()
	if u.UID != os.Getuid() || u.UID < 501 {
		return errors.New("local login required")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	dir, e := userLaunchDir(u.Home, uint32(u.UID))
	if e != nil {
		return e
	}
	if _, e = os.Lstat(filepath.Join(dir, userAgentLabel+".plist")); !os.IsNotExist(e) {
		return errors.New("stop and archive user agent first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	agent, e := observe(ctx, fmt.Sprintf("gui/%d/%s", u.UID, userAgentLabel))
	if e != nil || agent.present {
		return errors.New("user agent still active or registration unavailable")
	}
	lock, e := st.LockUserAgent(uint32(u.UID))
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = st.ArchiveOwnership(uint32(u.UID)); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "ownership-archived-exit-preserved"})
}
