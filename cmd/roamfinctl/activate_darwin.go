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
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	return cmd.Run()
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
	if e = launchctl("print", job); e == nil {
		if a, e := st.AgentStatus(uint32(u.UID), fp, now); e == nil && a.Build == w.Build {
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
	startedAt := time.Now()
	rollback := func() {
		if launchctl("print", job) == nil {
			if launchctl("bootout", job) != nil {
				return
			}
			if launchctl("print", job) == nil {
				return
			}
		}
		removeUnchangedPlist(path)
	}
	if e = launchctl("bootstrap", domain, path); e != nil {
		rollback()
		return errors.New("user agent bootstrap failed")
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
	rollback()
	return errors.New("expected user agent did not respond; activation rolled back or requires recovery")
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
	if launchctl("print", job) == nil {
		if e = launchctl("bootout", job); e != nil || launchctl("print", job) == nil {
			return errors.New("user agent could not be stopped")
		}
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
				if e = identity.ChangeExit(u, o, p.Base.ExitID, p.Base.ExitIPv4, p.Base.ExitID, false); e != nil {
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
	if launchctl("print", fmt.Sprintf("gui/%d/%s", u.UID, userAgentLabel)) == nil {
		return errors.New("user agent still active")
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
