//go:build darwin || linux

package identity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const tailscaleCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

type User struct {
	UID  int
	Home string
}

func CurrentUser() (User, error) {
	uid := os.Getuid()
	if uid < 501 || uid != os.Geteuid() {
		return User{}, errors.New("requires ordinary login user")
	}
	u, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || u.Uid != strconv.Itoa(uid) || !filepath.IsAbs(u.HomeDir) {
		return User{}, errors.New("login identity unavailable")
	}
	return User{uid, u.HomeDir}, nil
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxStatus-b.Len() {
		return 0, errors.New("status too large")
	}
	return b.Buffer.Write(p)
}
func ObserveLocal() (User, Observation, error) {
	u, e := CurrentUser()
	if e != nil {
		return u, Observation{}, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tailscaleCLI, "status", "--json")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + u.Home}
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return u, Observation{}, errors.New("Tailscale status unavailable")
	}
	obs, e := ParseStatus(out.Bytes())
	if e == nil {
		prefs, _ := userCommand(u, "debug", "prefs")
		obs = ScopeControl(obs, prefs)
	}
	return u, obs, e
}

// ObserveAsUID is used only by a root-owned worker. The official CLI is
// executed with the attested login's UID/GID and no root supplementary groups.
func ObserveAsUID(uid uint32) (Observation, ExitObservation, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || uid < 501 {
		return Observation{}, ExitObservation{}, errors.New("root worker identity required")
	}
	u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if e != nil || u.Uid != strconv.FormatUint(uint64(uid), 10) || !filepath.IsAbs(u.HomeDir) {
		return Observation{}, ExitObservation{}, errors.New("attested login unavailable")
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil || gid == 0 {
		return Observation{}, ExitObservation{}, errors.New("attested group unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tailscaleCLI, "status", "--json")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + u.HomeDir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return Observation{}, ExitObservation{}, errors.New("attested login status unavailable")
	}
	o, e := ParseStatus(out.Bytes())
	if e != nil {
		return Observation{}, ExitObservation{}, e
	}
	exit, _ := ParseSelectedExit(out.Bytes())
	// Use the same attested UID for the control-plane observation.
	prefs := exec.CommandContext(ctx, tailscaleCLI, "debug", "prefs")
	prefs.Env, prefs.SysProcAttr, prefs.WaitDelay = cmd.Env, cmd.SysProcAttr, cmd.WaitDelay
	var prefsOut limitedBuffer
	prefs.Stdout, prefs.Stderr = &prefsOut, io.Discard
	if prefs.Run() == nil {
		o = ScopeControl(o, prefsOut.Bytes())
	}
	return o, exit, nil
}

func userCommand(u User, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tailscaleCLI, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + u.Home}
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return nil, errors.New("local Tailscale operation failed")
	}
	return out.Bytes(), nil
}
func ReadSession(u User, targetID, targetIP string) (Session, error) {
	current, e := CurrentUser()
	if e != nil || current != u {
		return Session{}, errors.New("login identity changed")
	}
	status, e := userCommand(u, "status", "--json")
	if e != nil {
		return Session{}, e
	}
	prefs, e := userCommand(u, "debug", "prefs")
	if e != nil {
		return Session{}, e
	}
	return ParseSession(status, prefs, targetID, targetIP)
}

// ChangeExitChecked is called only by the explicitly provisioned ordinary-user
// agent. It rechecks login/target identity and selection before invoking the
// narrow official option. No DNS, route-acceptance, auth or unrelated prefs
// are changed.
func ChangeExitChecked(u User, expected Observation, targetID, targetIP, expectedSelection string, selectTarget bool, ready func() bool) error {
	s, e := ReadSession(u, targetID, targetIP)
	if e != nil {
		return e
	}
	return changeSessionExit(s, expected, targetID, targetIP, expectedSelection, selectTarget, ready, func(option string) error {
		_, err := userCommand(u, "set", option)
		return err
	})
}

func changeSessionExit(s Session, expected Observation, targetID, targetIP, expectedSelection string, selectTarget bool, ready func() bool, set func(string) error) error {
	if s.Observation != expected {
		return errors.New("exit identity changed")
	}
	if s.SelectedID != expectedSelection {
		return ErrSelectionChanged
	}
	option := "--exit-node="
	if selectTarget {
		if expectedSelection != "" || !s.TargetOffered || !s.TargetOnline || !s.DNSReady {
			return errors.New("exit not verified")
		}
		option += targetIP
	} else if expectedSelection != targetID || !s.SelectedTarget {
		return errors.New("cannot release unrelated exit")
	}
	if ready == nil || !ready() {
		return errors.New("exit policy changed")
	}
	return set(option)
}
