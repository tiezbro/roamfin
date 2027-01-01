//go:build darwin || linux

package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const systemStateDir = "/private/var/db/roamfin"

// macOS may make /private/var/run writable by a system group. Never place
// privileged transaction locks or new authoritative worker status there.
const systemStatusDir = "/private/var/db/roamfin-status"
const legacyStatusDir = "/private/var/run/roamfin"
const StatusLayout = "db-v1"

// Resolve only one status layout. A legacy directory is usable only under
// a trusted parent; malformed/ambiguous state never falls back.
func statusDir(current, legacy string, uid uint32) (string, error) {
	_, ce := os.Lstat(current)
	_, le := os.Lstat(legacy)
	if ce == nil && le == nil {
		return "", errors.New("ambiguous worker status layout")
	}
	if ce != nil && !os.IsNotExist(ce) {
		return "", ce
	}
	if le != nil && !os.IsNotExist(le) {
		return "", le
	}
	path := current
	if ce != nil {
		if le != nil {
			return "", ce
		}
		path = legacy
	}
	if e := rootDir(filepath.Dir(path), uid); e != nil {
		return "", e
	}
	if e := rootDir(path, uid); e != nil {
		return "", e
	}
	return path, nil
}

// Covered counts entire requested prefixes, including verified foreign
// routes. Managed is an ownership count, not a measure of coverage.
type RouteCoverage struct {
	Managed   int `json:"managed"`
	Covered   int `json:"covered"`
	Conflicts int `json:"conflicts"`
}

func (r RouteCoverage) Valid(total int) bool {
	return total > 0 && r.Managed >= 0 && r.Managed <= total && r.Covered >= 0 && r.Covered <= total && r.Conflicts == total-r.Covered
}

type WorkerStatus struct {
	Protocol           int       `json:"protocol"`
	Epoch              uint64    `json:"epoch"`
	Sequence           uint64    `json:"sequence"`
	Generation         uint64    `json:"generation"`
	State              string    `json:"state"`
	Build              string    `json:"build"`
	BindingFingerprint string    `json:"bindingFingerprint"`
	ObservedAt         time.Time `json:"observedAt"`
	AllowPreservedExit bool      `json:"allowPreservedExit,omitempty"`
	BootSession        string    `json:"bootSession,omitempty"`
	ModePolicy         bool      `json:"modePolicy,omitempty"`
	RoutesCleared      bool      `json:"routesCleared,omitempty"`
	ActiveDigest       string    `json:"activeDigest,omitempty"`
	ActiveRevision     uint64    `json:"activeRevision,omitempty"`
	ActiveUntil        int64     `json:"activeUntil,omitempty"`

	Coverage *RouteCoverage `json:"routeCoverage,omitempty"`

	ActivePreferenceRevision uint64 `json:"activePreferenceRevision,omitempty"`
}

func rootDir(dir string, uid uint32) error {
	fi, e := os.Lstat(dir)
	if e != nil || !fileOwner(fi, uid, true) {
		return errors.New("untrusted worker state directory")
	}
	return nil
}
func rootRead(dir, name string, uid uint32, public bool, dst any) error {
	if e := rootDir(dir, uid); e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 16384 {
		return errors.New("invalid worker state file")
	}
	st := fi.Sys().(*syscall.Stat_t)
	if st.Uid != uid || st.Nlink != 1 || fi.Mode().Perm()&0022 != 0 || !public && fi.Mode().Perm()&0077 != 0 {
		return errors.New("invalid worker state ownership")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || len(raw) > 16384 || json.Unmarshal(raw, dst) != nil {
		return errors.New("invalid worker state data")
	}
	b, e := json.Marshal(dst)
	if e != nil || !bytes.Equal(raw, b) {
		return errors.New("noncanonical worker state")
	}
	return nil
}
func rootWrite(dir, name string, uid uint32, public bool, value any) error {
	if e := rootDir(dir, uid); e != nil {
		return e
	}
	b, e := json.Marshal(value)
	if e != nil || len(b) > 16384 {
		return errors.New("invalid worker state data")
	}
	f, e := os.CreateTemp(dir, ".worker-pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if public {
		if e = f.Chmod(0644); e != nil {
			f.Close()
			return e
		}
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, name)); e != nil {
		return e
	}
	df, e := os.Open(dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return nil
}
func readFloor(dir string, uid uint32, epoch uint64) (Gate, error) {
	var g Gate
	if epoch == 0 {
		return g, errors.New("invalid policy epoch")
	}
	e := rootRead(dir, "worker-floor-v1.json", uid, false, &g)
	if os.IsNotExist(e) {
		return Gate{Epoch: epoch}, nil
	}
	if e != nil {
		return Gate{}, e
	}
	if g.Epoch == 0 || g.Epoch > epoch {
		return Gate{}, errors.New("worker epoch rollback")
	}
	if g.Epoch < epoch {
		return Gate{Epoch: epoch}, nil
	}
	return g, nil
}
func LoadSystemFloor(epoch uint64) (Gate, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return Gate{}, errors.New("root worker required")
	}
	return readFloor(systemStateDir, 0, epoch)
}
func SaveSystemFloor(g Gate) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root worker required")
	}
	return rootWrite(systemStateDir, "worker-floor-v1.json", 0, false, g)
}
func bootSessionHash() (string, error) {
	raw, e := currentBootSession()
	if e != nil || strings.TrimSpace(raw) == "" {
		return "", errors.New("boot session unavailable")
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(h[:]), nil
}
func validateWorkerStatus(s WorkerStatus, legacy bool, boot string, now time.Time) error {
	age := now.Sub(s.ObservedAt)
	if s.Protocol != Protocol || s.Epoch == 0 || s.Generation == 0 || age < 0 || age > 2*LeaseDuration {
		return errors.New("worker status stale")
	}
	// Persistent status is valid only in the current boot. An existing v0.2.0
	// status in the trusted ephemeral legacy layout has no boot field.
	if (!legacy || s.BootSession != "") && (boot == "" || s.BootSession != boot) {
		return errors.New("worker status from another boot")
	}
	return nil
}
func PublishSystemStatus(s WorkerStatus) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root worker required")
	}
	if e := rootDir(filepath.Dir(systemStatusDir), 0); e != nil {
		return e
	}
	boot, e := bootSessionHash()
	if e != nil {
		return e
	}
	s.BootSession = boot
	return rootWrite(systemStatusDir, "worker-status-v1.json", 0, true, s)
}
func ReadSystemStatus(now time.Time) (WorkerStatus, error) {
	var s WorkerStatus
	dir, e := statusDir(systemStatusDir, legacyStatusDir, 0)
	if e != nil {
		return s, e
	}
	if e := rootRead(dir, "worker-status-v1.json", 0, true, &s); e != nil {
		return s, e
	}
	boot, _ := bootSessionHash()
	if e := validateWorkerStatus(s, dir == legacyStatusDir, boot, now); e != nil {
		return WorkerStatus{}, e
	}
	return s, nil
}
func acquireLock(dir string, uid uint32) (*os.File, error) {
	if e := rootDir(dir, uid); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(dir, "controller.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !fileOwner(fi, uid, false) {
		f.Close()
		return nil, errors.New("invalid controller lock")
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("another controller is running")
	}
	return f, nil
}
func AcquireSystemController() (*os.File, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errors.New("root worker required")
	}
	return acquireLock(systemStateDir, 0)
}

func (w WorkerStatus) Ready(now time.Time) bool {
	switch w.State {
	case "observing", "route-partial", "profile-or-lease-unavailable", "mode-does-not-authorize-split", "route-not-authorized", "route-active":
		return !now.Before(w.ObservedAt) && now.Sub(w.ObservedAt) <= 20*time.Second
	}
	return false
}
