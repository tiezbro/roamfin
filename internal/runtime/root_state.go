//go:build darwin || linux

package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const systemStateDir = "/private/var/db/roamfin"
const systemStatusDir = "/private/var/run/roamfin"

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
func PublishSystemStatus(s WorkerStatus) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root worker required")
	}
	return rootWrite(systemStatusDir, "worker-status-v1.json", 0, true, s)
}
func ReadSystemStatus(now time.Time) (WorkerStatus, error) {
	var s WorkerStatus
	if e := rootRead(systemStatusDir, "worker-status-v1.json", 0, true, &s); e != nil {
		return s, e
	}
	age := now.Sub(s.ObservedAt)
	if s.Protocol != Protocol || s.Epoch == 0 || s.Generation == 0 || age < 0 || age > 2*LeaseDuration {
		return WorkerStatus{}, errors.New("worker status stale")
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
