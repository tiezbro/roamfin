//go:build darwin || linux

package deploy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// TaskStore holds plans and durable journals under an existing private
// ordinary-user directory. Its lock serializes tasks on this installation;
// remote adapters must additionally lock their own targets independently.
type TaskStore struct{ Dir string }
type taskRecord struct {
	Plan    Plan    `json:"plan"`
	Journal Journal `json:"journal"`
}

const maxTaskBytes = 65536

func owned(fi os.FileInfo, dir bool) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) || fi.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return fi.IsDir()
	}
	return fi.Mode().IsRegular() && st.Nlink == 1
}
func (s TaskStore) dirInfo() (os.FileInfo, error) {
	if os.Getuid() < 501 || os.Getuid() != os.Geteuid() || !filepath.IsAbs(s.Dir) {
		return nil, errors.New("requires private login-user task store")
	}
	fi, e := os.Lstat(s.Dir)
	if e != nil || !owned(fi, true) {
		return nil, errors.New("task directory is not private")
	}
	return fi, nil
}
func (s TaskStore) unchanged(prior os.FileInfo) bool {
	fi, e := s.dirInfo()
	return e == nil && os.SameFile(fi, prior)
}
func privateOpen(path string, flags int) (*os.File, error) {
	f, e := os.OpenFile(path, flags|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !owned(fi, false) {
		f.Close()
		return nil, errors.New("untrusted task file")
	}
	return f, nil
}
func (s TaskStore) load(id string) (taskRecord, error) {
	var r taskRecord
	if !generatedID.MatchString(id) {
		return r, errors.New("invalid task ID")
	}
	f, e := privateOpen(filepath.Join(s.Dir, id+".json"), os.O_RDONLY)
	if e != nil {
		return r, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, maxTaskBytes+1))
	if e != nil || len(raw) > maxTaskBytes || json.Unmarshal(raw, &r) != nil {
		return taskRecord{}, errors.New("invalid task record")
	}
	b, e := json.Marshal(r)
	if e != nil || !bytes.Equal(b, raw) || r.Plan.TaskID != id || r.Journal.Validate(r.Plan) != nil {
		return taskRecord{}, errors.New("invalid task encoding")
	}
	return r, nil
}
func (s TaskStore) save(r taskRecord, dir os.FileInfo) error {
	if !s.unchanged(dir) || r.Journal.Validate(r.Plan) != nil {
		return errors.New("invalid task save")
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > maxTaskBytes {
		return errors.New("task record too large")
	}
	f, e := os.CreateTemp(s.Dir, ".task-pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if !s.unchanged(dir) {
		return errors.New("task directory changed")
	}
	if e = os.Rename(f.Name(), filepath.Join(s.Dir, r.Plan.TaskID+".json")); e != nil {
		return e
	}
	df, e := os.Open(s.Dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return nil
}

// WithTask resumes an exact plan or creates its initial journal. It never
// interprets a journal or plan as user approval; callers pass authorization
// separately to the execution engine.
func (s TaskStore) WithTask(p Plan, run func(*Journal, Persist) error) error {
	if run == nil || p.UID != uint32(os.Getuid()) || p.Validate() != nil {
		return errors.New("invalid task owner or plan")
	}
	dir, e := s.dirInfo()
	if e != nil {
		return e
	}
	lock, e := privateOpen(filepath.Join(s.Dir, "task-store.lock"), os.O_CREATE|os.O_RDWR)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("another task is active")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if !s.unchanged(dir) {
		return errors.New("task directory changed")
	}
	r, e := s.load(p.TaskID)
	if os.IsNotExist(e) {
		j, e := NewJournal(p)
		if e != nil {
			return e
		}
		r = taskRecord{Plan: p, Journal: j}
		if e = s.save(r, dir); e != nil {
			return e
		}
	} else if e != nil {
		return e
	}
	if r.Journal.Validate(p) != nil {
		return errors.New("task belongs to a different plan")
	}
	save := func(j Journal) error { return s.save(taskRecord{Plan: p, Journal: j}, dir) }
	return run(&r.Journal, save)
}
