//go:build darwin || linux

package ruleservice

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

type FilePublisher struct {
	Publisher *Publisher
	dir       string
	lock      *os.File
}

func OpenPublisher(dir, base string, key ed25519.PublicKey) (*FilePublisher, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("invalid publisher directory")
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, errors.New("untrusted publisher directory")
	}
	f, e := os.OpenFile(filepath.Join(dir, "publisher.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, errors.New("untrusted publisher lock")
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("publisher already running")
	}
	p, e := NewPublisher(base, key)
	if e != nil {
		f.Close()
		return nil, e
	}
	current, e := readPrivate(dir, "current.json", contract.MaxWire)
	if e == nil {
		s, e := contract.VerifyHistoricalRules(current, key, base)
		if e != nil {
			f.Close()
			return nil, e
		}
		p.current = current
		p.revision = s.Revision
	} else if !os.IsNotExist(e) {
		f.Close()
		return nil, e
	}
	return &FilePublisher{Publisher: p, dir: dir, lock: f}, nil
}
func (p *FilePublisher) Close() error { return p.lock.Close() }

// Refresh ingests only an atomically delivered fresh signed candidate. The
// current authenticated revision is durably replaced BEFORE serving it,
// so a restart cannot accept an older still-valid candidate.
func (p *FilePublisher) Refresh(now time.Time) (bool, error) {
	candidate, e := readPrivate(p.dir, "candidate.json", contract.MaxWire)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	pub := p.Publisher
	pub.mu.Lock()
	defer pub.mu.Unlock()
	if bytes.Equal(candidate, pub.current) {
		return false, nil
	}
	s, e := contract.VerifyRules(candidate, pub.key, pub.base, pub.revision, now)
	if e != nil {
		return false, e
	}
	f, e := os.CreateTemp(p.dir, ".publish-pending-")
	if e != nil {
		return false, e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(candidate); e != nil {
		f.Close()
		return false, e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return false, e
	}
	if e = f.Close(); e != nil {
		return false, e
	}
	if e = os.Rename(f.Name(), filepath.Join(p.dir, "current.json")); e != nil {
		return false, e
	}
	df, e := os.Open(p.dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	pub.current = append([]byte(nil), candidate...)
	pub.revision = s.Revision
	return true, nil
}
