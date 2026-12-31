//go:build darwin || linux

package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

const maxProfileBytes = 2 * contract.MaxWire
const profileFile = "profile-v1.json"

type Store struct{ Dir string }

func userOwned(fi os.FileInfo, uid uint32, dir, private bool) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || fi.Mode().Perm()&0022 != 0 || private && fi.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return fi.IsDir()
	}
	return fi.Mode().IsRegular() && st.Nlink == 1
}

// UserStore resolves only the fixed ordinary-user state location. Creation
// is explicit, validates every user-controlled component and does not touch
// the legacy auto state, installed worker or network.
func UserStore(home string, uid uint32, create bool) (Store, error) {
	if uid < 501 || uid != uint32(os.Getuid()) || uid != uint32(os.Geteuid()) || !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return Store{}, errors.New("invalid login home")
	}
	fi, e := os.Lstat(home)
	if e != nil || !userOwned(fi, uid, true, false) {
		return Store{}, errors.New("untrusted home")
	}
	path := home
	for _, part := range []string{".local", "state", "roamfin", "profile-v1"} {
		path = filepath.Join(path, part)
		fi, e := os.Lstat(path)
		if os.IsNotExist(e) && create {
			if e = os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
				return Store{}, errors.New("cannot create profile directory")
			}
			fi, e = os.Lstat(path)
		}
		if e != nil {
			return Store{}, e
		}
		if !userOwned(fi, uid, true, part == "profile-v1") {
			return Store{}, errors.New("untrusted profile directory")
		}
	}
	return Store{Dir: path}, nil
}
func (s Store) dir(uid uint32) (os.FileInfo, error) {
	if uid < 501 || uid != uint32(os.Getuid()) || uid != uint32(os.Geteuid()) || !filepath.IsAbs(s.Dir) {
		return nil, errors.New("invalid local store owner")
	}
	fi, e := os.Lstat(s.Dir)
	if e != nil || !userOwned(fi, uid, true, true) {
		return nil, errors.New("untrusted profile store")
	}
	return fi, nil
}
func (s Store) same(uid uint32, old os.FileInfo) bool {
	fi, e := s.dir(uid)
	return e == nil && os.SameFile(fi, old)
}
func (s Store) open(name string, flags int, uid uint32) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(s.Dir, name), flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !userOwned(fi, uid, false, true) {
		f.Close()
		return nil, errors.New("untrusted profile file")
	}
	return f, nil
}
func (s Store) read(uid uint32) (Profile, error) {
	var p Profile
	f, e := s.open(profileFile, os.O_RDONLY, uid)
	if e != nil {
		return p, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if e != nil || len(raw) > maxProfileBytes || json.Unmarshal(raw, &p) != nil {
		return Profile{}, errors.New("invalid profile encoding")
	}
	b, e := json.Marshal(p)
	if e != nil || !bytes.Equal(b, raw) {
		return Profile{}, errors.New("noncanonical profile")
	}
	return p, nil
}
func (s Store) Load(uid uint32, o identity.Observation, now time.Time) (Profile, error) {
	if _, e := s.dir(uid); e != nil {
		return Profile{}, e
	}
	p, e := s.read(uid)
	if e != nil {
		return Profile{}, e
	}
	if e = p.Validate(uid, o, now); e != nil {
		return Profile{}, e
	}
	return p, nil
}
func (s Store) save(p Profile, uid uint32, fi os.FileInfo) error {
	if !s.same(uid, fi) {
		return errors.New("profile directory changed")
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > maxProfileBytes {
		return errors.New("profile too large")
	}
	f, e := os.CreateTemp(s.Dir, ".profile-pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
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
	if !s.same(uid, fi) {
		return errors.New("profile directory changed")
	}
	if e = os.Rename(f.Name(), filepath.Join(s.Dir, profileFile)); e != nil {
		return e
	}
	df, e := os.Open(s.Dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return nil
}

// AcceptTeam saves a locally verified member profile. A publisher change,
// base change, role change or local identity change requires an explicit
// future migration; this method never overwrites an unrelated profile.
func (s Store) AcceptTeam(raw []byte, pinned ed25519.PublicKey, expectedBase string, uid uint32, o identity.Observation, now time.Time) (Profile, error) {
	fi, e := s.dir(uid)
	if e != nil {
		return Profile{}, e
	}
	lock, e := s.open("profile-v1.lock", os.O_CREATE|os.O_RDWR, uid)
	if e != nil {
		return Profile{}, e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return Profile{}, errors.New("profile store busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if !s.same(uid, fi) {
		return Profile{}, errors.New("profile directory changed")
	}
	prior, e := s.read(uid)
	var current *Profile
	if e == nil {
		current = &prior
	} else if !os.IsNotExist(e) {
		return Profile{}, e
	}
	p, e := Join(raw, pinned, expectedBase, uid, o, current, now)
	if e != nil {
		return Profile{}, e
	}
	if e = s.save(p, uid, fi); e != nil {
		return Profile{}, e
	}
	return p, nil
}
