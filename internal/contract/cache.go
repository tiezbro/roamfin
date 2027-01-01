//go:build darwin || linux

package contract

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Cache is a user-only store. Never open it from a privileged helper.
// Callers supply an existing private directory and the independently pinned key.
// Cache commits the signed current and previous snapshot together in one rename.
type Cache struct {
	Dir       string
	BaseID    string
	Publisher ed25519.PublicKey
}
type cacheData struct {
	Current  []byte `json:"current"`
	Previous []byte `json:"previous,omitempty"`
}

const cacheLimit = 3 * MaxWire

func ownerOnly(info os.FileInfo, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && st.Nlink == 1
}
func (c Cache) checkDir() (os.FileInfo, error) {
	if os.Getuid() < 501 || !filepath.IsAbs(c.Dir) || !idPattern.MatchString(c.BaseID) || len(c.Publisher) != ed25519.PublicKeySize {
		return nil, errors.New("invalid private cache binding")
	}
	fi, e := os.Lstat(c.Dir)
	if e != nil || !ownerOnly(fi, true) {
		return nil, errors.New("cache directory must belong to current user and be private")
	}
	return fi, nil
}
func (c Cache) checkSameDir(prior os.FileInfo) error {
	fi, e := c.checkDir()
	if e != nil || !os.SameFile(prior, fi) {
		return errors.New("cache directory changed")
	}
	return nil
}
func privateOpen(path string, flags int) (*os.File, error) {
	f, e := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !ownerOnly(fi, false) {
		f.Close()
		return nil, errors.New("unsafe cache file")
	}
	return f, nil
}

// InspectionKey is a change detector for the desktop's verified, in-memory
// rule list only. It never authenticates a snapshot or authorizes a lease.
// Atomic replacement changes the inode, and ctime catches in-place edits
// even when both the size and modification time have been restored.
func (c Cache) InspectionKey(binding string) string {
	dir, err := c.checkDir()
	if err != nil || binding == "" {
		return ""
	}
	fi, err := os.Lstat(filepath.Join(c.Dir, "rules-cache.json"))
	if err != nil || !ownerOnly(fi, false) || fi.Size() <= 0 || fi.Size() > cacheLimit || c.checkSameDir(dir) != nil {
		return ""
	}
	parent, file := dir.Sys().(*syscall.Stat_t), fi.Sys().(*syscall.Stat_t)
	raw, _ := json.Marshal([]any{binding, parent.Dev, parent.Ino, file.Dev, file.Ino, fi.Size(), fi.ModTime().UnixNano(), cacheChangeTime(file)})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (c Cache) load() (cacheData, error) {
	var d cacheData
	f, e := privateOpen(filepath.Join(c.Dir, "rules-cache.json"), os.O_RDONLY)
	if os.IsNotExist(e) {
		return d, nil
	}
	if e != nil {
		return d, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, cacheLimit+1))
	if e != nil || len(b) > cacheLimit {
		return d, errors.New("cache read limit")
	}
	// Unlike wire documents, this wrapper may be larger than MaxWire.
	if e = json.Unmarshal(b, &d); e != nil {
		return d, errors.New("invalid local cache")
	}
	check, e := json.Marshal(d)
	if e != nil || string(check) != string(b) || len(d.Current) == 0 {
		return d, errors.New("invalid cache wrapper")
	}
	return d, nil
}
func (c Cache) historic(raw []byte) (RuleSnapshot, error) {
	var s RuleSnapshot
	if e := verify(raw, "rules", c.Publisher, &s); e != nil {
		return s, e
	}
	// A previously accepted but now expired record still establishes the
	// rollback floor. It must pass signature and structural checks as issued.
	if s.BaseID != c.BaseID {
		return s, errors.New("cached base mismatch")
	}
	if e := s.Validate(time.Unix(s.Issued, 0)); e != nil {
		return s, e
	}
	return s, nil
}
func (c Cache) Accept(raw []byte, now time.Time) (RuleSnapshot, error) {
	var empty RuleSnapshot
	dir, e := c.checkDir()
	if e != nil {
		return empty, e
	}
	lock, e := privateOpen(filepath.Join(c.Dir, "rules-cache.lock"), os.O_CREATE|os.O_RDWR)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, errors.New("rule cache busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if e = c.checkSameDir(dir); e != nil {
		return empty, e
	}
	d, e := c.load()
	if e != nil {
		return empty, e
	}
	var floor uint64
	if len(d.Current) > 0 {
		prior, e := c.historic(d.Current)
		if e != nil {
			return empty, e
		}
		floor = prior.Revision
	}
	s, e := VerifyRules(raw, c.Publisher, c.BaseID, floor, now)
	if e != nil {
		return empty, e
	}
	b, e := json.Marshal(cacheData{Current: raw, Previous: d.Current})
	if e != nil || len(b) > cacheLimit {
		return empty, errors.New("cache exceeds size limit")
	}
	f, e := os.CreateTemp(c.Dir, ".rules-pending-")
	if e != nil {
		return empty, e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return empty, e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return empty, e
	}
	if e = f.Close(); e != nil {
		return empty, e
	}
	if e = c.checkSameDir(dir); e != nil {
		return empty, e
	}
	if e = os.Rename(f.Name(), filepath.Join(c.Dir, "rules-cache.json")); e != nil {
		return empty, e
	}
	// Sync the directory entry where supported.
	df, e := os.Open(c.Dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return s, nil
}
func (c Cache) Current(now time.Time) (RuleSnapshot, error) {
	if _, e := c.checkDir(); e != nil {
		return RuleSnapshot{}, e
	}
	d, e := c.load()
	if e != nil {
		return RuleSnapshot{}, e
	}
	return VerifyRules(d.Current, c.Publisher, c.BaseID, 0, now)
}
