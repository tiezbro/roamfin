//go:build darwin || linux

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

// WorkerInput is an untrusted, owner-checked snapshot. The root worker must
// still compare it to its root-owned attestation and verify the signed rules.
type WorkerInput struct {
	Profile     Profile
	SignedRules []byte
	Lease       []byte
}

func ownerStore(home string, uid uint32) (Store, error) {
	if uid < 501 || !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return Store{}, errors.New("invalid attested user home")
	}
	path := home
	fi, e := os.Lstat(path)
	if e != nil || !userOwned(fi, uid, true, false) {
		return Store{}, errors.New("untrusted attested home")
	}
	for _, part := range []string{".local", "state", "roamfin", "profile-v1"} {
		path = filepath.Join(path, part)
		fi, e = os.Lstat(path)
		if e != nil || !userOwned(fi, uid, true, part == "profile-v1") {
			return Store{}, errors.New("untrusted attested directory")
		}
	}
	return Store{Dir: path}, nil
}
func readUserBytes(st Store, name string, limit int64, uid uint32) ([]byte, error) {
	f, e := st.open(name, os.O_RDONLY, uid)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || fi.Size() > limit {
		return nil, errors.New("user input too large")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("user input unreadable")
	}
	return b, nil
}
func readWorkerInput(home string, uid uint32, o identity.Observation, now time.Time) (WorkerInput, error) {
	st, e := ownerStore(home, uid)
	if e != nil {
		return WorkerInput{}, e
	}
	p, e := st.read(uid)
	if e != nil {
		return WorkerInput{}, e
	}
	if e = p.Validate(uid, o, now); e != nil {
		return WorkerInput{}, e
	}
	// The agent publishes the cache before leasing its revision. Read the
	// lease first so a concurrent sync can only leave us with a newer cache,
	// never a new lease paired with an earlier read of the old cache.
	lease, e := readUserBytes(st, "lease-v1.json", 16384, uid)
	if e != nil {
		return WorkerInput{}, e
	}
	// Match the user cache format strictly. Never trust cache revision
	// metadata; the worker will independently verify the signed current bytes.
	raw, e := readUserBytes(st, "rules-cache.json", 3*contract.MaxWire, uid)
	if e != nil {
		return WorkerInput{}, e
	}
	var cache struct {
		Current  []byte `json:"current"`
		Previous []byte `json:"previous,omitempty"`
	}
	if json.Unmarshal(raw, &cache) != nil || len(cache.Current) == 0 || len(cache.Current) > contract.MaxWire {
		return WorkerInput{}, errors.New("invalid user rule cache")
	}
	roundtrip, e := json.Marshal(cache)
	if e != nil || !bytes.Equal(raw, roundtrip) {
		return WorkerInput{}, errors.New("noncanonical user rule cache")
	}
	return WorkerInput{Profile: p, SignedRules: cache.Current, Lease: lease}, nil
}
func LoadWorkerInput(uid uint32, o identity.Observation, now time.Time) (WorkerInput, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || uid < 501 {
		return WorkerInput{}, errors.New("root worker requires attested ordinary user")
	}
	u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if e != nil || u.Uid != strconv.FormatUint(uint64(uid), 10) {
		return WorkerInput{}, errors.New("attested login user unavailable")
	}
	return readWorkerInput(u.HomeDir, uid, o, now)
}

// WriteLease publishes only a user-owned input, not a grant. The worker
// validates the canonical lease, actual identity, signed rules and root epoch.
func (s Store) WriteLease(uid uint32, raw []byte) error {
	if len(raw) == 0 || len(raw) > 16384 {
		return errors.New("invalid lease bytes")
	}
	fi, e := s.dir(uid)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.Dir, ".lease-pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if !s.same(uid, fi) {
		return errors.New("lease directory changed")
	}
	return os.Rename(f.Name(), filepath.Join(s.Dir, "lease-v1.json"))
}
func (s Store) RemoveLease(uid uint32) error {
	if _, e := s.dir(uid); e != nil {
		return e
	}
	e := os.Remove(filepath.Join(s.Dir, "lease-v1.json"))
	if os.IsNotExist(e) {
		return nil
	}
	return e
}

// LoadWorkerProfile is the root install-time read-only check before any
// lease or rule cache exists. A valid profile alone does not authorize routes.
func LoadWorkerProfile(uid uint32, o identity.Observation, now time.Time) (Profile, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || uid < 501 {
		return Profile{}, errors.New("root worker requires attested ordinary user")
	}
	u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if e != nil || u.Uid != strconv.FormatUint(uint64(uid), 10) {
		return Profile{}, errors.New("attested login user unavailable")
	}
	st, e := ownerStore(u.HomeDir, uid)
	if e != nil {
		return Profile{}, e
	}
	p, e := st.read(uid)
	if e != nil {
		return Profile{}, e
	}
	if e = p.Validate(uid, o, now); e != nil {
		return Profile{}, e
	}
	return p, nil
}
