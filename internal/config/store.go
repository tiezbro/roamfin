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

// SetPreferences changes ordinary-user preferences only, never an attested
// identity or signed policy. A revision alone never clears a manual hold.
func (s Store) SetPreferences(uid uint32, o identity.Observation, mode string, fallback bool, expectedRevision uint64, now time.Time) (Profile, error) {
	if fallback {
		return Profile{}, errors.New("automatic fallback is no longer supported")
	}
	return s.ChooseMode(uid, o, mode, "", false, expectedRevision, now)
}

// ChooseMode is the single compare-and-swap for both explicit choices and
// expiration of an external-network override. Only explicit resume advances
// the consent marker. A background expiration must never advance it.
func (s Store) ChooseMode(uid uint32, o identity.Observation, mode, network string, resume bool, expectedRevision uint64, now time.Time) (Profile, error) {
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
	p, e := s.Load(uid, o, now)
	if e != nil {
		return Profile{}, e
	}
	if p.Preferences.Revision != expectedRevision || expectedRevision == ^uint64(0) {
		return Profile{}, errors.New("preferences changed")
	}
	if mode == "split" {
		mode = "auto"
	}
	if resume && mode == "preserve-exit" {
		return Profile{}, errors.New("preservation cannot grant exit management")
	}
	next := Preferences{Mode: mode, Revision: expectedRevision + 1, NetworkPolicy: true, DirectNetwork: network, ResumeRevision: p.Preferences.ResumeRevision}
	if resume {
		next.ResumeRevision = next.Revision
	}
	p.Preferences = next
	if e = p.Validate(uid, o, now); e != nil {
		return Profile{}, e
	}
	if e = s.save(p, uid, fi); e != nil {
		return Profile{}, e
	}
	return p, nil
}

type Ownership struct {
	BindingFingerprint string `json:"bindingFingerprint"`
	ExitID             string `json:"exitId"`
	PreferenceRevision uint64 `json:"preferenceRevision"`
	Phase              string `json:"phase"`
	SelectionObserved  bool   `json:"selectionObserved,omitempty"`
}

func (s Store) ReadOwnership(uid uint32) (Ownership, error) {
	var o Ownership
	if _, e := s.dir(uid); e != nil {
		return o, e
	}
	raw, e := readUserBytes(s, "ownership-v1.json", 16384, uid)
	if e != nil {
		return o, e
	}
	if json.Unmarshal(raw, &o) != nil {
		return Ownership{}, errors.New("invalid ownership record")
	}
	b, e := json.Marshal(o)
	if e != nil || !bytes.Equal(b, raw) || !validOwnership(o) {
		return Ownership{}, errors.New("invalid ownership record")
	}
	return o, nil
}
func validOwnership(o Ownership) bool {
	return len(o.BindingFingerprint) == 64 && o.ExitID != "" && (!o.SelectionObserved || o.Phase == "pending") && (o.Phase == "releasing" || o.Phase == "pending" || o.Phase == "owned" || o.Phase == "manual-hold")
}
func (s Store) WriteOwnership(uid uint32, o Ownership) error {
	if !validOwnership(o) {
		return errors.New("invalid ownership record")
	}
	fi, e := s.dir(uid)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(o)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.Dir, ".owned-pending-")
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
	if !s.same(uid, fi) {
		return errors.New("ownership directory changed")
	}
	return os.Rename(f.Name(), filepath.Join(s.Dir, "ownership-v1.json"))
}
func (s Store) RemoveOwnership(uid uint32) error {
	if _, e := s.dir(uid); e != nil {
		return e
	}
	e := os.Remove(filepath.Join(s.Dir, "ownership-v1.json"))
	if os.IsNotExist(e) {
		return nil
	}
	return e
}
func (s Store) LockUserAgent(uid uint32) (*os.File, error) {
	if _, e := s.dir(uid); e != nil {
		return nil, e
	}
	f, e := s.open("agent-v1.lock", os.O_CREATE|os.O_RDWR, uid)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("user agent already running")
	}
	return f, nil
}

// CreateAdmin initializes a local administrator profile with independently
// obtained publisher public key and explicit network data. It never grants
// privileged access or overwrites a previously saved profile.
func (s Store) CreateAdmin(p Profile, uid uint32, o identity.Observation, now time.Time) error {
	if p.Binding.Role != contract.Administrator || p.Validate(uid, o, now) != nil {
		return errors.New("invalid administrator profile")
	}
	fi, e := s.dir(uid)
	if e != nil {
		return e
	}
	lock, e := s.open("profile-v1.lock", os.O_CREATE|os.O_RDWR, uid)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("profile store busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if _, e = s.read(uid); !os.IsNotExist(e) {
		return errors.New("existing profile requires separate migration")
	}
	return s.save(p, uid, fi)
}
func (s Store) AddTrustedSample(uid uint32, o identity.Observation, sample contract.NetworkSample, now time.Time) (Profile, error) {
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
	p, e := s.Load(uid, o, now)
	if e != nil {
		return Profile{}, e
	}
	if p.Binding.Role == contract.SharedExit {
		return Profile{}, errors.New("shared exit does not register Base Network entrances")
	}
	for _, v := range p.Base.Samples {
		if v == sample {
			return p, nil
		}
	}
	if p.Binding.Role == contract.TeamMember {
		signed, e := contract.VerifyTeam(p.TeamDocument, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, 0, now)
		if e != nil {
			return Profile{}, e
		}
		p.LocalSamples = append(append([]contract.NetworkSample(nil), p.localSamples(signed.Samples)...), sample)
		p.Base.Samples = mergeSamples(signed.Samples, p.LocalSamples)
	} else {
		p.Base.Samples = append(p.Base.Samples, sample)
	}
	if e = p.Validate(uid, o, now); e != nil {
		return Profile{}, e
	}
	if e = s.save(p, uid, fi); e != nil {
		return Profile{}, e
	}
	return p, nil
}

type AgentStatus struct {
	Protocol           int       `json:"protocol"`
	Build              string    `json:"build"`
	BindingFingerprint string    `json:"bindingFingerprint"`
	State              string    `json:"state"`
	Location           string    `json:"location,omitempty"`
	PhysicalGateway    string    `json:"physicalGateway,omitempty"`
	PhysicalMAC        string    `json:"physicalMac,omitempty"`
	PhysicalInterface  string    `json:"physicalInterface,omitempty"`
	PhysicalSource     string    `json:"physicalSource,omitempty"`
	Generation         uint64    `json:"generation,omitempty"`
	Epoch              uint64    `json:"epoch,omitempty"`
	Revision           uint64    `json:"revision,omitempty"`
	Owned              bool      `json:"owned,omitempty"`
	PID                int       `json:"pid"`
	ObservedAt         time.Time `json:"observedAt"`
}

func (s Store) PublishAgentStatus(uid uint32, v AgentStatus) error {
	if v.Protocol != 1 || v.PID != os.Getpid() || len(v.BindingFingerprint) != 64 {
		return errors.New("invalid agent status")
	}
	fi, e := s.dir(uid)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.Dir, ".agent-status-")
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
		return errors.New("agent status directory changed")
	}
	return os.Rename(f.Name(), filepath.Join(s.Dir, "agent-status-v1.json"))
}
func (s Store) AgentStatus(uid uint32, fp string, now time.Time) (AgentStatus, error) {
	var v AgentStatus
	if _, e := s.dir(uid); e != nil {
		return v, e
	}
	raw, e := readUserBytes(s, "agent-status-v1.json", 16384, uid)
	if e != nil || json.Unmarshal(raw, &v) != nil {
		return AgentStatus{}, errors.New("agent status unavailable")
	}
	b, e := json.Marshal(v)
	if e != nil || !bytes.Equal(b, raw) || v.Protocol != 1 || v.BindingFingerprint != fp || v.PID < 1 || now.Sub(v.ObservedAt) < 0 || now.Sub(v.ObservedAt) > 25*time.Second || syscall.Kill(v.PID, 0) != nil {
		return AgentStatus{}, errors.New("agent status stale")
	}
	return v, nil
}

// ArchiveOwnership records an explicit abandonment of prior exit ownership.
// It never changes Tailscale or network routes. Caller must hold the
// single-agent lock with the service stopped.
func (s Store) ArchiveOwnership(uid uint32) error {
	old, e := s.ReadOwnership(uid)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	raw, e := json.Marshal(old)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp(s.Dir, "ownership-backup-")
	if e != nil {
		return e
	}
	name := filepath.Join(dir, "ownership-v1.json")
	f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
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
	archiveDir, e := os.Open(dir)
	if e != nil {
		return e
	}
	e = archiveDir.Sync()
	archiveDir.Close()
	if e != nil {
		return e
	}
	parent, e := os.Open(s.Dir)
	if e != nil {
		return e
	}
	defer parent.Close()
	if e = parent.Sync(); e != nil {
		return e
	}
	again, e := s.ReadOwnership(uid)
	if e != nil || again != old {
		return errors.New("ownership changed while archiving")
	}
	if e = s.RemoveOwnership(uid); e != nil {
		return e
	}
	return parent.Sync()
}

// UpdateManagement updates only administrator SSH aliases. It deliberately
// retains the routing preference revision and attested Base Network.
func (s Store) UpdateManagement(uid uint32, o identity.Observation, oldRouter, oldExit, router, exit string, now time.Time) error {
	fi, e := s.dir(uid)
	if e != nil {
		return e
	}
	lock, e := s.open("profile-v1.lock", os.O_CREATE|os.O_RDWR, uid)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("profile store busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	p, e := s.Load(uid, o, now)
	if e != nil {
		return e
	}
	if p.Binding.Role != contract.Administrator || p.Binding.SSHRouter != oldRouter || p.Binding.SSHExit != oldExit {
		return errors.New("management reference changed or administrator unavailable")
	}
	p.Binding.SSHRouter = router
	p.Binding.SSHExit = exit
	if e = p.Validate(uid, o, now); e != nil {
		return e
	}
	return s.save(p, uid, fi)
}
