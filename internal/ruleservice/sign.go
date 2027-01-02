//go:build darwin || linux

package ruleservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

func privateDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("invalid publisher directory")
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("untrusted publisher directory")
	}
	return nil
}
func publisherKey(dir string) (ed25519.PrivateKey, error) {
	raw, e := readPrivate(dir, "publisher-key", ed25519.PrivateKeySize)
	if e != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("publisher key missing or invalid")
	}
	key := ed25519.PrivateKey(raw)
	// Detect inconsistent serialized private/public halves before signing.
	derived := ed25519.NewKeyFromSeed(key.Seed())
	if !derived.Equal(key) {
		return nil, errors.New("publisher key inconsistent")
	}
	return key, nil
}

// InitPublisherKey generates a key only in the explicit local private
// publisher directory and never overwrites a key. Only its public value is returned.
func InitPublisherKey(dir string) (string, error) {
	if e := privateDir(dir); e != nil {
		return "", e
	}
	if k, e := publisherKey(dir); e == nil {
		return hex.EncodeToString(k.Public().(ed25519.PublicKey)), nil
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return "", e
	}
	f, e := os.OpenFile(filepath.Join(dir, "publisher-key"), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return "", errors.New("publisher key already exists or cannot be created")
	}
	if _, e = f.Write(key); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	return hex.EncodeToString(pub), nil
}

type BuildSnapshot func(revision uint64) (contract.RuleSnapshot, error)

func SignCandidate(dir, base string, now time.Time, build BuildSnapshot) (contract.RuleSnapshot, error) {
	return signCandidate(dir, base, now, 0, build)
}

// SignCandidateIfNeeded avoids repeated durable flash writes when content and
// source are unchanged and the previous signed observation remains fresh.
func SignCandidateIfNeeded(dir, base string, now time.Time, renewBefore time.Duration, build BuildSnapshot) (contract.RuleSnapshot, error) {
	if renewBefore <= 0 {
		return contract.RuleSnapshot{}, errors.New("invalid renewal window")
	}
	return signCandidate(dir, base, now, renewBefore, build)
}
func signCandidate(dir, base string, now time.Time, renewBefore time.Duration, build BuildSnapshot) (contract.RuleSnapshot, error) {
	var empty contract.RuleSnapshot
	if e := privateDir(dir); e != nil {
		return empty, e
	}
	if build == nil {
		return empty, errors.New("missing rule source")
	}
	lock, e := os.OpenFile(filepath.Join(dir, "candidate.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	fi, e := lock.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return empty, errors.New("untrusted candidate lock")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, errors.New("candidate generation busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	key, e := publisherKey(dir)
	if e != nil {
		return empty, e
	}
	pub := key.Public().(ed25519.PublicKey)
	var floor uint64
	var latest contract.RuleSnapshot
	for _, name := range []string{"current.json", "candidate.json"} {
		raw, e := readPrivate(dir, name, contract.MaxWire)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return empty, e
		}
		v, e := contract.VerifyHistoricalRules(raw, pub, base)
		if e != nil {
			return empty, e
		}
		if v.Revision > floor {
			floor = v.Revision
			latest = v
		}
	}
	if floor == ^uint64(0) {
		return empty, errors.New("revision exhausted")
	}
	s, e := build(floor + 1)
	if e != nil {
		return empty, e
	}
	if s.BaseID != base || s.Revision != floor+1 {
		return empty, errors.New("source built wrong revision")
	}
	if e = s.Validate(now); e != nil {
		return empty, e
	}
	if renewBefore > 0 && latest.Digest == s.Digest && latest.Source == s.Source && latest.Issued <= now.Unix() && latest.Expires > now.Add(renewBefore).Unix() {
		return latest, nil
	}
	raw, e := contract.SignRules(s, key, now)
	if e != nil {
		return empty, e
	}
	f, e := os.CreateTemp(dir, ".candidate-pending-")
	if e != nil {
		return empty, e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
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
	if e = os.Rename(f.Name(), filepath.Join(dir, "candidate.json")); e != nil {
		return empty, e
	}
	df, e := os.Open(dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return s, nil
}

// SignTeamDocument assigns a durable share revision and signs only the
// allowlisted member profile. The revision counter is advanced before
// returning, so a failed export may skip a number but cannot reuse it.
func SignTeamDocument(dir string, p contract.TeamProfile, now time.Time) ([]byte, error) {
	return signTeamDocument(dir, p, now, nil)
}
func signTeamDocument(dir string, p contract.TeamProfile, now time.Time, expected []byte) ([]byte, error) {
	if e := privateDir(dir); e != nil {
		return nil, e
	}
	lock, e := os.OpenFile(filepath.Join(dir, "team.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	fi, e := lock.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("untrusted share lock")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, errors.New("share generation busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if expected != nil {
		current, e := readPrivate(dir, teamProfileFilename(p.Role), contract.MaxWire)
		if e != nil || !bytes.Equal(current, expected) {
			return nil, errors.New("team profile changed before renewal")
		}
	}
	var floor uint64
	raw, e := readPrivate(dir, "team-revision", 64)
	if e == nil {
		floor, e = strconv.ParseUint(string(raw), 10, 64)
		if e != nil || strconv.FormatUint(floor, 10) != string(raw) {
			return nil, errors.New("invalid share revision")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	if floor == ^uint64(0) {
		return nil, errors.New("share revision exhausted")
	}
	p.Revision = floor + 1
	key, e := publisherKey(dir)
	if e != nil {
		return nil, e
	}
	wire, e := contract.SignTeam(p, key, now)
	if e != nil {
		return nil, e
	}
	f, e := os.CreateTemp(dir, ".team-revision-")
	if e != nil {
		return nil, e
	}
	defer os.Remove(f.Name())
	if _, e = f.WriteString(strconv.FormatUint(p.Revision, 10)); e != nil {
		f.Close()
		return nil, e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, "team-revision")); e != nil {
		return nil, e
	}
	df, e := os.Open(dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	if p.MemberBase().UsesTeamTransport() {
		if e = atomicPrivate(dir, teamProfileFilename(p.Role), wire); e != nil {
			return nil, e
		}
	}
	return wire, nil
}

// PublisherPublicKey reads an already initialized key without creating or
// replacing publisher state.
func PublisherPublicKey(dir string) (ed25519.PublicKey, error) {
	k, e := publisherKey(dir)
	if e != nil {
		return nil, e
	}
	return k.Public().(ed25519.PublicKey), nil
}
