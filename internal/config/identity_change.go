//go:build darwin || linux

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

const pendingIdentity = "identity-pending-v1.json"

// This file is an inert proposal. Normal profile reads never consult it.
// Pin the entire predecessor, including local preferences and SSH references,
// so a stale authorization cannot overwrite intervening user changes.
type identityChange struct {
	Epoch uint64  `json:"epoch"`
	Prior string  `json:"prior"`
	Next  Profile `json:"next"`
}

func changeDigest(raw []byte) string {
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:])
}

func profileDigest(p Profile) string {
	raw, _ := json.Marshal(p)
	return changeDigest(raw)
}

func sameAuthority(a, b Profile) bool {
	left, right := a.Binding, b.Binding
	left.SSHExit, left.SSHRouter = "", ""
	right.SSHExit, right.SSHRouter = "", ""
	return reflect.DeepEqual(left, right) && a.Base.ExitID == b.Base.ExitID && a.Base.ExitIPv4 == b.Base.ExitIPv4 &&
		a.Base.RuleEndpoint == b.Base.RuleEndpoint && a.Base.ProfileEndpoint == b.Base.ProfileEndpoint && a.Base.Engine == b.Base.Engine
}

// Discovery is scoped by the existing LAN. An administrator may confirm an
// initial scope or explicitly add a new subnet with fresh entrance evidence.
// Only a publisher can revise a member's network grant.
func AllowedLANChange(prior, next Profile) bool {
	if prior.Binding.Role == contract.TeamMember {
		return true
	} // Join verifies the exact new grant.
	if len(prior.Base.LAN) == 0 || slices.Equal(prior.Base.LAN, next.Base.LAN) {
		return true
	}
	for _, raw := range prior.Base.LAN {
		if !slices.Contains(next.Base.LAN, raw) {
			return false
		}
	}
	for _, raw := range next.Base.LAN {
		if !slices.Contains(prior.Base.LAN, raw) && !slices.ContainsFunc(next.Base.Samples, func(s contract.NetworkSample) bool { return s.CIDR == raw && s.Source != "legacy" }) {
			return false
		}
	}
	return true
}

// TeamTransportMigration changes the transport of an existing profile, not
// its Base, role, publisher, LAN, gateway or user preference.
func TeamTransportMigration(prior Profile, o identity.Observation, rule, profile string, now time.Time) (Profile, error) {
	if prior.Binding.Role != contract.Administrator {
		return Profile{}, errors.New("member migration requires publisher-signed replacement")
	}
	next := prior
	next.Base.RuleEndpoint, next.Base.ProfileEndpoint = rule, profile
	next.Binding.TailnetID = o.BindingID(true)
	if !transportChange(prior, next, o, now) {
		return Profile{}, errors.New("transport migration changed authority or network scope")
	}
	return next, nil
}

func transportChange(prior, next Profile, o identity.Observation, now time.Time) bool {
	if prior.Base.UsesTeamTransport() || !next.Base.UsesTeamTransport() || prior.Base.RuleEndpoint == "" ||
		prior.validateStructure(prior.Binding.UID, o, now, true) != nil || next.Validate(prior.Binding.UID, o, now) != nil ||
		prior.Preferences != next.Preferences || prior.Binding.TailnetID == next.Binding.TailnetID ||
		prior.Binding.TailnetID != o.TailnetID || next.Binding.TailnetID != o.BindingID(true) ||
		strings.Replace(prior.Base.RuleEndpoint, "https://", "http://", 1) != next.Base.RuleEndpoint {
		return false
	}
	// All remaining declared profile facts, including management pins,
	// gateway MAC and CIDR, must be exactly the same.
	a, b := prior.Base, next.Base
	b.RuleEndpoint, b.ProfileEndpoint = a.RuleEndpoint, a.ProfileEndpoint
	l, r := prior.Binding, next.Binding
	r.TailnetID = l.TailnetID
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(l, r) || !slices.Equal(prior.LocalSamples, next.LocalSamples) {
		return false
	}
	if prior.Binding.Role == contract.Administrator {
		return true
	}
	return next.TeamRevision > prior.TeamRevision
}

func checkChange(uid uint32, o identity.Observation, prior, next Profile, now time.Time) error {
	if transportChange(prior, next, o, now) {
		return nil
	}
	if len(next.Base.Samples) == 0 {
		return errors.New("identity change requires a confirmed LAN entrance")
	}
	if prior.validateStructure(uid, o, now, true) != nil || next.Validate(uid, o, now) != nil || !sameAuthority(prior, next) || !AllowedLANChange(prior, next) || prior.Preferences != next.Preferences {
		return errors.New("invalid identity change to authority, LAN, exit or preferences")
	}
	before, after := prior.Base.Identity, next.Base.Identity
	if before != nil && (after == nil || after.Revision <= before.Revision || after.ObservedAt < before.ObservedAt ||
		before.RouterPin != "" && after.RouterPin != before.RouterPin || before.ExitPin != "" && after.ExitPin != before.ExitPin) {
		return errors.New("identity revision or pinned host changed unexpectedly")
	}
	switch prior.Binding.Role {
	case contract.Administrator:
		if after == nil || next.Base.Name != prior.Base.Name || (next.Binding.SSHRouter != prior.Binding.SSHRouter && after.RouterPin == "") || (next.Binding.SSHExit != prior.Binding.SSHExit && after.ExitPin == "") {
			return errors.New("identity update lacks verified management evidence")
		}
		for _, sample := range next.Base.Samples {
			if sample.Source == "legacy" && (!slices.Contains(prior.Base.LAN, sample.CIDR) || !slices.ContainsFunc(prior.Base.Samples, func(existing contract.NetworkSample) bool {
				return existing == sample || before == nil && existing.Gateway == sample.Gateway && existing.MAC == sample.MAC
			})) {
				return errors.New("legacy entrance missing from the authorized predecessor")
			}
		}
	case contract.TeamMember:
		joined, e := Join(next.TeamDocument, next.Binding.PublisherKey, next.Base.ID, uid, o, &prior, now)
		if e != nil || profileDigest(joined) != profileDigest(next) {
			return errors.New("signed identity update does not match verified grant")
		}
	default:
		return errors.New("shared exit has no network identity")
	}
	return nil
}

func (s Store) writeIdentityFile(uid uint32, dir os.FileInfo, name string, raw []byte) error {
	if len(raw) > maxProfileBytes+512 {
		return errors.New("identity candidate too large")
	}
	f, e := os.CreateTemp(s.Dir, ".identity-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	closed := f.Close()
	if e != nil {
		return e
	}
	if closed != nil {
		return closed
	}
	if !s.same(uid, dir) {
		return errors.New("profile directory changed")
	}
	if e = os.Rename(f.Name(), filepath.Join(s.Dir, name)); e != nil {
		return e
	}
	parent, e := os.Open(s.Dir)
	if e != nil {
		return e
	}
	defer parent.Close()
	return parent.Sync()
}

func (s Store) StageIdentity(uid uint32, o identity.Observation, prior, next Profile, epoch uint64, now time.Time) (string, error) {
	dir, e := s.dir(uid)
	if e != nil {
		return "", e
	}
	lock, e := s.lockPreferences(uid)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	current, e := s.read(uid)
	if e != nil || epoch == 0 || epoch == ^uint64(0) || profileDigest(current) != profileDigest(prior) {
		return "", errors.New("identity update baseline changed")
	}
	if e = checkChange(uid, o, current, next, now); e != nil {
		return "", e
	}
	if current.Binding.Role == contract.TeamMember {
		if pending, _, err := s.readChange(uid, o, current, now); err == nil && pending.Epoch == epoch {
			if _, err = Join(next.TeamDocument, next.Binding.PublisherKey, next.Base.ID, uid, o, &pending.Next, now); err != nil {
				return "", errors.New("team grant or identity older than pending update")
			}
		}
	}
	raw, e := json.Marshal(identityChange{epoch, profileDigest(current), next})
	if e != nil {
		return "", e
	}
	if e = s.writeIdentityFile(uid, dir, pendingIdentity, raw); e != nil {
		return "", e
	}
	return changeDigest(raw), nil
}

func (s Store) readChange(uid uint32, o identity.Observation, prior Profile, now time.Time) (identityChange, string, error) {
	raw, e := readUserBytes(s, pendingIdentity, maxProfileBytes+512, uid)
	if e != nil {
		return identityChange{}, "", e
	}
	var c identityChange
	if json.Unmarshal(raw, &c) != nil {
		return identityChange{}, "", errors.New("invalid identity candidate")
	}
	canonical, e := json.Marshal(c)
	if e != nil || !bytes.Equal(raw, canonical) || c.Prior != profileDigest(prior) || c.Epoch == 0 || c.Epoch == ^uint64(0) || checkChange(uid, o, prior, c.Next, now) != nil {
		return identityChange{}, "", errors.New("identity candidate changed or expired")
	}
	return c, changeDigest(raw), nil
}

func (s Store) IdentityProposal(uid uint32, o identity.Observation, now time.Time, epoch uint64) (contract.BaseNetwork, string, error) {
	if _, e := s.dir(uid); e != nil {
		return contract.BaseNetwork{}, "", e
	}
	prior, e := s.read(uid)
	if e != nil {
		return contract.BaseNetwork{}, "", e
	}
	c, digest, e := s.readChange(uid, o, prior, now)
	if e == nil && c.Epoch != epoch {
		return contract.BaseNetwork{}, "", errors.New("identity proposal from a previous policy epoch")
	}
	return c.Next.Base, digest, e
}

// Accessed only by the installer and its preparation command. Even a valid
// pending file is never accepted as a live worker or agent input.
func (s Store) PreparedIdentity(uid uint32, o identity.Observation, oldFP string, epoch uint64, digest string, now time.Time) (Profile, error) {
	prior, e := s.read(uid)
	if e != nil {
		return Profile{}, e
	}
	fp, e := rt.ProfileFingerprint(prior.Base, prior.Binding)
	if e != nil || fp != oldFP {
		return Profile{}, errors.New("active profile differs from installed authority")
	}
	c, got, e := s.readChange(uid, o, prior, now)
	if e != nil || got != digest || c.Epoch != epoch {
		return Profile{}, errors.New("reconfirm identity against the active policy epoch")
	}
	return c.Next, nil
}

func (s Store) replacement(old, next rt.Attestation, o identity.Observation, token string, now time.Time) (Profile, error) {
	if !rt.SameObservedBindingAuthority(old, next, o) || old.AllowPreservedExit != next.AllowPreservedExit || old.PolicyEpoch == 0 || old.PolicyEpoch == ^uint64(0) || next.PolicyEpoch != old.PolicyEpoch+1 {
		return Profile{}, errors.New("invalid identity upgrade authority")
	}
	uid := old.UID
	oldFP, nextFP := rt.BindingFingerprint(old), rt.BindingFingerprint(next)
	if oldFP == nextFP {
		return Profile{}, errors.New("unchanged identity")
	}
	var p Profile
	if token == "rollback" {
		// Only explicit root rollback of the exact attested administrator
		// archive can select this branch. Never resurrect old member grants.
		current, e := s.read(uid)
		if e != nil {
			return p, e
		}
		active, e := rt.ProfileFingerprint(current.Base, current.Binding)
		if e != nil || active != oldFP || old.Role != contract.Administrator || current.Validate(uid, o, now) != nil {
			return p, errors.New("invalid identity rollback baseline")
		}
		raw, e := readUserBytes(s, "identity-previous-"+nextFP+".json", maxProfileBytes, uid)
		if e != nil || json.Unmarshal(raw, &p) != nil || profileDigest(p) != changeDigest(raw) || p.Validate(uid, o, now) != nil || !AllowedLANChange(p, current) {
			return Profile{}, errors.New("matching identity archive unavailable")
		}
		p.Preferences = current.Preferences
		if !sameAuthority(current, p) && !transportChange(p, current, o, now) {
			return Profile{}, errors.New("matching identity archive authority changed")
		}
	} else {
		var e error
		p, e = s.PreparedIdentity(uid, o, oldFP, old.PolicyEpoch, token, now)
		if e != nil {
			return Profile{}, e
		}
	}
	fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
	if e != nil || fp != nextFP || p.Preferences.Mode == rt.PreserveExitMode && !next.AllowPreservedExit {
		return Profile{}, errors.New("replacement profile does not match new attestation")
	}
	return p, nil
}

// VerifyIdentityChange is a read-only preflight. Use ownerStore rather than
// UserStore when the installer is reading the attested login's files as root.
func VerifyIdentityChange(home string, old, next rt.Attestation, o identity.Observation, token string, now time.Time) error {
	s, e := ownerStore(home, old.UID)
	if e != nil {
		return e
	}
	_, e = s.replacement(old, next, o, token, now)
	return e
}

// A receipt is inert. Only the installer, holding BOTH root attestations and
// the digest it saved before any active write, can select a recovery branch.
const commitReceiptFile = "identity-commit-v1.json"

type commitReceipt struct {
	Old, Next            rt.Attestation
	Token, Before, After string
	Ownership, Hold      *Ownership
}

func (s Store) ownershipSnapshot(uid uint32) (*Ownership, error) {
	r, err := s.ReadOwnership(uid)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s Store) commitPlan(old, next rt.Attestation, o identity.Observation, token string, now time.Time) (commitReceipt, Profile, Profile, error) {
	var c commitReceipt
	p, err := s.replacement(old, next, o, token, now)
	if err != nil {
		return c, Profile{}, p, err
	}
	prior, err := s.read(old.UID)
	if err != nil {
		return c, prior, p, err
	}
	record, err := s.ownershipSnapshot(old.UID)
	if err != nil {
		return c, prior, p, err
	}
	if record != nil && (record.BindingFingerprint != rt.BindingFingerprint(old) || record.ExitID != p.Base.ExitID || record.PreferenceRevision > p.Preferences.Revision || p.Preferences.Mode == rt.PreserveExitMode) {
		return c, prior, p, errors.New("unrelated exit ownership requires explicit recovery")
	}
	continuous := transportChange(prior, p, o, now)
	p.Preferences.Takeover = ""
	c = commitReceipt{Old: old, Next: next, Token: token, Before: profileDigest(prior), After: profileDigest(p), Ownership: record}
	if record != nil || prior.Preferences.Takeover != "" {
		c.Hold = &Ownership{PolicyEpoch: next.PolicyEpoch, BindingFingerprint: rt.BindingFingerprint(next), ExitID: p.Base.ExitID, PreferenceRevision: p.Preferences.Revision, Phase: "manual-hold"}
		// Keep witnessed ownership for the exact unchanged transport scope.
		// The agent still checks the currently selected peer before acting.
		if continuous && record != nil && record.Phase == "owned" && record.PolicyEpoch == old.PolicyEpoch {
			c.Hold.Phase = "owned"
		}
	}
	return c, prior, p, nil
}

func (s Store) identityTransaction(uid uint32, fn func(os.FileInfo) error) error {
	dir, e := s.dir(uid)
	if e != nil {
		return e
	}
	agent, e := s.LockUserAgent(uid)
	if e != nil {
		return e
	}
	defer agent.Close()
	lock, e := s.lockPreferences(uid)
	if e != nil {
		return e
	}
	defer lock.Close()
	if !s.same(uid, dir) {
		return errors.New("profile directory changed")
	}
	return fn(dir)
}

func (s Store) PrepareIdentityCommit(old, next rt.Attestation, o identity.Observation, token string, now time.Time) (string, error) {
	var digest string
	err := s.identityTransaction(old.UID, func(dir os.FileInfo) error {
		c, _, _, e := s.commitPlan(old, next, o, token, now)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(c)
		if e != nil {
			return e
		}
		if len(raw) > 16384 {
			return errors.New("identity receipt too large")
		}
		digest = changeDigest(raw)
		return s.writeIdentityFile(old.UID, dir, commitReceiptFile, raw)
	})
	return digest, err
}

func (s Store) readCommit(old, next rt.Attestation, token, pin string) (commitReceipt, error) {
	var c commitReceipt
	raw, err := readUserBytes(s, commitReceiptFile, 16384, old.UID)
	if err != nil || changeDigest(raw) != pin || json.Unmarshal(raw, &c) != nil || !reflect.DeepEqual(c.Old, old) || !reflect.DeepEqual(c.Next, next) || c.Token != token ||
		!rt.SameBindingCore(old, next) || old.PolicyEpoch == 0 || next.PolicyEpoch == 0 || next.PolicyEpoch != old.PolicyEpoch+1 || old.AllowPreservedExit != next.AllowPreservedExit || old.BaseDigest == next.BaseDigest {
		return commitReceipt{}, errors.New("identity receipt or authority changed")
	}
	return c, nil
}

func (s Store) CommitPreparedIdentity(old, next rt.Attestation, o identity.Observation, token, pin string, now time.Time) error {
	return s.commitPrepared(old, next, o, token, pin, now, func(string) {})
}

func (s Store) commitPrepared(old, next rt.Attestation, o identity.Observation, token, pin string, now time.Time, checkpoint func(string)) error {
	uid := old.UID
	return s.identityTransaction(uid, func(dir os.FileInfo) error {
		c, e := s.readCommit(old, next, token, pin)
		if e != nil {
			return e
		}
		got, prior, p, e := s.commitPlan(old, next, o, token, now)
		if e != nil || !reflect.DeepEqual(c, got) {
			return errors.New("identity commit baseline changed")
		}
		raw, e := json.Marshal(prior)
		if e != nil {
			return e
		}
		if e = s.writeIdentityFile(uid, dir, "identity-previous-"+rt.BindingFingerprint(old)+".json", raw); e != nil {
			return e
		}
		checkpoint("archive")
		if c.Hold != nil {
			if e = s.WriteOwnership(uid, *c.Hold); e != nil {
				return e
			}
		}
		if e = s.verifyCommit(uid, c.Before, c.Hold); e != nil {
			return e
		}
		checkpoint("ownership")
		if e = s.save(p, uid, dir); e != nil {
			return e
		}
		checkpoint("rename")
		if e = s.verifyCommit(uid, c.After, c.Hold); e != nil {
			return e
		}
		checkpoint("return")
		return nil
	})
}

func (s Store) verifyCommit(uid uint32, digest string, record *Ownership) error {
	p, e := s.read(uid)
	if e != nil || profileDigest(p) != digest {
		return errors.New("unexpected profile during identity commit")
	}
	r, e := s.ownershipSnapshot(uid)
	if e != nil || !reflect.DeepEqual(r, record) {
		return errors.New("unexpected ownership during identity commit")
	}
	dir, e := os.Open(s.Dir)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

// The profile rename is the commit point. Before it restore only the exact
// displaced ownership. Afterwards keep the new authority and its manual hold.
// Do not consult network availability or issue an exit operation during repair.
func (s Store) RecoverIdentityCommit(old, next rt.Attestation, token, pin string) (string, error) {
	uid := old.UID
	var state string
	err := s.identityTransaction(uid, func(dir os.FileInfo) error {
		c, e := s.readCommit(old, next, token, pin)
		if e != nil {
			return e
		}
		p, e := s.read(uid)
		if e != nil {
			return e
		}
		fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
		if e != nil {
			return e
		}
		switch {
		case profileDigest(p) == c.After && fp == rt.BindingFingerprint(next):
			state = "next"
			return s.verifyCommit(uid, c.After, c.Hold)
		case profileDigest(p) == c.Before && fp == rt.BindingFingerprint(old):
			r, e := s.ownershipSnapshot(uid)
			if e != nil {
				return e
			}
			if !reflect.DeepEqual(r, c.Ownership) {
				if !reflect.DeepEqual(r, c.Hold) || !s.same(uid, dir) {
					return errors.New("unrelated ownership during recovery")
				}
				if c.Ownership == nil {
					e = s.RemoveOwnership(uid)
				} else {
					e = s.WriteOwnership(uid, *c.Ownership)
				}
				if e != nil {
					return e
				}
			}
			state = "prior"
			return s.verifyCommit(uid, c.Before, c.Ownership)
		default:
			return errors.New("unrelated profile during recovery")
		}
	})
	if err != nil {
		return "", err
	}
	return state, nil
}
