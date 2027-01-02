// Package config defines the single ordinary-user Base Network profile. A
// saved profile is not a privileged installation or an authorization grant.
package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

const Schema = 1

type Preferences struct {
	Mode          string `json:"mode"`
	AllowFallback bool   `json:"allowFallback"`
	Revision      uint64 `json:"revision"`
	// Absent in canonical pre-0.2.2 profiles. An unscoped legacy direct
	// preference stays pinned until the user explicitly chooses a mode.
	NetworkPolicy  bool   `json:"networkPolicy,omitempty"`
	DirectNetwork  string `json:"directNetwork,omitempty"`
	ResumeRevision uint64 `json:"resumeRevision,omitempty"`
	// One explicit smart-mode confirmation for a particular manual selection.
	Takeover string `json:"takeover,omitempty"`
}
type Profile struct {
	Schema       int                      `json:"schema"`
	Base         contract.BaseNetwork     `json:"base"`
	Binding      contract.LocalBinding    `json:"binding"`
	Preferences  Preferences              `json:"preferences"`
	TeamDocument []byte                   `json:"teamDocument,omitempty"`
	TeamRevision uint64                   `json:"teamRevision,omitempty"`
	TeamExpires  int64                    `json:"teamExpires,omitempty"`
	LocalSamples []contract.NetworkSample `json:"localSamples,omitempty"`
}

func mergeSamples(signed, local []contract.NetworkSample) []contract.NetworkSample {
	out := []contract.NetworkSample{}
	seen := map[contract.NetworkSample]bool{}
	for _, list := range [][]contract.NetworkSample{signed, local} {
		for _, v := range list {
			if !seen[v] {
				out = append(out, v)
				seen[v] = true
			}
		}
	}
	return out
}
func (p Profile) localSamples(signed []contract.NetworkSample) []contract.NetworkSample {
	if p.Base.Identity != nil {
		return nil // Versioned member entrances come only from the publisher.
	}
	if p.LocalSamples == nil && len(signed) == 0 {
		return p.Base.Samples
	} // old profiles only had locally registered entrances
	return p.LocalSamples
}

func (p Profile) verifiedGrant(now time.Time, historic bool) (contract.TeamProfile, error) {
	if historic && p.TeamExpires <= now.Unix() {
		now = time.Unix(p.TeamExpires-1, 0)
	}
	return contract.VerifyTeam(p.TeamDocument, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, 0, now)
}

func (p Profile) validateStructure(uid uint32, observed identity.Observation, now time.Time, historic bool) error {
	if p.Schema != Schema || p.Base.Validate() != nil || p.Base.ID != p.Binding.BaseID || !observed.Online || !observed.IPv4.IsValid() || p.Binding.Validate(uid, observed.DeviceID, observed.BindingID(p.Base.UsesTeamTransport())) != nil || p.Base.ExitID == observed.DeviceID || p.Base.ExitIPv4 == observed.IPv4.String() {
		return errors.New("profile or local identity invalid")
	}
	if len(p.LocalSamples) > len(p.Base.Samples) || p.Base.Identity != nil && (p.Base.Identity.ObservedAt > now.Unix() || len(p.LocalSamples) != 0) {
		return errors.New("invalid network identity time or local overrides")
	}
	pref := p.Preferences
	if pref.Takeover != "" && (!validToken(pref.Takeover) || pref.Mode != "auto" || !pref.NetworkPolicy || pref.AllowFallback || pref.ResumeRevision >= pref.Revision) {
		return errors.New("invalid takeover preference")
	}
	key, err := hex.DecodeString(pref.DirectNetwork)
	if err != nil || pref.ResumeRevision > pref.Revision || pref.DirectNetwork != "" && (len(key) != sha256.Size || hex.EncodeToString(key) != pref.DirectNetwork) ||
		(pref.NetworkPolicy && pref.Mode == "direct") != (pref.DirectNetwork != "") {
		return errors.New("invalid mode scope")
	}
	switch p.Preferences.Mode {
	case "auto", "direct", "split", "full":
	case "preserve-exit":
		if p.Preferences.AllowFallback {
			return errors.New("preserved exit cannot fall back")
		}
	default:
		return errors.New("invalid local mode")
	}
	return p.validateGrant(now, historic)
}

func (p Profile) validateGrant(now time.Time, historic bool) error {
	if p.Binding.Role == contract.Administrator {
		if len(p.TeamDocument) != 0 || p.TeamRevision != 0 || p.TeamExpires != 0 {
			return errors.New("administrator must not use member document")
		}
		return nil
	}
	if p.Binding.Role == contract.SharedExit && (len(p.Base.Samples) != 0 || len(p.LocalSamples) != 0) {
		return errors.New("shared exit cannot register trusted entrances")
	}
	if p.TeamRevision == 0 || len(p.TeamDocument) == 0 || p.TeamExpires == 0 {
		return errors.New("member document missing")
	}
	v, e := p.verifiedGrant(now, historic)
	if e != nil || v.Revision != p.TeamRevision || v.Expires != p.TeamExpires || v.Role != p.Binding.Role {
		return errors.New("unverified member document")
	}
	expected := v.MemberBase()
	expected.Samples = mergeSamples(v.Samples, p.localSamples(v.Samples))
	if !reflect.DeepEqual(expected, p.Base) {
		return errors.New("member profile differs from signed grant")
	}
	return nil
}
func (p Profile) Validate(uid uint32, o identity.Observation, now time.Time) error {
	return p.validateStructure(uid, o, now, false)
}
func (p Profile) Fingerprint() string {
	d := sha256.Sum256(p.Binding.PublisherKey)
	return hex.EncodeToString(d[:])
}
func Join(document []byte, pinned ed25519.PublicKey, expectedBase string, uid uint32, o identity.Observation, prior *Profile, now time.Time) (Profile, error) {
	var result Profile
	if expectedBase == "" || !o.Online || !o.IPv4.IsValid() {
		return result, errors.New("independent base and local identity required")
	}
	var floor uint64
	if prior != nil {
		if e := prior.validateStructure(uid, o, now, true); e != nil {
			return result, e
		}
		if prior.Binding.Role == contract.Administrator || prior.Base.ID != expectedBase || !pinned.Equal(ed25519.PublicKey(prior.Binding.PublisherKey)) {
			return result, errors.New("existing profile requires explicit migration")
		}
		floor = prior.TeamRevision
	}
	t, e := contract.VerifyTeam(document, pinned, expectedBase, floor, now)
	if e != nil {
		return result, e
	}
	local := []contract.NetworkSample{}
	preferences := Preferences{Mode: "auto", NetworkPolicy: true, Revision: 1}
	if prior != nil {
		if e = checkTeamUpdate(*prior, t); e != nil && (prior.Base.UsesTeamTransport() || !t.MemberBase().UsesTeamTransport()) {
			return result, e
		}
		if t.Identity == nil && len(prior.LocalSamples) > 0 && slices.Equal(prior.Base.LAN, t.LAN) {
			old, err := prior.verifiedGrant(now, true)
			if err != nil {
				return result, err
			}
			local = retainedLegacySamples(prior.LocalSamples, old, t)
		}
		preferences = prior.Preferences
	}
	base := t.MemberBase()
	base.Samples = mergeSamples(t.Samples, local)
	result = Profile{Schema: Schema, Base: base,
		Binding:     contract.LocalBinding{Schema: contract.Schema, BaseID: t.BaseID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.BindingID(base.UsesTeamTransport()), Role: t.Role, PublisherKey: append([]byte(nil), pinned...)},
		Preferences: preferences, TeamDocument: append([]byte(nil), document...), TeamRevision: t.Revision, TeamExpires: t.Expires, LocalSamples: local}
	if prior != nil && !prior.Base.UsesTeamTransport() && result.Base.UsesTeamTransport() {
		if !transportChange(*prior, result, o, now) {
			return Profile{}, errors.New("member transport migration changed authority or scope")
		}
	}
	return result, result.Validate(uid, o, now)
}

// A grant can renew without changing the network. A newer grant must not
// resurrect an older identity or replace pinned hosts under that authority.
func checkTeamUpdate(prior Profile, t contract.TeamProfile) error {
	b := prior.Base
	if t.Role != prior.Binding.Role || t.ExitID != b.ExitID || t.ExitIPv4 != b.ExitIPv4 || t.RuleEndpoint != b.RuleEndpoint || t.ProfileEndpoint != b.ProfileEndpoint {
		return errors.New("role, exit or endpoint changed; rebind explicitly")
	}
	old, next := b.Identity, t.Identity
	if old == nil {
		return nil
	}
	if next == nil || next.Revision < old.Revision || next.ObservedAt < old.ObservedAt ||
		old.RouterPin != "" && old.RouterPin != next.RouterPin ||
		old.ExitPin != "" && old.ExitPin != next.ExitPin {
		return errors.New("network identity rollback or SSH host change")
	}
	if next.Revision == old.Revision && (*old != *next || !slices.Equal(b.Samples, t.Samples) || !slices.Equal(b.LAN, t.LAN)) {
		return errors.New("network identity changed without a new revision")
	}
	return nil
}

// Only explicitly local pairs may survive a like-for-like legacy renewal.
// Never infer local provenance from a superseded member document.
func retainedLegacySamples(local []contract.NetworkSample, old, next contract.TeamProfile) []contract.NetworkSample {
	var keep []contract.NetworkSample
	for _, s := range local {
		sameGateway := func(signed contract.NetworkSample) bool { return signed.Gateway == s.Gateway }
		if slices.ContainsFunc(old.Samples, sameGateway) || slices.ContainsFunc(next.Samples, sameGateway) {
			continue
		}
		ip := netip.MustParseAddr(s.Gateway)
		for _, cidr := range next.LAN {
			p := netip.MustParsePrefix(cidr)
			if p.Contains(ip) && ip != p.Addr() && p.Contains(ip.Next()) {
				keep = append(keep, s)
				break
			}
		}
	}
	return keep
}
