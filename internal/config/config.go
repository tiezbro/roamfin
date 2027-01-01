// Package config defines the single ordinary-user Base Network profile. A
// saved profile is not a privileged installation or an authorization grant.
package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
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
	if p.LocalSamples == nil && len(signed) == 0 {
		return p.Base.Samples
	} // old profiles only had locally registered entrances
	return p.LocalSamples
}
func (p Profile) validateStructure(uid uint32, observed identity.Observation, now time.Time, historic bool) error {
	if p.Schema != Schema || p.Base.Validate() != nil || p.Base.ID != p.Binding.BaseID || !observed.Online || !observed.IPv4.IsValid() || p.Binding.Validate(uid, observed.DeviceID, observed.TailnetID) != nil || p.Base.ExitID == observed.DeviceID || p.Base.ExitIPv4 == observed.IPv4.String() {
		return errors.New("profile or local identity invalid")
	}
	pref := p.Preferences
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
	at := now
	if historic && p.TeamExpires <= now.Unix() {
		at = time.Unix(p.TeamExpires-1, 0)
	}
	v, e := contract.VerifyTeam(p.TeamDocument, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, 0, at)
	if e != nil || v.Revision != p.TeamRevision || v.Expires != p.TeamExpires || v.Role != p.Binding.Role || v.Name != p.Base.Name || v.ExitID != p.Base.ExitID || v.ExitIPv4 != p.Base.ExitIPv4 || v.RuleEndpoint != p.Base.RuleEndpoint || p.Base.Engine != "cidr-https" || !reflect.DeepEqual(v.LAN, p.Base.LAN) || !reflect.DeepEqual(mergeSamples(v.Samples, p.localSamples(v.Samples)), p.Base.Samples) {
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
	if prior != nil && t.Role != prior.Binding.Role {
		return result, errors.New("role changed; rebind explicitly")
	}
	local := []contract.NetworkSample{}
	preferences := Preferences{Mode: "auto", NetworkPolicy: true, Revision: 1}
	if prior != nil {
		oldAt := now
		if prior.TeamExpires <= now.Unix() {
			oldAt = time.Unix(prior.TeamExpires-1, 0)
		}
		old, e := contract.VerifyTeam(prior.TeamDocument, ed25519.PublicKey(prior.Binding.PublisherKey), prior.Base.ID, 0, oldAt)
		if e != nil {
			return result, e
		}
		local = prior.localSamples(old.Samples)
		preferences = prior.Preferences
	}
	result = Profile{Schema: Schema,
		Base:        contract.BaseNetwork{Schema: contract.Schema, ID: t.BaseID, Name: t.Name, Samples: mergeSamples(t.Samples, local), ExitID: t.ExitID, ExitIPv4: t.ExitIPv4, Engine: "cidr-https", RuleEndpoint: t.RuleEndpoint, LAN: t.LAN},
		Binding:     contract.LocalBinding{Schema: contract.Schema, BaseID: t.BaseID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: t.Role, PublisherKey: append([]byte(nil), pinned...)},
		Preferences: preferences, TeamDocument: append([]byte(nil), document...), TeamRevision: t.Revision, TeamExpires: t.Expires, LocalSamples: local}
	return result, result.Validate(uid, o, now)
}
