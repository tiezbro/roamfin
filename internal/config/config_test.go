//go:build darwin || linux

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const demoID = "00000000000000000000000000000001"

func demo(now time.Time) contract.TeamProfile {
	return contract.TeamProfile{Schema: 1, BaseID: demoID, Name: "Example", Role: contract.TeamMember, Revision: 1, Issued: now.Unix() - 1, Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{"192.168.50.0/24"}}
}
func identityFixture() identity.Observation {
	return identity.Observation{DeviceID: "nExampleLocal", TailnetID: "example", IPv4: netip.MustParseAddr("100.101.102.10"), Online: true}
}
func TestJoinVerification(t *testing.T) {
	now := time.Unix(1000000, 0)
	p := demo(now)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := contract.SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	o := identityFixture()
	got, e := Join(raw, pub, demoID, 503, o, nil, now)
	if e != nil || got.Preferences.Mode != "auto" || got.Binding.Role != p.Role || got.Binding.SSHRouter != "" {
		t.Fatal(got, e)
	}
	if _, e = Join(raw, pub, demoID, 503, o, &got, now); e == nil {
		t.Fatal("replay")
	}
	changed := got
	changed.Base.LAN = []string{"192.168.51.0/24"}
	if e = changed.Validate(503, o, now); e == nil {
		t.Fatal("unsigned LAN accepted")
	}
	changed = got
	changed.Binding.Role = contract.Administrator
	if e = changed.Validate(503, o, now); e == nil {
		t.Fatal("role promotion")
	}
	changed = got
	changed.Base.Engine = "cidr-file"
	if e = changed.Validate(503, o, now); e == nil {
		t.Fatal("untrusted source")
	}
	if e = got.Validate(504, o, now); e == nil {
		t.Fatal("wrong uid")
	}
	o.TailnetID = "different"
	if e = got.Validate(503, o, now); e == nil {
		t.Fatal("wrong identity")
	}
	o = identityFixture()
	if e = got.Validate(503, o, now.Add(time.Minute)); e == nil {
		t.Fatal("expired profile active")
	}
	p.Revision = 2
	p.Issued = now.Add(time.Minute).Unix()
	p.Expires = p.Issued + 60
	newRaw, e := contract.SignTeam(p, key, now.Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Join(newRaw, pub, demoID, 503, o, &got, now.Add(time.Minute)); e != nil {
		t.Fatal("valid higher revision cannot recover", e)
	}
}
func TestStorePreservesPrior(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	uid := uint32(os.Getuid())
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	st, e := UserStore(home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1000000, 0)
	p := demo(now)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := contract.SignTeam(p, key, now)
	o := identityFixture()
	if _, e = st.AcceptTeam(raw, pub, demoID, uid, o, now); e == nil {
		t.Fatal("accepted zero-entrance team")
	}
	p.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}}
	raw, _ = contract.SignTeam(p, key, now)
	if _, e = st.AcceptTeam(raw, pub, demoID, uid, o, now); e != nil {
		t.Fatal(e)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, e = st.AcceptTeam(raw, other, demoID, uid, o, now); e == nil {
		t.Fatal("publisher change accepted")
	}
	if _, e = st.AcceptTeam(raw, pub, demoID, uid, o, now); e == nil {
		t.Fatal("same revision accepted")
	}
	got, e := st.Load(uid, o, now)
	if e != nil || got.TeamRevision != 1 {
		t.Fatal("invalid input replaced prior", e)
	}
}
func TestStoreSymlink(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	uid := uint32(os.Getuid())
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	target := t.TempDir()
	if e := os.Symlink(target, filepath.Join(home, ".local")); e != nil {
		t.Fatal(e)
	}
	if _, e := UserStore(home, uid, true); e == nil {
		t.Fatal("symlink parent accepted")
	}
	entries, _ := os.ReadDir(target)
	if len(entries) > 0 {
		t.Fatal("wrote outside intended home")
	}
}

func TestSignedEntranceRemovedOnNewShare(t *testing.T) {
	now := time.Unix(1000000, 0)
	p := demo(now)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	old := contract.NetworkSample{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}
	local := contract.NetworkSample{Gateway: "192.168.50.3", MAC: "02:00:00:00:50:03"}
	outside := contract.NetworkSample{Gateway: "192.168.51.2", MAC: "02:00:00:00:51:01"}
	p.Samples = []contract.NetworkSample{old}
	raw, e := contract.SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	o := identityFixture()
	got, e := Join(raw, pub, demoID, 503, o, nil, now)
	if e != nil || len(got.Base.Samples) != 1 {
		t.Fatal(got, e)
	}
	// Old releases allowed a local sample to be covered by a later signed
	// grant. Neither a revoked signed pair nor an unscoped pair may survive.
	got.LocalSamples = []contract.NetworkSample{local, outside, old}
	got.Base.Samples = append(got.Base.Samples, local, outside)
	if e = got.Validate(503, o, now); e != nil {
		t.Fatal(e)
	}
	p.Samples = nil
	p.Revision++
	raw, e = contract.SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	got, e = Join(raw, pub, demoID, 503, o, &got, now)
	if e != nil || len(got.Base.Samples) != 1 || got.Base.Samples[0] != local {
		t.Fatal("removed signed entrance persisted or local lost", got, e)
	}
	p.Role = contract.SharedExit
	p.LAN = []string{}
	p.Samples = []contract.NetworkSample{old}
	if _, e = contract.SignTeam(p, key, now); e == nil {
		t.Fatal("cross-Tailnet gateway disclosed")
	}
}

func TestArchiveOwnershipWithoutChangingRecordData(t *testing.T) {
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	st, e := UserStore(home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	old := Ownership{BindingFingerprint: strings.Repeat("a", 64), ExitID: "nExampleGateway", PreferenceRevision: 1, Phase: "owned"}
	if e = st.WriteOwnership(uid, old); e != nil {
		t.Fatal(e)
	}
	lock, e := st.LockUserAgent(uid)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = st.ArchiveOwnership(uid); e != nil {
		t.Fatal(e)
	}
	if _, e = st.ReadOwnership(uid); !os.IsNotExist(e) {
		t.Fatal("ownership still active", e)
	}
	archives, e := filepath.Glob(filepath.Join(st.Dir, "ownership-backup-*", "ownership-v1.json"))
	if e != nil || len(archives) != 1 {
		t.Fatal(archives, e)
	}
	raw, e := os.ReadFile(archives[0])
	var preserved Ownership
	if e != nil || json.Unmarshal(raw, &preserved) != nil || preserved != old {
		t.Fatal("archive differs")
	}
}

func TestAdministratorAliasesPreservePolicyRevision(t *testing.T) {
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	st, e := UserStore(home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	o := identityFixture()
	now := time.Now()
	p := Profile{Schema: 1, Base: contract.BaseNetwork{Schema: 1, ID: demoID, Name: "Example", Engine: "openclash", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1:8443/v1/rules", LAN: []string{}}, Binding: contract.LocalBinding{Schema: 1, BaseID: demoID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: Preferences{Mode: "direct", Revision: 5}}
	if e = st.CreateAdmin(p, uid, o, now); e != nil {
		t.Fatal(e)
	}
	if e = st.UpdateManagement(uid, o, "", "", "router", "separate", now); e != nil {
		t.Fatal(e)
	}
	got, e := st.Load(uid, o, now)
	if e != nil || got.Binding.SSHRouter != "router" || got.Binding.SSHExit != "separate" || got.Preferences != p.Preferences {
		t.Fatal(got, e)
	}
	if e = st.UpdateManagement(uid, o, "", "", "other", "", now); e == nil {
		t.Fatal("stale prior")
	}
	if e = st.UpdateManagement(uid, o, "router", "separate", "-invalid", "", now); e == nil {
		t.Fatal("unsafe alias")
	}
}

func TestSharedProfileRejectsLocalEntrance(t *testing.T) {
	now := time.Unix(1000000, 0)
	p := demo(now)
	p.Role, p.LAN = contract.SharedExit, []string{}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := contract.SignTeam(p, key, now)
	if err != nil {
		t.Fatal(err)
	}
	o := identityFixture()
	got, err := Join(raw, pub, demoID, 503, o, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	got.LocalSamples = nil
	got.Base.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}}
	if got.Validate(503, o, now) == nil {
		t.Error("legacy entrance bypassed shared grant")
	}
	got.LocalSamples = got.Base.Samples
	if got.Validate(503, o, now) == nil {
		t.Error("local entrance bypassed shared grant")
	}
}

func TestJoinCannotTargetLocalNodeWithDifferentAddress(t *testing.T) {
	now := time.Unix(1000000, 0)
	p := demo(now)
	o := identityFixture()
	p.ExitID = o.DeviceID
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := contract.SignTeam(p, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Join(raw, pub, p.BaseID, 503, o, nil, now); err == nil {
		t.Fatal("accepted the local node as its own exit")
	}
}

func TestLegacyModeWireAndExplicitMigration(t *testing.T) {
	const raw = `{"mode":"direct","allowFallback":true,"revision":5}`
	var pref Preferences
	if err := json.Unmarshal([]byte(raw), &pref); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(pref)
	if err != nil || string(b) != raw || pref.NetworkPolicy || pref.DirectNetwork != "" {
		t.Fatal(string(b), err)
	}
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := UserStore(home, uid, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	o := identityFixture()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	base := contract.BaseNetwork{Schema: 1, ID: demoID, Name: "Example", Engine: "cidr-file", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", LAN: []string{}}
	p := Profile{Schema: 1, Base: base, Binding: contract.LocalBinding{Schema: 1, BaseID: demoID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: pref}
	if err = st.CreateAdmin(p, uid, o, now); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ChooseMode(uid, o, "direct", "", false, 5, now); err == nil {
		t.Fatal("accepted new unscoped direct")
	}
	if _, err = st.SetPreferences(uid, o, "full", true, 5, now); err == nil {
		t.Fatal("enabled obsolete fallback")
	}
	if got, e := st.Load(uid, o, now); e != nil || got.Preferences != pref {
		t.Fatal("implicit migration", got.Preferences, e)
	}
	got, e := st.ChooseMode(uid, o, "split", "", false, 5, now)
	if e != nil || got.Preferences != (Preferences{Mode: "auto", NetworkPolicy: true, Revision: 6}) {
		t.Fatal(got.Preferences, e)
	}
}

func TestMemberIdentityRenewal(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	o := identityFixture()
	p := demo(now)
	p.Identity = &contract.NetworkIdentity{Version: 1, Revision: 2, ObservedAt: now.Unix() - 30, Complete: true, RouterPin: strings.Repeat("a", 64)}
	p.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01", CIDR: p.LAN[0], Role: "lan", Source: "dhcp"}}
	join := func(t *testing.T, p contract.TeamProfile, prior *Profile) (Profile, error) {
		t.Helper()
		wire, err := contract.SignTeam(p, key, now)
		if err != nil {
			t.Fatal(err)
		}
		return Join(wire, pub, demoID, 503, o, prior, now)
	}
	first, err := join(t, p, nil)
	if err != nil || first.Base.Identity == nil || *first.Base.Identity != *p.Identity || len(first.Base.Samples) != 1 || first.Binding.SSHRouter != "" || first.Binding.SSHExit != "" {
		t.Fatal("failed signed member import", err)
	}
	p.Revision++
	if _, err := join(t, p, &first); err != nil {
		t.Fatal("valid grant renewal rejected", err)
	}
	for name, mutate := range map[string]func(*contract.TeamProfile){
		"downgrade":      func(v *contract.TeamProfile) { v.Identity = nil; v.Samples = nil },
		"replay":         func(v *contract.TeamProfile) { v.Identity.Revision-- },
		"replace pin":    func(v *contract.TeamProfile) { v.Identity.Revision++; v.Identity.RouterPin = strings.Repeat("b", 64) },
		"older evidence": func(v *contract.TeamProfile) { v.Identity.Revision++; v.Identity.ObservedAt-- },
		"changed LAN":    func(v *contract.TeamProfile) { v.LAN = append(v.LAN, "192.168.51.0/24") },
		"removed pair":   func(v *contract.TeamProfile) { v.Samples = nil },
		"changed exit":   func(v *contract.TeamProfile) { v.ExitID = "nExampleOther" },
	} {
		t.Run(name, func(t *testing.T) {
			v, id := p, *p.Identity
			v.Identity = &id
			mutate(&v)
			if _, err := join(t, v, &first); err == nil {
				t.Fatal("unsafe renewal accepted")
			}
		})
	}
	p.Identity.Revision++
	p.Samples = nil
	next, err := join(t, p, &first)
	if err != nil || len(next.Base.Samples) != 0 {
		t.Fatal("signed revocation not applied to candidate", err)
	}
	next.Base.Samples = first.Base.Samples
	if next.Validate(503, o, now) == nil {
		t.Fatal("unsigned legacy fallback added an entrance")
	}
	next.LocalSamples = next.Base.Samples
	if next.Validate(503, o, now) == nil {
		t.Fatal("local entrance override accepted")
	}
	next.Base.Samples = []contract.NetworkSample{}
	next.LocalSamples = nil
	next.Base.Identity.Revision++
	if next.Validate(503, o, now) == nil {
		t.Fatal("unsigned identity revision accepted")
	}
}

func TestMemberTransportMigrationKeepsSignedScope(t *testing.T) {
	now := time.Unix(1000000, 0)
	d := demo(now)
	d.RuleEndpoint = "https://100.101.102.1:18443/v1/rules"
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	raw, e := contract.SignTeam(d, key, now)
	if e != nil {
		t.Fatal(e)
	}
	o := identityFixture()
	o.StableID, o.ControlBound = "new-stable", true
	p, e := Join(raw, pub, d.BaseID, 503, o, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	p.LocalSamples = nil // canonical storage omits empty local samples
	d.Revision++
	d.RuleEndpoint = "http://100.101.102.1:18443/v1/rules"
	d.ProfileEndpoint = "http://100.101.102.1:18444/v1/profile"
	raw, e = contract.SignTeam(d, key, now)
	if e != nil {
		t.Fatal(e)
	}
	next, e := Join(raw, pub, d.BaseID, 503, o, &p, now)
	if e != nil || next.Binding.TailnetID != o.BindingID(true) || next.Preferences != p.Preferences {
		t.Fatal("exact signed migration blocked", e)
	}
	d.LAN = []string{"192.168.51.0/24"}
	raw, e = contract.SignTeam(d, key, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Join(raw, pub, d.BaseID, 503, o, &p, now); e == nil {
		t.Fatal("migration silently expanded LAN")
	}
}
