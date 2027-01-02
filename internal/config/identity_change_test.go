//go:build darwin || linux

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func changeAttestation(t *testing.T, p Profile, epoch uint64) rt.Attestation {
	t.Helper()
	d, e := rt.BaseDigest(p.Base)
	if e != nil {
		t.Fatal(e)
	}
	return rt.Attestation{Protocol: 1, PolicyEpoch: epoch, UID: p.Binding.UID, BaseID: p.Base.ID, DeviceID: p.Binding.DeviceID, TailnetID: p.Binding.TailnetID, Role: p.Binding.Role, PublisherKey: p.Binding.PublisherKey, BaseDigest: d}
}

func changeStore(t *testing.T) (Store, string, uint32) {
	t.Helper()
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary login fixture required")
	}
	home := t.TempDir()
	if e := os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := UserStore(home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	return s, home, uid
}

func TestIdentityChangeCommitsAfterAuthorityAndRollsBack(t *testing.T) {
	s, home, uid := changeStore(t)
	now := time.Unix(1000000, 0)
	o := identityFixture()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	d := demo(now)
	p := Profile{Schema: 1, Base: contract.BaseNetwork{Schema: 1, ID: d.BaseID, Name: d.Name, Engine: "openclash", ExitID: d.ExitID, ExitIPv4: d.ExitIPv4, LAN: d.LAN},
		Binding:     contract.LocalBinding{Schema: 1, BaseID: d.BaseID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, SSHRouter: "old", PublisherKey: pub},
		Preferences: Preferences{Mode: "auto", Revision: 7, NetworkPolicy: true, Takeover: strings.Repeat("7", 64)}}
	if e := s.CreateAdmin(p, uid, o, now); e != nil {
		t.Fatal(e)
	}
	q := p
	q.Binding.SSHRouter = "new"
	q.Base.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, RouterPin: strings.Repeat("a", 64), ObservedAt: now.Unix(), Complete: true}
	q.Base.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", CIDR: d.LAN[0], Role: "lan", Source: "dhcp", MAC: "02:00:00:00:50:01"}}
	a, b := changeAttestation(t, p, 4), changeAttestation(t, q, 5)
	old := Ownership{BindingFingerprint: rt.BindingFingerprint(a), ExitID: p.Base.ExitID, PreferenceRevision: 6, Phase: "manual-hold", SelectionNonce: strings.Repeat("b", 64)}
	if e := s.WriteOwnership(uid, old); e != nil {
		t.Fatal(e)
	}
	unchanged := func() {
		t.Helper()
		if got, e := s.Load(uid, o, now); e != nil || profileDigest(got) != profileDigest(p) {
			t.Fatalf("live profile changed before activation: %v", e)
		}
		if got, e := s.ReadOwnership(uid); e != nil || got != old {
			t.Fatal("old ownership changed before activation")
		}
	}
	for _, bad := range []func(*Profile){
		func(x *Profile) { x.Base.ExitID = "nOtherGateway" },
		func(x *Profile) { x.Base.LAN = append(x.Base.LAN, "192.168.51.0/24") },
		func(x *Profile) { x.Binding.PublisherKey = make([]byte, 32) },
		func(x *Profile) { x.Preferences.Revision++ },
		func(x *Profile) { x.Base.Identity = nil },
		func(x *Profile) {
			s := x.Base.Samples[0]
			s.Source = "legacy"
			x.Base.Samples = []contract.NetworkSample{s}
		},
	} {
		copy := q
		bad(&copy)
		if _, e := s.StageIdentity(uid, o, p, copy, 4, now); e == nil {
			t.Fatal("unauthorized change accepted")
		}
	}
	digest, e := s.StageIdentity(uid, o, p, q, 4, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, got, e := s.IdentityProposal(uid, o, now, 4); e != nil || got != digest {
		t.Fatal("missing candidate", e)
	}
	if _, _, e = s.IdentityProposal(uid, o, now, 5); e == nil {
		t.Fatal("pending candidate from wrong epoch")
	}
	if _, e = s.PreparedIdentity(uid, o, rt.BindingFingerprint(a), 5, digest, now); e == nil {
		t.Fatal("stale epoch accepted")
	}
	if e = VerifyIdentityChange(home, a, b, o, digest, now); e != nil {
		t.Fatal(e)
	}
	bad := b
	bad.PolicyEpoch++
	if e = s.CommitIdentityChange(a, bad, o, digest, now); e == nil {
		t.Fatal("epoch jump")
	}
	bad = b
	bad.AllowPreservedExit = true
	if e = s.CommitIdentityChange(a, bad, o, digest, now); e == nil {
		t.Fatal("preserved-exit permission expanded")
	}
	bad = b
	bad.BaseDigest = a.BaseDigest
	if e = s.CommitIdentityChange(a, bad, o, digest, now); e == nil {
		t.Fatal("unmatched successor")
	}
	if e = s.CommitIdentityChange(a, b, o, strings.Repeat("0", 64), now); e == nil {
		t.Fatal("different approval")
	}
	lock, e := s.LockUserAgent(uid)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CommitIdentityChange(a, b, o, digest, now); e == nil {
		t.Fatal("active agent lock ignored")
	}
	lock.Close()
	unchanged()
	if e = s.CommitIdentityChange(a, b, o, digest, now); e != nil {
		t.Fatal(e)
	}
	q.Preferences.Takeover = ""
	got, e := s.Load(uid, o, now)
	if e != nil || profileDigest(got) != profileDigest(q) {
		t.Fatal("wrong new profile", e)
	}
	if _, _, e = s.IdentityProposal(uid, o, now, 4); e == nil {
		t.Fatal("stale candidate still active")
	}
	hold, e := s.ReadOwnership(uid)
	if e != nil || hold.BindingFingerprint != rt.BindingFingerprint(b) || hold.Phase != "manual-hold" || hold.SelectionNonce != "" {
		t.Fatal("stale ownership or offer transferred")
	}
	if e = s.CommitIdentityChange(a, b, o, digest, now); e == nil {
		t.Fatal("replayed activation")
	}
	back := a
	back.PolicyEpoch = 6
	if e = VerifyIdentityChange(home, b, back, o, "rollback", now); e != nil {
		t.Fatal(e)
	}
	if e = s.CommitIdentityChange(b, back, o, "rollback", now); e != nil {
		t.Fatal(e)
	}
	p.Preferences.Takeover = ""
	got, e = s.Load(uid, o, now)
	if e != nil || profileDigest(got) != profileDigest(p) {
		t.Fatal("rollback did not restore prior identity", e)
	}
	if _, e = s.PreparedIdentity(uid, o, rt.BindingFingerprint(back), 6, digest, now); e == nil {
		t.Fatal("old proposal accepted after rollback")
	}
}

func TestIdentityChangeSignedMemberAndCandidateSubstitution(t *testing.T) {
	s, home, uid := changeStore(t)
	now := time.Unix(1000000, 0)
	o := identityFixture()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	d := demo(now)
	d.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}}
	raw, e := contract.SignTeam(d, key, now)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.AcceptTeam(raw, pub, d.BaseID, uid, o, now)
	if e != nil {
		t.Fatal(e)
	}
	// A signed renewal can be prepared after expiration of the old grant.
	now = now.Add(time.Minute)
	d.Issued = now.Unix()
	d.Expires = now.Unix() + 60
	d.LAN = append(d.LAN, "192.168.51.0/24")
	d.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: now.Unix() - 1, Complete: true}
	d.Samples[0].CIDR, d.Samples[0].Role, d.Samples[0].Source = d.LAN[0], "lan", "physical"
	d.Revision++
	raw, e = contract.SignTeam(d, key, now)
	if e != nil {
		t.Fatal(e)
	}
	q, e := Join(raw, pub, d.BaseID, uid, o, &p, now)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := s.StageIdentity(uid, o, p, q, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	a, b := changeAttestation(t, p, 1), changeAttestation(t, q, 2)
	file := filepath.Join(s.Dir, pendingIdentity)
	bytes, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, append(bytes, ' '), 0600); e != nil {
		t.Fatal(e)
	}
	if e = VerifyIdentityChange(home, a, b, o, digest, now); e == nil {
		t.Fatal("candidate substitution")
	}
	if e = os.WriteFile(file, bytes, 0600); e != nil {
		t.Fatal(e)
	}
	if e = VerifyIdentityChange(home, a, b, o, digest, now.Add(time.Minute)); e == nil {
		t.Fatal("expired proposal")
	}
	if e = s.CommitIdentityChange(a, b, o, digest, now); e != nil {
		t.Fatal(e)
	}
	a.PolicyEpoch = 3
	if e = VerifyIdentityChange(home, b, a, o, "rollback", now); e == nil {
		t.Fatal("old grant resurrected")
	}
}

func TestIdentityLANScopeChangeIsDirectional(t *testing.T) {
	a := Profile{Base: contract.BaseNetwork{LAN: []string{}}, Binding: contract.LocalBinding{Role: contract.Administrator}}
	b := a
	b.Base.LAN = []string{"192.168.50.0/24"}
	c := a
	c.Base.LAN = []string{"192.168.50.0/24", "192.168.51.0/24"}
	if !AllowedLANChange(a, b) || AllowedLANChange(b, a) || AllowedLANChange(b, c) {
		t.Fatal("unexpected administrator LAN change")
	}
	b.Binding.Role, c.Binding.Role = contract.TeamMember, contract.TeamMember
	if !AllowedLANChange(b, c) || !AllowedLANChange(c, b) {
		t.Fatal("new signed member grants must support narrowing as well as expansion")
	}
}

func (s Store) CommitIdentityChange(old, next rt.Attestation, o identity.Observation, token string, now time.Time) error {
	pin, e := s.PrepareIdentityCommit(old, next, o, token, now)
	if e != nil {
		return e
	}
	return s.CommitPreparedIdentity(old, next, o, token, pin, now)
}

// The child exits inside the real commit, bypassing deferred cleanup. The
// parent reopens the actual files and performs recovery twice.
func TestIdentityCommitCrash(t *testing.T) {
	if stage := os.Getenv("ROAMFIN_TEST_CRASH_STEP"); stage != "" {
		st := Store{Dir: os.Getenv("ROAMFIN_TEST_FIXTURE")}
		raw, err := readUserBytes(st, commitReceiptFile, 16384, uint32(os.Getuid()))
		var c commitReceipt
		if err != nil || json.Unmarshal(raw, &c) != nil {
			t.Fatal(err)
		}
		err = st.commitPrepared(c.Old, c.Next, identityFixture(), c.Token, changeDigest(raw), time.Unix(1000000, 0), func(point string) {
			if point == stage {
				os.Exit(77)
			}
		})
		t.Fatal("missed checkpoint", err)
	}
	for _, stage := range []string{"archive", "ownership", "rename", "return"} {
		t.Run(stage, func(t *testing.T) {
			s, _, uid := changeStore(t)
			now := time.Unix(1000000, 0)
			o := identityFixture()
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			d := demo(now)
			p := Profile{Schema: 1, Base: contract.BaseNetwork{Schema: 1, ID: d.BaseID, Name: d.Name, Engine: "openclash", ExitID: d.ExitID, ExitIPv4: d.ExitIPv4, LAN: d.LAN},
				Binding:     contract.LocalBinding{Schema: 1, BaseID: d.BaseID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, SSHRouter: "old", PublisherKey: pub},
				Preferences: Preferences{Mode: "auto", Revision: 7, NetworkPolicy: true, Takeover: strings.Repeat("7", 64)}}
			if e := s.CreateAdmin(p, uid, o, now); e != nil {
				t.Fatal(e)
			}
			q := p
			q.Binding.SSHRouter = "new"
			q.Base.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, RouterPin: strings.Repeat("a", 64), ObservedAt: now.Unix(), Complete: true}
			q.Base.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", CIDR: d.LAN[0], Role: "lan", Source: "dhcp", MAC: "02:00:00:00:50:01"}}
			a, b := changeAttestation(t, p, 4), changeAttestation(t, q, 5)
			old := Ownership{BindingFingerprint: rt.BindingFingerprint(a), ExitID: p.Base.ExitID, PreferenceRevision: 6, Phase: "manual-hold", SelectionNonce: strings.Repeat("b", 64)}
			if e := s.WriteOwnership(uid, old); e != nil {
				t.Fatal(e)
			}

			digest, e := s.StageIdentity(uid, o, p, q, a.PolicyEpoch, now)
			if e != nil {
				t.Fatal(e)
			}
			pin, e := s.PrepareIdentityCommit(a, b, o, digest, now)
			if e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestIdentityCommitCrash$")
			cmd.Env = append(os.Environ(), "ROAMFIN_TEST_CRASH_STEP="+stage, "ROAMFIN_TEST_FIXTURE="+s.Dir)
			output, e := cmd.CombinedOutput()
			if e == nil || cmd.ProcessState.ExitCode() != 77 {
				t.Fatalf("injection failed: %s %v", output, e)
			}
			want := "prior"
			authority := a
			expected := p
			if stage == "rename" || stage == "return" {
				want = "next"
				authority = b
				expected = q
				expected.Preferences.Takeover = ""
			}
			r, e := s.ReadOwnership(uid)
			if e != nil || (r == old) != (stage == "archive") {
				t.Fatal("wrong partial write", r, e)
			}
			if _, e = s.RecoverIdentityCommit(a, b, digest, strings.Repeat("0", 64)); e == nil {
				t.Fatal("unverified receipt")
			}
			for range 2 {
				state, e := s.RecoverIdentityCommit(a, b, digest, pin)
				if e != nil || state != want {
					t.Fatal(state, e)
				}
				got, e := s.Load(uid, o, now)
				if e != nil || profileDigest(got) != profileDigest(expected) {
					t.Fatal("wrong profile", e)
				}
				fp, _ := rt.ProfileFingerprint(got.Base, got.Binding)
				r, e = s.ReadOwnership(uid)
				if e != nil || fp != rt.BindingFingerprint(authority) || r.BindingFingerprint != fp || want == "prior" && r != old || want == "next" && (r.Phase != "manual-hold" || r.PolicyEpoch != b.PolicyEpoch || r.SelectionNonce != "") {
					t.Fatal("wrong recovery", r, e)
				}
			}
			r.ExitID = "nUnrelated"
			if e = s.WriteOwnership(uid, r); e != nil {
				t.Fatal(e)
			}
			if _, e = s.RecoverIdentityCommit(a, b, digest, pin); e == nil {
				t.Fatal("overwrote unrelated ownership")
			}
		})
	}
}

func TestTeamTransportMigrationPreservesExactAuthorityAndMode(t *testing.T) {
	s, home, uid := changeStore(t)
	now := time.Unix(1000000, 0)
	o := identityFixture()
	o.StableID, o.ControlBound = "observed-control-scoped", true
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	d := demo(now)
	p := Profile{Schema: 1, Base: contract.BaseNetwork{Schema: 1, ID: d.BaseID, Name: d.Name, Engine: "openclash", ExitID: d.ExitID, ExitIPv4: d.ExitIPv4, LAN: d.LAN, RuleEndpoint: "https://100.101.102.1:18443/v1/rules", Identity: &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: now.Unix(), Complete: true, RouterPin: strings.Repeat("a", 64)}, Samples: []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01", CIDR: "192.168.50.0/24", Role: "lan", Source: "dhcp"}}}, Binding: contract.LocalBinding{Schema: 1, BaseID: d.BaseID, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: Preferences{Mode: "full", Revision: 6, NetworkPolicy: true}}
	if e := s.CreateAdmin(p, uid, o, now); e != nil {
		t.Fatal(e)
	}
	q, e := TeamTransportMigration(p, o, "http://100.101.102.1:18443/v1/rules", "http://100.101.102.1:18444/v1/profile", now)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []func(*Profile){
		func(x *Profile) { x.Base.LAN = []string{"192.168.51.0/24"} },
		func(x *Profile) { x.Base.ExitID = "nDifferent" },
		func(x *Profile) { x.Binding.PublisherKey = make([]byte, 32) },
		func(x *Profile) { x.Binding.TailnetID = "different" },
		func(x *Profile) { x.Preferences.Mode = "auto" },
		func(x *Profile) { x.Base.RuleEndpoint = "http://100.101.102.1:18445/v1/rules" },
	} {
		v := q
		bad(&v)
		if _, e = s.StageIdentity(uid, o, p, v, 4, now); e == nil {
			t.Fatal("migration changed authority or network")
		}
	}
	a, b := changeAttestation(t, p, 4), changeAttestation(t, q, 5)
	record := Ownership{PolicyEpoch: 4, BindingFingerprint: rt.BindingFingerprint(a), ExitID: p.Base.ExitID, PreferenceRevision: 6, Phase: "owned"}
	if e = s.WriteOwnership(uid, record); e != nil {
		t.Fatal(e)
	}
	token, e := s.StageIdentity(uid, o, p, q, 4, now)
	if e != nil {
		t.Fatal(e)
	}
	wrong := o
	wrong.StableID = "unrelated"
	if e = VerifyIdentityChange(home, a, b, wrong, token, now); e == nil {
		t.Fatal("unrelated control authority accepted")
	}
	if e = VerifyIdentityChange(home, a, b, o, token, now); e != nil {
		t.Fatal(e)
	}
	if e = s.CommitIdentityChange(a, b, o, token, now); e != nil {
		t.Fatal(e)
	}
	got, e := s.Load(uid, o, now)
	if e != nil || profileDigest(got) != profileDigest(q) {
		t.Fatal("commit mismatch", e)
	}
	rec, e := s.ReadOwnership(uid)
	if e != nil || rec.Phase != "owned" || rec.PolicyEpoch != 5 || rec.BindingFingerprint != rt.BindingFingerprint(b) {
		t.Fatal("ownership reset", rec, e)
	}
	back := a
	back.PolicyEpoch = 6
	if e = s.CommitIdentityChange(b, back, o, "rollback", now); e != nil {
		t.Fatal("rollback", e)
	}
	got, e = s.Load(uid, o, now)
	if e != nil || profileDigest(got) != profileDigest(p) {
		t.Fatal("rollback mismatch", e)
	}
}
