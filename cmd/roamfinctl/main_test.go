package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/deploy"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func run(args []string, out io.Writer, probe identityProbe, now time.Time) error {
	return (modeObservations{
		worker:   func(time.Time) (rt.WorkerStatus, error) { return rt.WorkerStatus{}, os.ErrNotExist },
		physical: func() (physicalObservation, error) { return physicalObservation{}, os.ErrNotExist },
	}).run(args, out, probe, now)
}

func TestInspect(t *testing.T) {
	var b bytes.Buffer
	probe := func() (localUser, identity.Observation, error) {
		return localUser{UID: 503, Home: "/Users/roamfin-example"}, identity.Observation{Online: true, DeviceID: "nExampleLocal", TailnetID: "test", IPv4: netip.MustParseAddr("100.101.102.10")}, nil
	}
	if e := run([]string{"inspect"}, &b, probe, time.Now()); e != nil {
		t.Fatal(e)
	}
	var got inspector
	if e := json.Unmarshal(b.Bytes(), &got); e != nil || got.UID != 503 || got.Identity != "observed" || bytes.Contains(b.Bytes(), []byte("/Users/")) {
		t.Fatal("unsafe or missing result", e)
	}
	b.Reset()
	unavailable := func() (localUser, identity.Observation, error) {
		return localUser{UID: 503}, identity.Observation{}, errors.New("secret diagnostic")
	}
	if e := run([]string{"inspect"}, &b, unavailable, time.Now()); e != nil || bytes.Contains(b.Bytes(), []byte("secret")) || !bytes.Contains(b.Bytes(), []byte("unavailable")) {
		t.Fatal("unexpected diagnostic", e)
	}
}
func TestVerify(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	base := "00000000000000000000000000000001"
	p := contract.TeamProfile{Schema: 1, BaseID: base, Name: "Example", Role: contract.SharedExit, Revision: 1, Issued: now.Unix() - 1, Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{}}
	raw, e := contract.SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "fixture")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"verify", "--kind", "team", "--file", path, "--publisher", hex.EncodeToString(pub), "--base", base}
	var b bytes.Buffer
	if e = run(args, &b, nil, now); e != nil || !bytes.Contains(b.Bytes(), []byte("signature-verified")) {
		t.Fatal(e)
	}
	b.Reset()
	if e = run(append(args, "--after", "1"), &b, nil, now); e == nil {
		t.Fatal("replay accepted")
	}
	if e = run([]string{"apply"}, &b, nil, now); e == nil {
		t.Fatal("unimplemented mutation exposed")
	}
}

func TestPlanReadOnly(t *testing.T) {
	u := localUser{UID: 503}
	o := identity.Observation{Online: true, DeviceID: "nExampleLocal", TailnetID: "sample"}
	probe := func() (localUser, identity.Observation, error) { return u, o, nil }
	inv := deploy.Inventory{Local: deploy.Target{Scope: deploy.Local, Identity: fingerprint(u, o)}, Components: map[deploy.Component]deploy.State{deploy.LocalWorker: deploy.Missing, deploy.LocalAgent: deploy.Ready}}
	raw, _ := json.Marshal(inv)
	path := filepath.Join(t.TempDir(), "inventory")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"plan", "--role", "team-member", "--base", "00000000000000000000000000000001", "--inventory", path}
	var out bytes.Buffer
	if e := run(args, &out, probe, time.Now()); e != nil || !bytes.Contains(out.Bytes(), []byte("proposal-only")) {
		t.Fatal(e)
	}
	// Local identity is re-observed before planning, not taken from the inventory.
	o.DeviceID = "nDifferent"
	if e := run(args, &out, probe, time.Now()); e == nil {
		t.Fatal("stale inventory accepted")
	}
}

func TestJoinCommandRequiresExactDocumentAndSavesInPrivateStore(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	now := time.Unix(1000000, 0)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	base := "00000000000000000000000000000001"
	p := contract.TeamProfile{Schema: 1, BaseID: base, Name: "Example", Role: contract.SharedExit, Revision: 1, Issued: now.Unix() - 1, Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{}}
	raw, _ := contract.SignTeam(p, key, now)
	file := filepath.Join(t.TempDir(), "signed")
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"verify", "--kind", "team", "--file", file, "--publisher", hex.EncodeToString(pub), "--base", base}
	var b bytes.Buffer
	probe := func() (localUser, identity.Observation, error) {
		return localUser{UID: os.Getuid(), Home: home}, identity.Observation{Online: true, DeviceID: "nExampleLocal", TailnetID: "sample", IPv4: netip.MustParseAddr("100.101.102.10")}, nil
	}
	if e := run(args, &b, probe, now); e != nil {
		t.Fatal(e)
	}
	var v verification
	if e := json.Unmarshal(b.Bytes(), &v); e != nil || v.Name != "Example" || v.DocumentDigest == "" {
		t.Fatal(v, e)
	}
	args[0] = "join"
	if e := run(append(args, "--digest", "bad"), &b, probe, now); e == nil {
		t.Fatal("changed digest accepted")
	}
	if _, e := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(e) {
		t.Fatal("verification wrote state")
	}
	b.Reset()
	if e := run(append(args, "--digest", v.DocumentDigest), &b, probe, now); e != nil || !bytes.Contains(b.Bytes(), []byte("profile-saved-not-authorized")) {
		t.Fatal(e)
	}
	b.Reset()
	if e := run([]string{"inspect"}, &b, probe, now); e != nil || !bytes.Contains(b.Bytes(), []byte("profile-saved")) {
		t.Fatal("saved profile not visible", e)
	}
	if e := run(append(args, "--digest", v.DocumentDigest), &b, probe, now); e == nil {
		t.Fatal("replay accepted")
	}
}

func TestAdminInitializationAndPreferenceRevision(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	u := localUser{UID: os.Getuid(), Home: home}
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "example", Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	probe := func() (localUser, identity.Observation, error) { return u, o, nil }
	var b bytes.Buffer
	now := time.Now()
	args := []string{"init-admin", "--base", "00000000000000000000000000000001", "--name", "Example", "--publisher", hex.EncodeToString(pub), "--exit-id", "nExampleGateway", "--exit-ip", "100.101.102.1", "--endpoint", "https://100.101.102.1/v1/rules", "--ssh-router", "studio-router"}
	if e := run(args, &b, probe, now); e != nil {
		t.Fatal(e)
	}
	if e := run(args, &b, probe, now); e == nil {
		t.Fatal("existing profile overwritten")
	}
	if e := run([]string{"mode", "--mode", "split", "--expected-revision", "1", "--fallback=false"}, &b, probe, now); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"mode", "--mode", "direct", "--expected-revision", "1"}, &b, probe, now); e == nil {
		t.Fatal("stale preference revision accepted")
	}
	b.Reset()
	if e := run([]string{"inspect"}, &b, probe, now); e != nil || !bytes.Contains(b.Bytes(), []byte(`"profileMode":"auto"`)) {
		t.Fatal(e)
	}
}

func TestModeAndInspectEntryPoints(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("requires ordinary login")
	}
	u := localUser{UID: os.Getuid(), Home: t.TempDir()}
	uid := uint32(u.UID)
	now := time.Now()
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "fixture", Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	probe := func() (localUser, identity.Observation, error) { return u, o, nil }
	pub, key, _ := ed25519.GenerateKey(nil)
	path := physicalObservation{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}
	worker := rt.WorkerStatus{Build: "fixture", Epoch: 1, Generation: 3, ModePolicy: true, RoutesCleared: true, State: "profile-or-lease-unavailable", ObservedAt: now}
	ops := modeObservations{func(time.Time) (rt.WorkerStatus, error) { return worker, nil }, func() (physicalObservation, error) { return path, nil }}
	var b bytes.Buffer
	invoke := func(args ...string) error { b.Reset(); return ops.run(args, &b, probe, now) }
	if e := invoke("init-admin", "--base", "00000000000000000000000000000001", "--name", "Example", "--publisher", hex.EncodeToString(pub), "--exit-id", "nExampleGateway", "--exit-ip", "100.101.102.1", "--gateway", path.Gateway, "--mac", path.MAC, "--lan", "192.168.50.0/24"); e != nil {
		t.Fatal(e)
	}
	store, e := config.UserStore(u.Home, uid, false)
	if e != nil {
		t.Fatal(e)
	}
	get := func() config.Profile {
		p, e := store.Load(uid, o, now)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := get()
	if p.Preferences.Mode != "auto" || !p.Preferences.NetworkPolicy {
		t.Fatal(p.Preferences)
	}
	worker.BindingFingerprint, _ = rt.ProfileFingerprint(p.Base, p.Binding)
	a := config.AgentStatus{Protocol: 1, Build: worker.Build, BindingFingerprint: worker.BindingFingerprint, ObservedAt: now, State: "wait", Location: "base", PhysicalGateway: path.Gateway, PhysicalMAC: path.MAC, PhysicalInterface: "en0", PhysicalSource: "192.168.50.9", PID: os.Getpid(), Generation: 3, Epoch: 1, Revision: 1}
	publish := func() {
		if e := store.PublishAgentStatus(uid, a); e != nil {
			t.Fatal(e)
		}
	}
	publish()
	if e := invoke("inspect"); e != nil || !bytes.Contains(b.Bytes(), []byte(`"trustedRouter":"192.168.50.2"`)) {
		t.Fatal(e, b.String())
	}
	if invoke("mode", "--mode", "full", "--fallback=true", "--expected-revision", "1") == nil {
		t.Fatal("accepted fallback")
	}
	direct := func(rev string) error {
		return invoke("mode", "--mode", "direct", "--gateway", a.PhysicalGateway, "--mac", a.PhysicalMAC, "--expected-revision", rev)
	}
	if e := direct("1"); e != nil || get().Preferences.Mode != "auto" {
		t.Fatal("Base direct", e)
	}
	a.Location = "conflict"
	a.Revision = 2
	a.PhysicalMAC = "02:00:00:00:50:02"
	publish()
	if direct("2") == nil {
		t.Fatal("physical mismatch")
	}
	if e := invoke("inspect"); e != nil || bytes.Contains(b.Bytes(), []byte("trustedRouter")) {
		t.Fatal("overlapping router exposed")
	}
	path.MAC = a.PhysicalMAC
	if e := direct("2"); e != nil || get().Preferences.DirectNetwork != rt.NetworkKey(path.Gateway, path.MAC) {
		t.Fatal("external direct", e)
	}
	if e := invoke("mode", "--mode", "split", "--resume", "--expected-revision", "3"); e != nil || get().Preferences.ResumeRevision != 4 || get().Preferences.DirectNetwork != "" {
		t.Fatal("explicit resume", e)
	}
	rule := contract.RuleSnapshot{Schema: 1, BaseID: p.Base.ID, Revision: 7, Source: "cidr-file", Issued: now.Unix() - 1, Expires: now.Unix() + 60,
		Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.64/26"}}
	rule.Digest = rule.ContentDigest()
	raw, err := contract.SignRules(rule, key, now)
	if err != nil {
		t.Fatal(err)
	}
	cache := contract.Cache{Dir: store.Dir, BaseID: p.Base.ID, Publisher: pub}
	if _, err = cache.Accept(raw, now); err != nil {
		t.Fatal(err)
	}
	worker.ActiveDigest, worker.ActiveRevision, worker.RoutesCleared = rule.Digest, rule.Revision, false
	a.Revision, a.State, a.Owned = 4, "split lease published", true
	publish()
	for _, tc := range []struct {
		state    string
		coverage *rt.RouteCoverage
		want     bool
	}{
		{"route-active", nil, false},
		{"route-active", &rt.RouteCoverage{Managed: 1, Covered: 2}, true},
		{"route-active", &rt.RouteCoverage{Covered: 1}, false},
		{"route-active", &rt.RouteCoverage{Covered: 1, Conflicts: 1}, false},
		{"route-partial", &rt.RouteCoverage{Managed: 1, Covered: 1, Conflicts: 1}, false},
	} {
		worker.State, worker.Coverage = tc.state, tc.coverage
		if err := invoke("inspect", "--include-rules"); err != nil {
			t.Fatal(err)
		}
		var got inspector
		if err := json.Unmarshal(b.Bytes(), &got); err != nil || got.RulesApplied != tc.want || len(got.DirectPrefixes) != 2 ||
			got.DirectPrefixes[0] != "1.1.1.0/26" || got.DirectPrefixes[1] != "1.1.1.128/25" {
			t.Fatal(tc, err, b.String())
		}
		if !tc.want && got.RuntimeState == "route-active" {
			t.Fatal("unconfirmed coverage marked active", b.String())
		}
		if tc.coverage != nil && tc.coverage.Conflicts > 0 && (got.RuntimeState != "route-partial" || got.Coverage == nil || *got.Coverage != *tc.coverage) {
			t.Fatal(b.String())
		}
	}
	worker.State = "route-active"
	worker.Coverage = &rt.RouteCoverage{Covered: 2}
	worker.ActiveDigest = "other"
	if err := invoke("inspect"); err != nil || bytes.Contains(b.Bytes(), []byte("rulesApplied")) || bytes.Contains(b.Bytes(), []byte("directPrefixes")) {
		t.Fatal(err, b.String())
	}

}
