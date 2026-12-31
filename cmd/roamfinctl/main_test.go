package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/deploy"
	"github.com/tiezbro/roamfin/internal/identity"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
	if e := run([]string{"inspect"}, &b, probe, now); e != nil || !bytes.Contains(b.Bytes(), []byte(`"profileMode":"split"`)) {
		t.Fatal(e)
	}
}
