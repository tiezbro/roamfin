//go:build darwin

package installplan

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

func artifactsFixture(t *testing.T) (Plan, string) {
	t.Helper()
	bundle := t.TempDir()
	for _, name := range []string{"worker", "msroute", "agent-v2", "postinstall", "worker.plist"} {
		if e := os.WriteFile(filepath.Join(bundle, name), []byte("fixture "+name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	var a Artifacts
	a.Build = "fixture"
	for n, d := range map[string]*string{"worker": &a.WorkerSHA256, "msroute": &a.RouteSHA256, "agent-v2": &a.AgentSHA256, "postinstall": &a.PostinstallSHA256, "worker.plist": &a.PlistSHA256} {
		var e error
		*d, e = HashFile(filepath.Join(bundle, n))
		if e != nil {
			t.Fatal(e)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b := contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Example", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "openclash", LAN: []string{}}
	p := config.Profile{Schema: 1, Base: b, Binding: contract.LocalBinding{Schema: 1, BaseID: b.ID, UID: 503, DeviceID: "nExampleLocal", TailnetID: "example", Role: contract.Administrator, PublisherKey: pub}, Preferences: config.Preferences{Mode: "direct", Revision: 1}}
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "example", Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	plan, e := Build(p, o, 503, 1, a, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return plan, bundle
}
func TestStageRejectsCandidateSubstitution(t *testing.T) {
	p, bundle := artifactsFixture(t)
	stage := t.TempDir()
	_ = os.Chmod(stage, 0700)
	if e := Stage(p, bundle, stage); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(stage, "checksums")); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(bundle, "postinstall"), []byte("changed"), 0700); e != nil {
		t.Fatal(e)
	}
	stage = t.TempDir()
	_ = os.Chmod(stage, 0700)
	if e := Stage(p, bundle, stage); e == nil {
		t.Fatal("changed script accepted")
	}
}
func TestPackageBuildAndExpansionOnly(t *testing.T) {
	p, bundle := artifactsFixture(t)
	output := filepath.Join(t.TempDir(), "candidate.pkg")
	sha, e := Package(p, bundle, output, "0.2.0")
	if e != nil || len(sha) != 64 {
		t.Fatal(e)
	}
	if _, e := Package(p, bundle, output, "0.2.0"); e == nil {
		t.Fatal("package overwritten")
	}
	dest := filepath.Join(t.TempDir(), "expanded")
	if result, e := exec.Command("/usr/sbin/pkgutil", "--expand-full", output, dest).CombinedOutput(); e != nil {
		t.Fatal(string(result), e)
	}
	// This deliberately does not invoke installer or execute the scripts.
	seen := map[string]bool{}
	if e := filepath.Walk(dest, func(path string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if !info.IsDir() {
			seen[info.Name()] = true
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"postinstall", "attestation.json", "checksums", "worker", "msroute", "agent-v2"} {
		if !seen[name] {
			t.Fatal("missing package script resource", name)
		}
	}
}

func TestUninstallPackageBuildOnly(t *testing.T) {
	p, bundle := artifactsFixture(t)
	if e := os.WriteFile(filepath.Join(bundle, "uninstall"), []byte("#!/bin/bash\nexit 0\n"), 0700); e != nil {
		t.Fatal(e)
	}
	output := filepath.Join(t.TempDir(), "remove.pkg")
	sha, e := UninstallPackage(Removal{UID: p.Attestation.UID, Artifacts: p.Artifacts}, bundle, output, "0.2.0")
	if e != nil || len(sha) != 64 {
		t.Fatal(sha, e)
	}
	if _, e = UninstallPackage(Removal{UID: p.Attestation.UID, Artifacts: p.Artifacts}, bundle, output, "0.2.0"); e == nil {
		t.Fatal("removal package overwritten")
	}
}

func TestIdentityUpgradeBindsChecksumAndShipsNoProfile(t *testing.T) {
	p, bundle := artifactsFixture(t)
	p.Attestation.PolicyEpoch = 2
	a := p.Artifacts
	old := GenericBaseline{Epoch: 1, Fingerprint: a.WorkerSHA256, WorkerSHA256: a.WorkerSHA256, RouteSHA256: a.RouteSHA256, AgentSHA256: a.AgentSHA256, PlistSHA256: a.PlistSHA256, IdentityDigest: a.PlistSHA256}
	candidate, e := Upgrade(p, old)
	if e != nil {
		t.Fatal(e)
	}
	stage := t.TempDir()
	if e = os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	if e = Stage(candidate, bundle, stage); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(stage, "identity-change")
	got, e := os.ReadFile(path)
	if e != nil || string(got) != old.IdentityDigest {
		t.Fatal("incorrect change marker", e)
	}
	digest, e := HashFile(path)
	if e != nil {
		t.Fatal(e)
	}
	checksums, e := os.ReadFile(filepath.Join(stage, "checksums"))
	if e != nil || !strings.Contains(string(checksums), digest+"  identity-change\n") || strings.Contains(string(checksums), "profile-v1") {
		t.Fatal("unbound identity or leaked profile", e)
	}
	old.IdentityDigest = "rollback"
	if _, e = Upgrade(p, old); e == nil {
		t.Fatal("rollback may only be requested with a root archive")
	}
}
