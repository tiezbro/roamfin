package main

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func TestSavedGatewayProposalRejectsReplayAndExpiryBeforeSSH(t *testing.T) {
	now := time.Unix(1000000, 0)
	cfg := gs.Config{Schema: 1, Base: "00000000000000000000000000000001", Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	plan, err := gs.NewInstallPlan("systemd", "amd64", strings.Repeat("a", 64), strings.Repeat("b", 64), cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	p := gateway.RemoteProposal{Schema: 1, Host: gateway.PinnedHost{Address: "192.0.2.2", Port: 22, Fingerprint: strings.Repeat("c", 64)}, Stage: strings.Repeat("d", 32), Plan: plan}
	path := filepath.Join(t.TempDir(), "proposal.json")
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeProposal(path, raw); err != nil {
		t.Fatal(err)
	}
	if err = writeProposal(path, []byte("replacement")); err == nil {
		t.Fatal("replaced an existing proposal")
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p.Stage = strings.Repeat("e", 32)
	other, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		digest string
		at     time.Time
		want   string
	}{
		{other, now, "proposal digest changed"},
		{digest, now.Add(-time.Second), "proposal expired"},
		{digest, time.Unix(plan.Expires, 0), "proposal expired"},
	} {
		// An invalid relative identity also prevents any SSH subprocess if
		// the earlier local approval checks regress.
		args := []string{"--proposal", path, "--digest", tc.digest, "--identity", "invalid-relative-path"}
		if err := (modeObservations{}).remoteCommand("gateway-apply", args, io.Discard, tc.at, contract.BaseNetwork{}); err == nil || err.Error() != tc.want {
			t.Fatalf("expected %q before opening transport, got %v", tc.want, err)
		}
	}
}

func TestTransportProposalOnlyExistingPinnedRules(t *testing.T) {
	b := contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Fixture", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1:18443/v1/rules", Engine: "openclash", LAN: []string{"192.168.50.0/24"}, Identity: &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: 1000, RouterPin: strings.Repeat("a", 64), Complete: true}}
	c := gs.Config{Schema: 1, Base: b.ID, Endpoint: "http://100.101.102.1:18443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	if !gatewayTransportScope(b, c) {
		t.Fatal("exact rules migration rejected")
	}
	for _, change := range []func(*gs.Config){
		func(c *gs.Config) { c.Endpoint = "http://100.101.102.2:18443/v1/rules" },
		func(c *gs.Config) { c.Endpoint = "http://100.101.102.1:18444/v1/rules" },
		func(c *gs.Config) { c.ProfileEndpoint = "http://100.101.102.1:18444/v1/profile" },
		func(c *gs.Config) { c.Base = strings.Repeat("b", 32) },
	} {
		q := c
		change(&q)
		if gatewayTransportScope(b, q) {
			t.Fatal("proposal expands existing gateway")
		}
	}
	b.Identity.RouterPin = ""
	if gatewayTransportScope(b, c) {
		t.Fatal("migration requires known host pin")
	}
}
