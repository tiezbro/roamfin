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
