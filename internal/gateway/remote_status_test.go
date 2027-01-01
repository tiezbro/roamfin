package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func TestRemoteStatusRequiresExactReceipt(t *testing.T) {
	now := time.Unix(1000000, 0)
	cfg := gs.Config{Schema: 1, Base: "00000000000000000000000000000001", Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	plan, err := gs.NewInstallPlan("procd", "arm64", strings.Repeat("a", 64), strings.Repeat("b", 64), cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	p := RemoteProposal{1, PinnedHost{"192.0.2.2", 22, strings.Repeat("c", 64)}, strings.Repeat("d", 32), plan}
	digest, _ := p.Digest()
	planDigest, _ := plan.Digest()
	health := `{"revision":1,"source":"openclash","publisherPublicKey":"` + strings.Repeat("e", 64) + `"}`
	for _, tc := range []struct {
		status, health string
		ok             bool
	}{
		{"committed", health, true},
		{"committed", "", false},
		{"committed", strings.Replace(health, "openclash", "cidr-file", 1), false},
		{"committed", strings.Replace(health, ":1,", ":0,", 1), false},
		{"committed", strings.Replace(health, strings.Repeat("e", 64), "bad", 1), false},
		{"rolled-back", health, false},
		{"rolled-back", "", true},
		{"pending-recovery-or-install", "", true},
		{"guard-not-acknowledged", "", true},
	} {
		raw := `{"status":"` + tc.status + `","taskId":"` + plan.Task + `"`
		if tc.health != "" {
			raw += `,"health":` + tc.health
		}
		raw += "}"
		run := func(_ context.Context, command string, _ []byte, _ time.Duration) ([]byte, error) {
			if !strings.HasSuffix(command, " gateway-status --digest "+planDigest) || strings.Contains(command, "gateway-apply") {
				t.Fatal("status must inspect only the saved transaction")
			}
			return []byte(raw), nil
		}
		got, err := RemoteStatus(context.Background(), p, digest, run)
		if (err == nil) != tc.ok || (tc.ok && string(got) != raw) {
			t.Errorf("status %s health %q: %v", tc.status, tc.health, err)
		}
	}
}
