package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func TestPinnedHostSelection(t *testing.T) {
	key := []byte("generated-public-key")
	h := sha256.Sum256(key)
	host := PinnedHost{"192.0.2.2", 22, hex.EncodeToString(h[:])}
	scan := []byte("different ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("other")) + "\n" + host.Address + " ssh-ed25519 " + base64.StdEncoding.EncodeToString(key) + "\n")
	known, e := PinnedKnownHost(scan, host)
	if e != nil || !bytes.HasPrefix(known, []byte("roamfin-gateway ssh-ed25519 ")) {
		t.Fatal(string(known), e)
	}
	host.Fingerprint = strings.Repeat("0", 64)
	if _, e = PinnedKnownHost(scan, host); e == nil {
		t.Fatal("untrusted scanned key")
	}
	host.Address = "bad;command"
	if host.Validate() == nil {
		t.Fatal("injection")
	}
}
func TestRemoteStageAndApprovedApply(t *testing.T) {
	now := time.Now()
	host := PinnedHost{"192.0.2.2", 22, strings.Repeat("a", 64)}
	cfg := gs.Config{Schema: 1, Base: "00000000000000000000000000000001", Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	artifact := bytes.Repeat([]byte("fixture"), 30)
	sha := digestOf(artifact)
	plan, e := gs.NewInstallPlan("systemd", "amd64", strings.Repeat("c", 64), sha, cfg, now)
	if e != nil {
		t.Fatal(e)
	}
	planRaw, _ := json.Marshal(plan)
	var commands []string
	fake := func(_ context.Context, s string, in []byte, _ time.Duration) ([]byte, error) {
		commands = append(commands, s)
		if strings.Contains(s, "gateway-plan --config") {
			return planRaw, nil
		}
		if strings.Contains(s, "gateway-apply --plan") {
			return []byte(`{"revision":1,"source":"openclash","publisherPublicKey":"` + strings.Repeat("b", 64) + `"}`), nil
		}
		return nil, nil
	}
	p, e := PrepareRemote(context.Background(), host, artifact, sha, cfg, fake)
	if e != nil || len(commands) != 5 {
		t.Fatal(p, e, commands)
	}
	if strings.Contains(strings.Join(commands, "\n"), "gateway-apply") {
		t.Fatal("preparation performed mutation")
	}
	d, _ := p.Digest()
	n := len(commands)
	if _, e = ApplyRemote(context.Background(), p, "wrong", now, fake); e == nil || len(commands) != n {
		t.Fatal("unapproved apply")
	}
	if _, e = ApplyRemote(context.Background(), p, d, now.Add(time.Hour), fake); e == nil || len(commands) != n {
		t.Fatal("expired apply")
	}
	if _, e = ApplyRemote(context.Background(), p, d, now, fake); e != nil || len(commands) != n+1 {
		t.Fatal(e)
	}
	fail := func(context.Context, string, []byte, time.Duration) ([]byte, error) {
		return nil, errors.New("interrupted")
	}
	if _, e = ApplyRemote(context.Background(), p, d, now, fail); e == nil {
		t.Fatal("interrupted apply success")
	}
}

func TestRemoteAccountRequiresSeparateConfirmation(t *testing.T) {
	host := PinnedHost{"192.0.2.3", 22, strings.Repeat("a", 64)}
	artifact := bytes.Repeat([]byte("fixture"), 20)
	var calls []string
	run := func(_ context.Context, s string, _ []byte, _ time.Duration) ([]byte, error) {
		calls = append(calls, s)
		if strings.Contains(s, "gateway-account --create-roamfin") {
			return []byte(`{"status":"dedicated-account-verified"}`), nil
		}
		return nil, nil
	}
	if _, e := ProvisionRemoteAccount(context.Background(), host, artifact, digestOf(artifact), false, run); e == nil || len(calls) != 0 {
		t.Fatal("account mutation unconfirmed")
	}
	if _, e := ProvisionRemoteAccount(context.Background(), host, artifact, digestOf(artifact), true, run); e != nil || len(calls) != 4 {
		t.Fatal(e, calls)
	}
	if strings.Contains(strings.Join(calls, "\n"), "gateway-apply") {
		t.Fatal("account creation started installation")
	}
}
