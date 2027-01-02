package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

const demoBase = "00000000000000000000000000000001"

func fixture(now time.Time) TeamProfile {
	return TeamProfile{Schema: Schema, BaseID: demoBase, Name: "Example Studio", Role: SharedExit, Revision: 1,
		Issued: now.Unix() - 10, Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1",
		RuleEndpoint: "https://100.101.102.1:8443/v1/rules", LAN: []string{}}
}
func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return p, k
}
func TestTeamSignatureAndIdentity(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	other, _ := keys(t)
	p := fixture(now)
	wire, e := SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	got, e := VerifyTeam(wire, pub, demoBase, 0, now)
	if e != nil || got.Name != p.Name {
		t.Fatal(got, e)
	}
	for name, fn := range map[string]func() error{
		"unpinned":        func() error { _, e := VerifyTeam(wire, nil, demoBase, 0, now); return e },
		"wrong publisher": func() error { _, e := VerifyTeam(wire, other, demoBase, 0, now); return e },
		"wrong base":      func() error { _, e := VerifyTeam(wire, pub, "another", 0, now); return e },
		"replay":          func() error { _, e := VerifyTeam(wire, pub, demoBase, 1, now); return e },
		"expired":         func() error { _, e := VerifyTeam(wire, pub, demoBase, 0, now.Add(time.Minute)); return e },
		"tampered": func() error {
			_, e := VerifyTeam(bytes.Replace(wire, []byte("Example Studio"), []byte("Another Studio"), 1), pub, demoBase, 0, now)
			return e
		},
		"duplicate": func() error {
			_, e := VerifyTeam(append([]byte(`{"kind":"team",`), wire[1:]...), pub, demoBase, 0, now)
			return e
		},
		"outside canonical": func() error { _, e := VerifyTeam(append(wire, '\n'), pub, demoBase, 0, now); return e },
	} {
		t.Run(name, func(t *testing.T) {
			if fn() == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	p.LAN = []string{"192.168.50.0/24"}
	if _, e := SignTeam(p, key, now); e == nil {
		t.Fatal("shared exit authorized private subnet")
	}
	p.Role = TeamMember
	if _, e := SignTeam(p, key, now); e != nil {
		t.Fatal(e)
	}
	p.Role = Administrator
	if _, e := SignTeam(p, key, now); e == nil {
		t.Fatal("share administrator")
	}
}
func TestEndpoints(t *testing.T) {
	for _, raw := range []string{"http://100.101.102.1/v1/rules", "https://127.0.0.1/v1/rules", "https://example.invalid/v1/rules", "https://192.168.50.2/v1/rules", "https://100.100.100.100/v1/rules", "https://100.101.102.1/v1/rules?x=y", "https://100.101.102.1:0/v1/rules", "https://100.101.102.1:65536/v1/rules", "https://100.101.102.1/v1/other", "https://u:p@100.101.102.1/v1/rules"} {
		if ValidateRuleEndpoint(raw) == nil {
			t.Errorf("bad endpoint accepted: %s", raw)
		}
	}
	if e := ValidateRuleEndpoint("https://100.101.102.1:8443/v1/rules"); e != nil {
		t.Fatal(e)
	}
}
func TestBinding(t *testing.T) {
	pub, _ := keys(t)
	b := LocalBinding{Schema: Schema, BaseID: demoBase, UID: 502, DeviceID: "device-a", TailnetID: "tailnet-a", Role: TeamMember, PublisherKey: pub}
	if e := b.Validate(502, "device-a", "tailnet-a"); e != nil {
		t.Fatal(e)
	}
	if b.Validate(501, "device-a", "tailnet-a") == nil || b.Validate(502, "device-b", "tailnet-a") == nil || b.Validate(502, "device-a", "tailnet-b") == nil {
		t.Fatal("wrong user/device/tailnet accepted")
	}
	b.SSHRouter = "studio-router"
	if b.Validate(502, "device-a", "tailnet-a") == nil {
		t.Fatal("member got SSH reference")
	}
	b.Role = Administrator
	if e := b.Validate(502, "device-a", "tailnet-a"); e != nil {
		t.Fatal(e)
	}
}
func makeRules(now time.Time) RuleSnapshot {
	s := RuleSnapshot{Schema: Schema, BaseID: demoBase, Revision: 9, Issued: now.Unix() - 10, Expires: now.Unix() + 60,
		Source: "cidr-file", Direct: []string{"1.1.1.0/24", "8.8.8.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
	s.Digest = s.ContentDigest()
	return s
}
func TestRules(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	s := makeRules(now)
	wire, e := SignRules(s, key, now)
	if e != nil {
		t.Fatal(e)
	}
	got, e := VerifyRules(wire, pub, demoBase, 8, now)
	if e != nil || got.Revision != 9 {
		t.Fatal(got, e)
	}
	if _, e := VerifyRules(wire, pub, demoBase, 9, now); e == nil {
		t.Fatal("replay accepted")
	}
	if _, e := VerifyRules(wire, pub, demoBase, 8, now.Add(time.Minute)); e == nil {
		t.Fatal("expired accepted")
	}
	if _, e := VerifyTeam(wire, pub, demoBase, 0, now); e == nil {
		t.Fatal("cross-protocol accepted")
	}
	for _, set := range [][]string{nil, {}, {"10.0.0.0/8"}, {"100.64.0.0/10"}, {"1.1.1.1/24"}, {"1.1.1.0/24", "1.1.1.0/25"}, {"8.8.8.0/24", "1.1.1.0/24"}, {"0.0.0.0/0"}} {
		bad := s
		bad.Direct = set
		bad.Digest = bad.ContentDigest()
		if _, e := SignRules(bad, key, now); e == nil {
			t.Fatalf("accepted %#v", set)
		}
	}
	s.Source = "openclash"
	if _, e := SignRules(s, key, now); e == nil {
		t.Fatal("incorrect coverage")
	}
	s = makeRules(now)
	s.Digest = "wrong"
	if _, e := SignRules(s, key, now); e == nil {
		t.Fatal("incorrect digest")
	}
}
func TestCanonicalPayloadRejectsSignedUnknownField(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	original, _ := json.Marshal(fixture(now))
	extended := append(append([]byte(nil), original[:len(original)-1]...), []byte(`,"ssh":"untrusted"}`)...)
	wire, _ := json.Marshal(Signed{Kind: "team", Payload: extended, Signature: ed25519.Sign(key, signingBytes("team", extended))})
	if _, e := VerifyTeam(wire, pub, demoBase, 0, now); e == nil {
		t.Fatal("unknown field accepted despite signature")
	}
}

func TestTeamProfileReadOnlyRoleBoundary(t *testing.T) {
	now := time.Unix(1000000, 0)
	p := fixture(now)
	p.RuleEndpoint = "http://100.101.102.1:18443/v1/rules"
	p.ProfileEndpoint = "http://100.101.102.1:18443/v1/profile"
	if err := p.Validate(now); err != nil {
		t.Fatal(err)
	}
	p.Role = TeamMember
	if err := p.Validate(now); err == nil {
		t.Fatal("private team metadata could be served on shared rule port")
	}
	p.ProfileEndpoint = "http://100.101.102.1:18444/v1/profile"
	if err := p.Validate(now); err != nil {
		t.Fatal(err)
	}
	p.Role = SharedExit
	if err := p.Validate(now); err == nil {
		t.Fatal("shared profile may not use team-only port")
	}
	p.ProfileEndpoint = "http://100.101.102.1:18443/v1/profile"
	p.LAN = []string{"192.168.6.0/24"}
	if err := p.Validate(now); err == nil {
		t.Fatal("shared profile may not include LAN")
	}
}
