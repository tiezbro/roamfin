package contract

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func identityBase() BaseNetwork {
	return BaseNetwork{
		Schema: 1, ID: demoBase, Name: "Example", Engine: "openclash", ExitID: "nExampleGateway",
		ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1:8443/v1/rules",
		LAN:      []string{"192.168.50.0/24", "192.168.51.0/24", "192.168.50.5/32"},
		Identity: &NetworkIdentity{Version: 1, Revision: 4, ObservedAt: 100, Complete: true, RouterPin: strings.Repeat("a", 64), ExitPin: strings.Repeat("b", 64)},
		Samples: []NetworkSample{
			{Gateway: "192.168.50.1", MAC: "02:00:00:00:01:01", CIDR: "192.168.50.0/24", Role: "lan", Source: "dhcp"},
			{Gateway: "192.168.51.2", MAC: "02:00:00:00:01:02", CIDR: "192.168.51.0/24", Role: "lan", Source: "interface"},
		},
	}
}

func TestNetworkIdentityValidation(t *testing.T) {
	if err := identityBase().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*BaseNetwork){
		"historical probe":   func(b *BaseNetwork) { b.Identity.ProbeRouter = b.Samples[0].Gateway; b.Samples[0].Source = "legacy" },
		"unregistered probe": func(b *BaseNetwork) { b.Identity.ProbeRouter = "192.168.50.9" },
		"exit probe":         func(b *BaseNetwork) { b.Identity.ProbeRouter = b.ExitIPv4 },
		"no version":         func(b *BaseNetwork) { b.Identity = nil },
		"unknown version":    func(b *BaseNetwork) { b.Identity.Version++ },
		"no revision":        func(b *BaseNetwork) { b.Identity.Revision = 0 },
		"no time":            func(b *BaseNetwork) { b.Identity.ObservedAt = 0 },
		"malformed pin":      func(b *BaseNetwork) { b.Identity.RouterPin = strings.Repeat("A", 64) },
		"same host":          func(b *BaseNetwork) { b.Identity.ExitPin = b.Identity.RouterPin },
		"no router pin":      func(b *BaseNetwork) { b.Identity.RouterPin, b.Identity.ExitPin = "", "" },
		"out of scope":       func(b *BaseNetwork) { b.LAN = b.LAN[1:] },
		"host only":          func(b *BaseNetwork) { b.LAN, b.Samples = b.LAN[2:], nil },
		"overlap":            func(b *BaseNetwork) { b.LAN = append(b.LAN, "192.168.50.0/23") },
		"wrong role":         func(b *BaseNetwork) { b.Samples[0].Role = "wan" },
		"wrong source":       func(b *BaseNetwork) { b.Samples[0].Source = "upstream" },
		"wrong CIDR":         func(b *BaseNetwork) { b.Samples[0].CIDR = b.LAN[1] },
		"network":            func(b *BaseNetwork) { b.Samples[0].Gateway = "192.168.50.0" },
		"broadcast":          func(b *BaseNetwork) { b.Samples[0].Gateway = "192.168.50.255" },
		"unsorted":           func(b *BaseNetwork) { b.Samples[0], b.Samples[1] = b.Samples[1], b.Samples[0] },
		"ambiguous MAC":      func(b *BaseNetwork) { b.Samples[1].Gateway, b.Samples[1].CIDR = b.Samples[0].Gateway, b.LAN[0] },
	} {
		t.Run(name, func(t *testing.T) {
			b := identityBase()
			mutate(&b)
			if b.Validate() == nil {
				t.Fatal("invalid identity accepted")
			}
		})
	}
}

func TestIdentitySignedScope(t *testing.T) {
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	for _, role := range []Role{TeamMember, SharedExit} {
		b := identityBase()
		p, err := b.TeamTemplate(role)
		if err != nil {
			t.Fatal(err)
		}
		p.Revision, p.Issued, p.Expires = 8, now.Unix(), now.Unix()+60
		raw, err := SignTeam(p, key, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyTeam(raw, pub, b.ID, 7, now); err != nil {
			t.Fatal(err)
		}
		if role == SharedExit {
			if bytes.Contains(raw, []byte("identity")) || bytes.Contains(raw, []byte("192.168.")) || bytes.Contains(raw, []byte("samples")) {
				t.Fatal("shared exit leaked LAN evidence")
			}
			p.Identity = b.Identity
			if _, err := SignTeam(p, key, now); err == nil {
				t.Fatal("shared exit accepted identity")
			}
			continue
		}
		if p.Identity == nil || *p.Identity != *b.Identity || len(p.Samples) != 2 {
			t.Fatal("lost identity while projecting team")
		}
		changed := bytes.Replace(raw, []byte("dhcp"), []byte("physical"), 1)
		if _, err := VerifyTeam(changed, pub, b.ID, 0, now); err == nil {
			t.Fatal("entrance source tampering accepted")
		}
		p.Identity.ObservedAt = now.Unix() + 1
		if _, err := SignTeam(p, key, now); err == nil {
			t.Fatal("signed future identity")
		}
	}
}

func TestHistoricalTeamWireStillCanonical(t *testing.T) {
	const payload = `{"schema":1,"baseId":"00000000000000000000000000000001","name":"Example","role":"team-member","revision":8,"issued":100,"expires":200,"exitId":"nExampleGateway","exitIPv4":"100.101.102.1","ruleEndpoint":"https://100.101.102.1:8443/v1/rules","lan":["192.168.50.0/24"],"samples":[{"gateway":"192.168.50.1","mac":"02:00:00:00:01:01"}]}`
	pub, key := keys(t)
	raw, _ := json.Marshal(Signed{Kind: "team", Payload: json.RawMessage(payload), Signature: ed25519.Sign(key, signingBytes("team", []byte(payload)))})
	p, err := VerifyTeam(raw, pub, demoBase, 7, time.Unix(150, 0))
	if err != nil || p.Identity != nil || len(p.Samples) != 1 {
		t.Fatal(p, err)
	}
}

func TestRouterProbeTCPDefaultsAndAuthority(t *testing.T) {
	b := identityBase()
	b.Samples = b.Samples[:1]
	b.Samples[0].TCPProbePort = 2222
	if e := b.Validate(); e != nil {
		t.Fatal(e)
	}
	a, c := b.RouterProbe()
	if a != b.Samples[0].Gateway || c != b.Samples[0].CIDR || b.RouterTCPPort(a, c) != 2222 {
		t.Fatal("unique gateway not selected")
	}
	if b.RouterTCPPort("192.168.50.9", c) != 0 || b.RouterTCPPort(a, "192.168.51.0/24") != 0 {
		t.Fatal("capability escaped entrance")
	}
	b.Identity.ProbeRouter = "192.168.50.9"
	b.Identity.ProbeLAN = c
	if b.RouterTCPPort("192.168.50.9", c) != 0 {
		t.Fatal("explicit probe inherited another host port")
	}
	b.Samples[0].Source = "physical"
	if b.Validate() == nil {
		t.Fatal("unverified port accepted on physical-only sample")
	}
}
