package gatewayservice

import (
	"encoding/json"
	"github.com/tiezbro/roamfin/internal/contract"
	"strings"
	"testing"
	"time"
)

func fixture() Config {
	return Config{Schema: 1, Base: "00000000000000000000000000000001", Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
}
func TestConfigAndServicePrivilegeSeparation(t *testing.T) {
	c := fixture()
	if bind, e := c.Bind(); e != nil || bind != "100.101.102.1:8443" {
		t.Fatal(bind, e)
	}
	raw, _ := json.Marshal(c)
	if _, e := Decode(raw); e != nil {
		t.Fatal(e)
	}
	if _, e := Decode(append(raw, '\n')); e == nil {
		t.Fatal("noncanonical config")
	}
	for _, bad := range []Config{
		{Schema: 1, Base: c.Base, Endpoint: "https://127.0.0.1:8443/v1/rules", Source: c.Source, TTLSeconds: 3600, IntervalSeconds: 60},
		{Schema: 1, Base: c.Base, Endpoint: "https://100.101.102.1:443/v1/rules", Source: c.Source, TTLSeconds: 3600, IntervalSeconds: 60},
		{Schema: 1, Base: c.Base, Endpoint: c.Endpoint, Source: c.Source, TTLSeconds: 60, IntervalSeconds: 40},
		{Schema: 1, Base: c.Base, Endpoint: c.Endpoint, Source: "cidr-https", Direct: "https://example.test/rules", TTLSeconds: 3600, IntervalSeconds: 60},
	} {
		if bad.Validate() == nil {
			t.Fatal("invalid configuration accepted", bad)
		}
	}
	for _, manager := range []string{"systemd", "procd"} {
		for _, source := range []string{"openclash", "cidr-file", "cidr-https"} {
			f, e := ServiceFiles(manager, source)
			if e != nil {
				t.Fatal(e)
			}
			var text string
			for _, file := range f {
				text += file.Contents
			}
			if manager == "systemd" {
				for _, file := range f {
					capture := strings.Contains(file.Name, "capture")
					if capture && (!strings.Contains(file.Contents, "User=root") || !strings.Contains(file.Contents, "CAP_NET_ADMIN")) {
						t.Fatal("capture privilege")
					}
					if !capture && (!strings.Contains(file.Contents, "User=roamfin") || strings.Contains(file.Contents, "CAP_NET_ADMIN")) {
						t.Fatal("publisher privilege")
					}
				}
			} else if strings.Count(text, "procd_set_param user roamfin") != 2 {
				t.Fatal("procd privilege")
			}
			if strings.Contains(text, "--component capture") != (source == "openclash") {
				t.Fatal("unnecessary privileged capture")
			}
			if strings.Contains(text, "iptables") || strings.Contains(text, "tailscale up") {
				t.Fatal("network mutation")
			}
		}
	}
}

func TestAdminTeamScope(t *testing.T) {
	c := fixture()
	now := time.Now()
	team := contract.TeamProfile{Schema: 1, BaseID: c.Base, Name: "Example", Role: contract.SharedExit, ExitID: "nExample", ExitIPv4: "100.101.102.1", RuleEndpoint: c.Endpoint, LAN: []string{}}
	req := AdminRequest{Action: "team", Base: c.Base, TTLSeconds: 3600, Team: &team}
	raw, _ := json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e != nil {
		t.Fatal(e)
	}
	team.LAN = []string{"192.168.1.0/24"}
	raw, _ = json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e == nil {
		t.Fatal("shared exit granted LAN")
	}
	team.Role = contract.TeamMember
	raw, _ = json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e == nil {
		t.Fatal("accepted team without an entrance")
	}
	team.LAN = []string{}
	team.Role = contract.Administrator
	raw, _ = json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e == nil {
		t.Fatal("team administrator")
	}
	req = AdminRequest{Action: "revoke", Base: c.Base, DeviceKey: strings.Repeat("a", 64)}
	raw, _ = json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e != nil {
		t.Fatal(e)
	}
	req.DeviceKey = "broken"
	raw, _ = json.Marshal(req)
	if _, e := DecodeAdmin(raw, c, now); e == nil {
		t.Fatal("invalid device")
	}
}

func TestAdminIdentityTemplate(t *testing.T) {
	c, now := fixture(), time.Unix(1000000, 0)
	b := contract.BaseNetwork{
		Schema: 1, ID: c.Base, Name: "Example", Engine: "openclash", RuleEndpoint: c.Endpoint,
		ExitID: "nExample", ExitIPv4: "100.101.102.1", LAN: []string{"192.168.50.0/24"},
		Samples:  []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:01:01", Source: "dhcp", Role: "lan", CIDR: "192.168.50.0/24"}},
		Identity: &contract.NetworkIdentity{Version: 1, Revision: 2, ObservedAt: now.Unix() - 60, Complete: true, RouterPin: strings.Repeat("a", 64)},
	}
	template, err := b.TeamTemplate(contract.TeamMember)
	if err != nil {
		t.Fatal(err)
	}
	req := AdminRequest{Action: "team", Base: c.Base, TTLSeconds: 3600, Team: &template}
	raw, _ := json.Marshal(req)
	got, err := DecodeAdmin(raw, c, now)
	if err != nil || got.Team.Identity == nil || *got.Team.Identity != *b.Identity || len(got.Team.Samples) != 1 || got.Team.Samples[0] != b.Samples[0] || got.Team.Revision != 0 {
		t.Fatal("identity lost or grant revision assigned before publisher", err)
	}
	template.Role, template.LAN, template.Samples = contract.SharedExit, []string{}, nil
	raw, _ = json.Marshal(req)
	if _, err := DecodeAdmin(raw, c, now); err == nil {
		t.Fatal("accepted a shared-exit template exposing host pins")
	}
}
