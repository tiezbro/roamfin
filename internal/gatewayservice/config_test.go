package gatewayservice

import (
	"encoding/json"
	"strings"
	"testing"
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
