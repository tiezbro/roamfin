package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

func TestProfileStatusSharesControlStore(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	_ = os.Chmod(home, 0700)
	u := identity.User{UID: os.Getuid(), Home: home}
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "example", IPv4: netip.MustParseAddr("100.101.102.10"), Online: true}
	probe := func() (identity.User, identity.Observation, error) { return u, o, nil }
	now := time.Unix(1000000, 0)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var output bytes.Buffer
	check := func(expected string) {
		t.Helper()
		output.Reset()
		if e := profileStatus(&output, probe, now); e != nil {
			t.Fatal(e)
		}
		var result map[string]any
		if e := json.Unmarshal(output.Bytes(), &result); e != nil || result["state"] != expected {
			t.Fatal(result, e)
		}
	}
	check("unbound")
	base := "00000000000000000000000000000001"
	p := contract.TeamProfile{Schema: 1, BaseID: base, Name: "Example", Role: contract.SharedExit, Revision: 1, Issued: now.Unix() - 1, Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{}}
	raw, e := contract.SignTeam(p, key, now)
	if e != nil {
		t.Fatal(e)
	}
	st, e := config.UserStore(home, uint32(u.UID), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = st.AcceptTeam(raw, pub, base, uint32(u.UID), o, now); e != nil {
		t.Fatal(e)
	}
	check("saved-not-activated")
	o.TailnetID = "another"
	check("profile-invalid")
}
