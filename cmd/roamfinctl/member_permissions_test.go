package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func TestMemberGatewayPermissions(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary login required")
	}
	now := time.Now()
	for _, role := range []contract.Role{contract.TeamMember, contract.SharedExit} {
		t.Run(string(role), func(t *testing.T) {
			u := localUser{UID: os.Getuid(), Home: t.TempDir()}
			o := identity.Observation{Online: true, DeviceID: "nExampleLocal", TailnetID: "fixture", IPv4: netip.MustParseAddr("100.101.102.10")}
			probe := func() (localUser, identity.Observation, error) { return u, o, nil }
			ops := modeObservations{installed: func() bool { return false }, worker: func(time.Time) (rt.WorkerStatus, error) { return rt.WorkerStatus{}, os.ErrNotExist }}
			if _, err := ops.gatewayAuthority(probe, now, true); err != nil {
				t.Fatal("blocked clean provisioning")
			}
			pub, key, _ := ed25519.GenerateKey(nil)
			p := contract.TeamProfile{Schema: 1, BaseID: "00000000000000000000000000000001", Name: "Fixture", Role: role, Revision: 1, Issued: now.Unix(), Expires: now.Unix() + 60, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{}}
			if role == contract.TeamMember {
				p.LAN = []string{"192.168.50.0/24"}
				p.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:02"}}
			}
			raw, err := contract.SignTeam(p, key, now)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(u.Home, "member.roamfin")
			if err = os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err = run([]string{"join", "--kind", "team", "--file", file, "--base", p.BaseID, "--publisher", hex.EncodeToString(pub), "--digest", fmt.Sprintf("%x", sha256.Sum256(raw))}, io.Discard, probe, now); err != nil {
				t.Fatal(err)
			}
			if err = run([]string{"mode", "--mode", "auto", "--expected-revision", "1"}, io.Discard, probe, now); err != nil {
				t.Fatal(err)
			}
			// A non-proposal fixture or incomplete arguments prevent SSH even
			// if the role gate regresses.
			for _, command := range []string{"gateway-account", "gateway-prepare", "gateway-apply", "gateway-status", "inspect-gateway"} {
				args := []string{command}
				if command == "gateway-apply" || command == "gateway-status" {
					args = append(args, "--proposal", file, "--digest", fmt.Sprintf("%x", sha256.Sum256(raw)))
				}
				if err = run(args, io.Discard, probe, now); err == nil || err.Error() != "gateway setup requires an unbound login or verified administrator" {
					t.Errorf("%s reached the SSH command handler: %v", command, err)
				}
			}
			if err = run([]string{"management-aliases", "--router", "fixture"}, io.Discard, probe, now); err == nil {
				t.Error("accepted management alias")
			}
		})
	}
}
