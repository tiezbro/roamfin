package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

func TestSignReviewedBase(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"init-key", "--state", dir}, &out, nil); err != nil {
		t.Fatal(err)
	}
	var k map[string]string
	if err := json.Unmarshal(out.Bytes(), &k); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(k["publisherPublicKey"])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b := contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Example", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "openclash", RuleEndpoint: "https://100.101.102.1:8443/v1/rules",
		LAN:      []string{"192.168.50.0/24"},
		Identity: &contract.NetworkIdentity{Version: 1, Revision: 3, ObservedAt: now.Unix() - 60, Complete: true, RouterPin: strings.Repeat("a", 64)},
		Samples:  []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:02", Role: "lan", CIDR: "192.168.50.0/24", Source: "dhcp"}},
	}
	src := filepath.Join(dir, "base.json")
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(src, raw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	for i, role := range []contract.Role{contract.TeamMember, contract.SharedExit} {
		dst := filepath.Join(dir, string(role)+".roamfin")
		args := []string{"make-team", "--state", dir, "--base", b.ID, "--base-file", src, "--role", string(role), "--output", dst, "--digest", hex.EncodeToString(sum[:])}
		if run(append(args, "--lan", "192.168.51.0/24"), io.Discard, nil) == nil || run(append(args, "--digest", strings.Repeat("0", 64)), io.Discard, nil) == nil {
			t.Fatal("accepted altered scope or digest")
		}
		if err := run(args, io.Discard, nil); err != nil {
			t.Fatal(err)
		}
		signed, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		p, err := contract.VerifyTeam(signed, ed25519.PublicKey(pub), b.ID, uint64(i), time.Now())
		if err != nil || p.Revision != uint64(i+1) || p.Role != role {
			t.Fatal(p, err)
		}
		if role == contract.SharedExit {
			if p.Identity != nil || len(p.LAN)+len(p.Samples) != 0 {
				t.Fatal("shared exit leaked LAN")
			}
		} else if !reflect.DeepEqual(b.Identity, p.Identity) || !reflect.DeepEqual(b.Samples, p.Samples) {
			t.Fatal("signed output differs from reviewed Base")
		}
	}
}
