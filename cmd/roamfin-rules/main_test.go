package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"github.com/tiezbro/roamfin/internal/contract"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommandRejectsPublicBind(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	exec := func(_, _, _ string, _ ed25519.PublicKey) error { calls++; return nil }
	args := []string{"serve", "--state", "/tmp/example", "--base", "00000000000000000000000000000001", "--publisher", strings.Repeat("a", 64), "--bind", "0.0.0.0:443"}
	if e := run(args, &out, exec); e == nil || calls != 0 {
		t.Fatal("public listener accepted")
	}
	args[len(args)-1] = "100.101.102.1:8443"
	if e := run(args, &out, exec); e != nil || calls != 1 {
		t.Fatal(e)
	}
	if e := run([]string{"version"}, &out, exec); e != nil || !bytes.Contains(out.Bytes(), []byte("protocol")) {
		t.Fatal(e)
	}
}

func TestSnapshotCommand(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	file := filepath.Join(dir, "cidr")
	if e := os.WriteFile(file, []byte("1.1.1.0/24\n"), 0600); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	if e := run([]string{"init-key", "--state", dir}, &out, nil); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"make-snapshot", "--state", dir, "--base", "00000000000000000000000000000001", "--direct", file}, &out, nil); e != nil || !bytes.Contains(out.Bytes(), []byte("candidate-signed")) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(dir, "candidate.json")); e != nil {
		t.Fatal(e)
	}
}

func TestSignedTeamExport(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	var out bytes.Buffer
	if e := run([]string{"init-key", "--state", dir}, &out, nil); e != nil {
		t.Fatal(e)
	}
	var k map[string]string
	if e := json.Unmarshal(out.Bytes(), &k); e != nil {
		t.Fatal(e)
	}
	pub, e := hex.DecodeString(k["publisherPublicKey"])
	if e != nil {
		t.Fatal(e)
	}
	base := "00000000000000000000000000000001"
	name := filepath.Join(dir, "team.roamfin")
	args := []string{"make-team", "--state", dir, "--output", name, "--base", base, "--name", "Example", "--role", "shared-exit", "--exit-id", "nExampleGateway", "--exit-ip", "100.101.102.1", "--endpoint", "https://100.101.102.1/v1/rules"}
	out.Reset()
	if e := run(args, &out, nil); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	p, e := contract.VerifyTeam(raw, ed25519.PublicKey(pub), base, 0, time.Now())
	if e != nil || p.Revision != 1 || len(p.LAN) != 0 {
		t.Fatal(p, e)
	}
	if e := run(args, &out, nil); e == nil {
		t.Fatal("existing share overwritten")
	}
	args[4] = filepath.Join(dir, "another.roamfin")
	if e := run(args, &out, nil); e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile(args[4])
	if e != nil {
		t.Fatal(e)
	}
	p, e = contract.VerifyTeam(raw, ed25519.PublicKey(pub), base, 1, time.Now())
	if e != nil || p.Revision != 2 {
		t.Fatal(p, e)
	}
}
