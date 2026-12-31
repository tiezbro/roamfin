package main

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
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
