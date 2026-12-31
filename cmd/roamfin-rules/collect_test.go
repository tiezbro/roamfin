package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCollectorDoesNotReplaceOnUnknownMode(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	var out bytes.Buffer
	if e := run([]string{"init-key", "--state", dir}, &out, nil); e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "cidr")
	_ = os.WriteFile(input, []byte("1.1.1.0/24\n"), 0600)
	base := "00000000000000000000000000000001"
	if e := run([]string{"make-snapshot", "--state", dir, "--base", base, "--direct", input}, &out, nil); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "candidate.json")
	before, _ := os.ReadFile(path)
	e := collectOpenClash([]string{"--state", dir, "--base", base}, &out, time.Now(), func() ([]byte, error) { return []byte(`{"nftables":[]}`), nil })
	if e == nil {
		t.Fatal("unsupported mode published")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("valid source replaced")
	}
}
