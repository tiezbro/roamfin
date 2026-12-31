//go:build darwin || linux

package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAttestationFileGuards(t *testing.T) {
	f := setup(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "attestation.json")
	raw, _ := json.Marshal(f.a)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	a, e := readAttestation(path, uint32(os.Getuid()))
	if e != nil || a.BaseDigest != f.a.BaseDigest {
		t.Fatal("cannot read valid fixture", e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := readAttestation(path, uint32(os.Getuid())); e == nil {
		t.Fatal("overbroad file permissions accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	alternate := filepath.Join(dir, "alias")
	if e := os.Symlink(path, alternate); e != nil {
		t.Fatal(e)
	}
	if _, e := readAttestation(alternate, uint32(os.Getuid())); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Link(path, filepath.Join(dir, "hardlink")); e != nil {
		t.Fatal(e)
	}
	if _, e := readAttestation(path, uint32(os.Getuid())); e == nil {
		t.Fatal("hardlink accepted")
	}
}
