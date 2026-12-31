//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestInstallModesIgnoreStrictUmask(t *testing.T) {
	dir := t.TempDir()
	prior := syscall.Umask(0077)
	defer syscall.Umask(prior)
	for _, item := range []struct {
		name string
		mode os.FileMode
		dir  bool
	}{
		{"program-dir", 0755, true}, {"config-dir", 0755, true}, {"state", 0700, true},
		{"program", 0755, false}, {"config", 0644, false}, {"receipt", 0600, false},
	} {
		path := filepath.Join(dir, item.name)
		var e error
		if item.dir {
			e = mkdirNew(path, item.mode)
		} else {
			e = writeNew(path, []byte("fixture"), item.mode)
		}
		if e != nil {
			t.Fatal(e)
		}
		st, e := os.Stat(path)
		if e != nil || st.Mode().Perm() != item.mode {
			t.Fatalf("%s: expected exact mode %o, got %v (%v)", item.name, item.mode, st, e)
		}
	}
	// Existing paths must not be chmoded or rewritten.
	path := filepath.Join(dir, "state")
	if e := mkdirNew(path, 0755); e == nil {
		t.Fatal("accepted existing directory")
	}
	path = filepath.Join(dir, "receipt")
	if e := writeNew(path, []byte("replacement"), 0644); e == nil {
		t.Fatal("accepted existing file")
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "fixture" {
		t.Fatal("existing data changed")
	}
}

func TestArchiveFallbackAndResume(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned disposable test fixture required")
	}
	dir := t.TempDir()
	src, primary, fallback := filepath.Join(dir, "binary"), filepath.Join(dir, "primary"), filepath.Join(dir, "fallback")
	if e := mkdirNew(src, 0755); e != nil {
		t.Fatal(e)
	}
	if e := writeNew(filepath.Join(src, "worker"), []byte("exact-image"), 0755); e != nil {
		t.Fatal(e)
	}
	rename := func(a, b string) error {
		if b == primary {
			return &os.LinkError{Op: "rename", Old: a, New: b, Err: syscall.EXDEV}
		}
		return os.Rename(a, b)
	}
	p, e := archiveDirectory(src, primary, fallback, rename)
	if e != nil || p != fallback || !absent(src) || !absent(primary) {
		t.Fatalf("fallback did not retain exact source: %q %v", p, e)
	}
	if b, e := os.ReadFile(filepath.Join(fallback, "worker")); e != nil || string(b) != "exact-image" {
		t.Fatal("archive image changed")
	}
	p, e = archiveDirectory(src, primary, fallback, rename)
	if e != nil || p != fallback {
		t.Fatalf("failed to resume archive receipt: %q %v", p, e)
	}
	if e = mkdirNew(src, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = archiveDirectory(src, primary, fallback, rename); e == nil {
		t.Fatal("archive conflict overwritten")
	}
	if e = os.Remove(src); e != nil {
		t.Fatal(e)
	}
	if e = mkdirNew(src, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = archiveDirectory(src, primary, "", func(_, _ string) error { return syscall.EXDEV }); !errors.Is(e, syscall.EXDEV) {
		t.Fatalf("unexpected non-fallback result: %v", e)
	}
}

func TestPublisherCredentialDropsSupplementaryGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root credential transition fixture required")
	}
	out, e := trustedCommand(context.Background(), "/usr/bin/id", []string{"-G"}, publisherCredential(65534, 65534), 5*time.Second)
	if e != nil || strings.TrimSpace(string(out)) != "65534" {
		t.Fatalf("unexpected supplementary groups: %q %v", out, e)
	}
}

func TestProcdAccountProvisioningPaths(t *testing.T) {
	type call struct {
		path string
		args []string
	}
	var calls []call
	run := func(_ context.Context, path string, args []string, cred *syscall.Credential, _ time.Duration) ([]byte, error) {
		if cred != nil {
			t.Fatal("account setup unexpectedly changed execution identity")
		}
		calls = append(calls, call{path, args})
		return nil, nil
	}
	if err := procdAccountCommands(context.Background(), false, true, run); err != nil || len(calls) != 1 || calls[0].path != "/bin/sh" || len(calls[0].args) != 2 || calls[0].args[1] != openWrtAccountScript {
		t.Fatalf("stock OpenWrt did not use native helpers: %v, %v", calls, err)
	}
	calls = nil
	if err := procdAccountCommands(context.Background(), true, true, run); err != nil || len(calls) != 2 || calls[0].path != "/usr/sbin/addgroup" || calls[1].path != "/usr/sbin/adduser" {
		t.Fatalf("BusyBox path changed: %v, %v", calls, err)
	}
	calls = nil
	if err := procdAccountCommands(context.Background(), false, false, run); err == nil || len(calls) != 0 {
		t.Fatalf("missing tools did not fail closed: %v, %v", calls, err)
	}
}

func TestDedicatedAccountEntriesRejectAliasedIDs(t *testing.T) {
	passwd := []byte("root:x:0:0:root:/root:/bin/sh\nroamfin:x:32768:32768:roamfin:/nonexistent:/bin/false\n")
	group := []byte("root:x:0:\nroamfin:x:32768:\n")
	if !dedicatedAccountEntries(passwd, group, 32768, 32768) {
		t.Fatal("valid dedicated identity rejected")
	}
	for _, fixture := range []struct{ passwd, group []byte }{
		{append(append([]byte{}, passwd...), []byte("other:x:032768:1:other:/tmp:/bin/sh\n")...), group},
		{passwd, append(append([]byte{}, group...), []byte("other:x:032768:\n")...)},
		{[]byte(strings.ReplaceAll(string(passwd), "/bin/false", "/bin/sh")), group},
	} {
		if dedicatedAccountEntries(fixture.passwd, fixture.group, 32768, 32768) {
			t.Fatal("unsafe identity accepted")
		}
	}
}
