//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestInstallOwnerAtomicClaim(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owner")
	uid := uint32(os.Getuid())
	receipts := [][]byte{[]byte("owner-one\n"), []byte("owner-two\n")}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, r := range receipts {
		wg.Add(1)
		go func(r []byte) { defer wg.Done(); results <- claimOwnerAt(path, uid, r) }(r)
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
	raw, e := os.ReadFile(path)
	if e != nil || (string(raw) != string(receipts[0]) && string(raw) != string(receipts[1])) {
		t.Fatal("partial or unexpected receipt", e)
	}
	if e = claimOwnerAt(path, uid, []byte("overwrite")); e == nil {
		t.Fatal("overwrote prior owner")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	sentinel := filepath.Join(dir, "untouched")
	if e = os.WriteFile(sentinel, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(sentinel, path); e != nil {
		t.Fatal(e)
	}
	if e = claimOwnerAt(path, uid, []byte("bad")); e == nil {
		t.Fatal("symlink accepted")
	}
	if got, _ := os.ReadFile(sentinel); string(got) != "keep" {
		t.Fatal("symlink target modified")
	}
	if e = os.Chmod(dir, 0775); e != nil {
		t.Fatal(e)
	}
	if e = claimOwnerAt(filepath.Join(dir, "new"), uid, []byte("bad")); e == nil {
		t.Fatal("group writable parent accepted")
	}
}
