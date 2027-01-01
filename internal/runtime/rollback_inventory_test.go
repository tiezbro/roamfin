//go:build darwin || linux

package runtime

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRollbackInventoryPrivateArchiveStore(t *testing.T) {
	root := t.TempDir()
	owner := uint32(os.Getuid())
	add := func(name, login string) {
		t.Helper()
		dir := filepath.Join(root, name)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for n, v := range map[string]string{"login-uid": login, "baseline.sha256": "manifest"} {
			if e := os.WriteFile(filepath.Join(dir, n), []byte(v), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	add("roamfin-v1-upgrade.12345678", "501")
	add("roamfin-legacy.abcdefgh", "501")
	add("roamfin-v1-upgrade.87654321", "502")
	add("roamfin-v1-upgrade.zzzzzzzz", "501")
	if e := os.Chmod(filepath.Join(root, "roamfin-v1-upgrade.zzzzzzzz", "login-uid"), 0666); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(root, "roamfin-legacy.abcdefgh"), filepath.Join(root, "roamfin-legacy.00000000")); e != nil {
		t.Fatal(e)
	}
	list, e := collectRollbackInventory(root, owner, 501)
	if e != nil {
		t.Fatal(e)
	}
	want := []string{"roamfin-legacy.abcdefgh", "roamfin-v1-upgrade.12345678"}
	if !reflect.DeepEqual(list.Candidates, want) {
		t.Fatalf("%#v", list.Candidates)
	}
	status := t.TempDir()
	if e = rootWrite(status, rollbackInventoryName, owner, true, list); e != nil {
		t.Fatal(e)
	}
	got, e := readRollbackInventory(status, owner, 501)
	if e != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, e)
	}
	if _, e = readRollbackInventory(status, owner, 502); e == nil {
		t.Fatal("wrong login accepted")
	}
}
