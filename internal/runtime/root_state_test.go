//go:build darwin || linux

package runtime

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFloorAndSingleController(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	uid := uint32(os.Getuid())
	g, e := readFloor(dir, uid, 2)
	if e != nil || g.Epoch != 2 {
		t.Fatal(g, e)
	}
	g.Sequence = 4
	g.Revision = 2
	if e = rootWrite(dir, "worker-floor-v1.json", uid, false, g); e != nil {
		t.Fatal(e)
	}
	got, e := readFloor(dir, uid, 2)
	if e != nil || got.Sequence != 4 {
		t.Fatal(got, e)
	}
	if _, e = readFloor(dir, uid, 1); e == nil {
		t.Fatal("epoch rolled back")
	}
	got, e = readFloor(dir, uid, 3)
	if e != nil || got.Sequence != 0 || got.Epoch != 3 {
		t.Fatal(got, e)
	}
	lock, e := acquireLock(dir, uid)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if _, e = acquireLock(dir, uid); e == nil {
		t.Fatal("two controllers active")
	}
}

func TestStatusLayoutTrustAndAmbiguity(t *testing.T) {
	root := t.TempDir()
	uid := uint32(os.Getuid())
	db := filepath.Join(root, "db")
	run := filepath.Join(root, "run")
	for _, d := range []string{db, run} {
		if e := os.Mkdir(d, 0755); e != nil {
			t.Fatal(e)
		}
	}
	current := filepath.Join(db, "roamfin-status")
	legacy := filepath.Join(run, "roamfin")
	if e := os.Mkdir(current, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(run, 0775); e != nil {
		t.Fatal(e)
	}
	if path, e := statusDir(current, legacy, uid); e != nil || path != current {
		t.Fatal(path, e)
	}
	if e := os.Mkdir(legacy, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := statusDir(current, legacy, uid); e == nil {
		t.Fatal("ambiguous accepted")
	}
	if e := os.Remove(current); e != nil {
		t.Fatal(e)
	}
	if _, e := statusDir(current, legacy, uid); e == nil {
		t.Fatal("unsafe legacy parent accepted")
	}
	if e := os.Chmod(run, 0755); e != nil {
		t.Fatal(e)
	}
	if path, e := statusDir(current, legacy, uid); e != nil || path != legacy {
		t.Fatal(path, e)
	}
	if e := os.Symlink(legacy, current); e != nil {
		t.Fatal(e)
	}
	if _, e := statusDir(current, legacy, uid); e == nil {
		t.Fatal("ambiguous symlink accepted")
	}
}

func TestPersistentStatusMustMatchBoot(t *testing.T) {
	now := time.Now()
	s := WorkerStatus{Protocol: Protocol, Epoch: 1, Generation: 1, ObservedAt: now, BootSession: "current"}
	if e := validateWorkerStatus(s, false, "current", now); e != nil {
		t.Fatal(e)
	}
	if e := validateWorkerStatus(s, false, "other", now); e == nil {
		t.Fatal("previous boot accepted")
	}
	s.BootSession = ""
	if e := validateWorkerStatus(s, false, "current", now); e == nil {
		t.Fatal("missing boot accepted")
	}
	if e := validateWorkerStatus(s, true, "current", now); e != nil {
		t.Fatal("trusted old layout unsupported", e)
	}
	s.ObservedAt = now.Add(-3 * LeaseDuration)
	if e := validateWorkerStatus(s, true, "current", now); e == nil {
		t.Fatal("stale status accepted")
	}
}

func TestLiveBootSessionHash(t *testing.T) {
	if _, err := currentBootSession(); os.IsPermission(err) {
		t.Skip("sandbox denies boot session sysctl")
	}
	if boot, e := bootSessionHash(); e != nil || len(boot) != 64 {
		t.Fatal("boot session not available", e)
	}
}
