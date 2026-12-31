//go:build darwin || linux

package runtime

import (
	"os"
	"testing"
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
