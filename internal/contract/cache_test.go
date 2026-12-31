//go:build darwin || linux

package contract

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCachePreservesValidGeneration(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("cache is deliberately non-root/non-system")
	}
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	c := Cache{Dir: dir, BaseID: demoBase, Publisher: pub}
	s := makeRules(now)
	wire, e := SignRules(s, key, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.Accept(wire, now); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Accept(wire, now); e == nil {
		t.Fatal("replay accepted")
	}
	if _, e = c.Accept([]byte("bad data"), now); e == nil {
		t.Fatal("bad data accepted")
	}
	got, e := c.Current(now)
	if e != nil || got.Revision != s.Revision {
		t.Fatal(got, e)
	}
	// Old current is expired but its revision remains a durable replay floor.
	future := now.Add(time.Minute)
	if _, e = c.Current(future); e == nil {
		t.Fatal("expired data usable")
	}
	s.Issued = future.Unix() - 1
	s.Expires = future.Unix() + 60
	wire, _ = SignRules(s, key, future)
	if _, e = c.Accept(wire, future); e == nil {
		t.Fatal("expired floor lost")
	}
	s.Revision++
	wire, _ = SignRules(s, key, future)
	if _, e = c.Accept(wire, future); e != nil {
		t.Fatal(e)
	}
	d, e := c.load()
	if e != nil || len(d.Previous) == 0 {
		t.Fatal("prior generation lost", e)
	}
}
func TestCacheFileSafety(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("cache is deliberately non-root/non-system")
	}
	now := time.Unix(1000000, 0)
	pub, key := keys(t)
	s := makeRules(now)
	wire, _ := SignRules(s, key, now)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0755)
	c := Cache{Dir: dir, BaseID: demoBase, Publisher: pub}
	if _, e := c.Accept(wire, now); e == nil {
		t.Fatal("nonprivate directory accepted")
	}
	_ = os.Chmod(dir, 0700)
	out := filepath.Join(t.TempDir(), "sentinel")
	if e := os.WriteFile(out, []byte("unchanged"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(out, filepath.Join(dir, "rules-cache.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Accept(wire, now); e == nil {
		t.Fatal("symlink accepted")
	}
	b, _ := os.ReadFile(out)
	if string(b) != "unchanged" {
		t.Fatal("unrelated file changed")
	}
}
