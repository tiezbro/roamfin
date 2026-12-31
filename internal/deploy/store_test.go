//go:build darwin || linux

package deploy

import (
	"errors"
	"github.com/tiezbro/roamfin/internal/contract"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResumeDurableJournal(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	s := TaskStore{Dir: dir}
	p, e := BuildPlan(task, base, uint32(os.Getuid()), contract.TeamMember, inventory())
	if e != nil {
		t.Fatal(e)
	}
	d, _ := p.Digest()
	now := time.Unix(1000000, 0)
	a := Approval{TaskID: task, UID: p.UID, PlanDigest: d, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	f := adapter()
	f.fail = LocalWorker
	run := func(j *Journal, save Persist) error {
		return ApplyPlan(p, a, j, f, save, func() time.Time { return now })
	}
	if e = s.WithTask(p, run); e == nil {
		t.Fatal("failure hidden")
	}
	r, e := s.load(task)
	if e != nil || r.Journal.Records[0].Phase != Prepared {
		t.Fatal("durable prepared missing", e)
	}
	f.fail = ""
	// Reopen from the same directory rather than reusing the old in-memory journal.
	if e = (TaskStore{Dir: dir}).WithTask(p, run); e != nil || len(f.applied) != 2 {
		t.Fatal("resume failed", e)
	}
	p.Steps[0].Action = Reuse
	if e = s.WithTask(p, func(*Journal, Persist) error { return nil }); e == nil {
		t.Fatal("different plan accepted")
	}
}
func TestStoreGuards(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0755)
	s := TaskStore{Dir: dir}
	p, _ := BuildPlan(task, base, uint32(os.Getuid()), contract.TeamMember, inventory())
	if e := s.WithTask(p, func(*Journal, Persist) error { return nil }); e == nil {
		t.Fatal("public task directory")
	}
	_ = os.Chmod(dir, 0700)
	out := filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(out, []byte("unchanged"), 0600)
	if e := os.Symlink(out, filepath.Join(dir, task+".json")); e != nil {
		t.Fatal(e)
	}
	if e := s.WithTask(p, func(*Journal, Persist) error { return nil }); e == nil {
		t.Fatal("symlink accepted")
	}
	b, _ := os.ReadFile(out)
	if string(b) != "unchanged" {
		t.Fatal("unrelated file overwritten")
	}
	_ = os.Remove(filepath.Join(dir, task+".json"))
	e := s.WithTask(p, func(*Journal, Persist) error {
		if e := s.WithTask(p, func(*Journal, Persist) error { return errors.New("unexpected inner call") }); e == nil || e.Error() != "another task is active" {
			t.Fatal("lock bypass", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
