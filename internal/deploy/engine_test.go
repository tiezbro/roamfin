package deploy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

const task = "00000000000000000000000000000001"
const base = "00000000000000000000000000000002"
const recovery = "00000000000000000000000000000003"

func inventory() Inventory {
	return Inventory{Local: Target{Local, strings.Repeat("a", 64)}, Router: Target{Router, strings.Repeat("b", 64)}, Exit: Target{Exit, strings.Repeat("c", 64)}, Separate: true, RemoteRollback: true, Components: map[Component]State{LocalAgent: Missing, LocalWorker: Missing, RemoteEngine: Ready, RemoteExit: Missing, RemotePublisher: Missing}}
}
func plan(t *testing.T, r contract.Role) (Plan, Approval) {
	t.Helper()
	p, e := BuildPlan(task, base, 503, r, inventory())
	if e != nil {
		t.Fatal(e)
	}
	d, _ := p.Digest()
	now := time.Unix(1000000, 0)
	return p, Approval{TaskID: task, UID: 503, PlanDigest: d, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}

type fake struct {
	current                   map[Component]State
	applied, prepared, rolled []Component
	fail                      Component
	failVerify                Component
	overrideIdentity          string
	resolution                Phase
}

func adapter() *fake { return &fake{current: inventory().Components, resolution: Applied} }
func (f *fake) Identity(t Target) (string, error) {
	if f.overrideIdentity != "" {
		return f.overrideIdentity, nil
	}
	return t.Identity, nil
}
func (f *fake) Inspect(s Step) (State, error) { return f.current[s.Component], nil }
func (f *fake) Prepare(s Step) (string, error) {
	f.prepared = append(f.prepared, s.Component)
	return recovery, nil
}
func (f *fake) Apply(s Step, _ string) error {
	f.applied = append(f.applied, s.Component)
	f.current[s.Component] = Ready
	if f.fail == s.Component {
		return errors.New("injected disconnect")
	}
	return nil
}
func (f *fake) Verify(s Step) error {
	if f.current[s.Component] != Ready || f.failVerify == s.Component {
		return errors.New("not verified")
	}
	return nil
}
func (f *fake) Resolve(_ Step, _ string) (Phase, error) { return f.resolution, nil }
func (f *fake) Rollback(s Step, _ string) error {
	f.rolled = append(f.rolled, s.Component)
	f.current[s.Component] = Missing
	return nil
}
func TestMemberScopeAndBlockedRemote(t *testing.T) {
	for _, role := range []contract.Role{contract.SharedExit, contract.TeamMember} {
		p, _ := plan(t, role)
		if len(p.Steps) != 2 {
			t.Fatal("member remote operations")
		}
		for _, s := range p.Steps {
			if s.Target.Scope != Local {
				t.Fatal("member remote target")
			}
		}
	}
	inv := inventory()
	inv.RemoteRollback = false
	p, e := BuildPlan(task, base, 503, contract.Administrator, inv)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range p.Steps {
		if s.Target.Scope != Local && s.Component != RemoteEngine && s.Action != Blocked {
			t.Fatal("remote mutation without recovery")
		}
	}
}
func TestApplyResumeAndIdempotence(t *testing.T) {
	p, a := plan(t, contract.Administrator)
	j, e := NewJournal(p)
	if e != nil {
		t.Fatal(e)
	}
	f := adapter()
	f.fail = RemoteExit
	var committed Journal
	save := func(next Journal) error { committed = next; return nil }
	clock := func() time.Time { return a.IssuedAt }
	if e = ApplyPlan(p, a, &j, f, save, clock); e == nil || j.Records[1].Phase != Prepared || committed.Records[1].Phase != Prepared {
		t.Fatal("missing durable recovery record", e)
	}
	f.fail = ""
	if e = ApplyPlan(p, a, &j, f, save, clock); e != nil {
		t.Fatal(e)
	}
	count := len(f.applied)
	if count != 4 {
		t.Fatal("repeated mutation or incomplete execution", f.applied)
	}
	if e = ApplyPlan(p, a, &j, f, save, clock); e != nil || len(f.applied) != count {
		t.Fatal("not idempotent", e)
	}
	if e = RollbackPlan(p, &j, f, save); e != nil {
		t.Fatal(e)
	}
	if len(f.rolled) != 4 || f.rolled[0] != LocalAgent || f.rolled[3] != RemoteExit || f.current[RemoteEngine] != Ready {
		t.Fatal("bad rollback ordering", f.rolled)
	}
}
func TestAuthorizationAndJournalFailures(t *testing.T) {
	for name, change := range map[string]func(*Plan, *Approval, *fake){
		"new identity":      func(_ *Plan, _ *Approval, f *fake) { f.overrideIdentity = strings.Repeat("d", 64) },
		"bad digest":        func(_ *Plan, a *Approval, _ *fake) { a.PlanDigest = "wrong" },
		"changed target":    func(p *Plan, _ *Approval, _ *fake) { p.Steps[0].Target.Identity = strings.Repeat("e", 64) },
		"expired":           func(_ *Plan, a *Approval, _ *fake) { a.ExpiresAt = a.IssuedAt },
		"inventory changed": func(_ *Plan, _ *Approval, f *fake) { f.current[LocalWorker] = Ready },
	} {
		t.Run(name, func(t *testing.T) {
			p, a := plan(t, contract.TeamMember)
			j, _ := NewJournal(p)
			f := adapter()
			change(&p, &a, f)
			if e := ApplyPlan(p, a, &j, f, func(Journal) error { return nil }, func() time.Time { return a.IssuedAt }); e == nil || len(f.applied) != 0 {
				t.Fatal("unapproved mutation", e)
			}
		})
	}
	p, a := plan(t, contract.TeamMember)
	j, _ := NewJournal(p)
	f := adapter()
	if e := ApplyPlan(p, a, &j, f, func(Journal) error { return errors.New("disk full") }, func() time.Time { return a.IssuedAt }); e == nil || len(f.applied) != 0 {
		t.Fatal("mutation before journal", e)
	}
}
func TestUncertainRecoveryNotRepeated(t *testing.T) {
	p, a := plan(t, contract.TeamMember)
	j, _ := NewJournal(p)
	f := adapter()
	f.fail = LocalWorker
	save := func(Journal) error { return nil }
	clock := func() time.Time { return a.IssuedAt }
	if e := ApplyPlan(p, a, &j, f, save, clock); e == nil {
		t.Fatal("missing disconnect")
	}
	f.fail = ""
	f.resolution = NeedsReview
	if e := ApplyPlan(p, a, &j, f, save, clock); e == nil || j.Records[0].Phase != NeedsReview || len(f.applied) != 1 {
		t.Fatal("unsafe replay", e)
	}
}
