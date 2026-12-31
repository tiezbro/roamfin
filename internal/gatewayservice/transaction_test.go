package gatewayservice

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeOps struct {
	calls []string
	fail  string
	clock *time.Time
}

func (f *fakeOps) step(s string) error {
	f.calls = append(f.calls, s)
	if f.fail == s {
		return errors.New("failure")
	}
	return nil
}
func (f *fakeOps) Arm(p InstallPlan, d time.Time) error { return f.step("arm") }
func (f *fakeOps) Install(p InstallPlan) error          { return f.step("install") }
func (f *fakeOps) Start(p InstallPlan) error            { return f.step("start") }
func (f *fakeOps) Verify(p InstallPlan, d time.Time) error {
	if f.fail == "timeout" {
		*f.clock = d
	}
	return f.step("verify")
}
func (f *fakeOps) Enable(p InstallPlan) error   { return f.step("enable") }
func (f *fakeOps) Commit(p InstallPlan) error   { return f.step("commit") }
func (f *fakeOps) Rollback(p InstallPlan) error { return f.step("rollback") }
func TestExactApprovalAndIndependentGuard(t *testing.T) {
	now := time.Now()
	target, artifact := strings.Repeat("a", 64), strings.Repeat("b", 64)
	p, e := NewInstallPlan("systemd", "amd64", target, artifact, fixture(), now)
	if e != nil {
		t.Fatal(e)
	}
	digest, _ := p.Digest()
	for _, x := range []struct {
		digest, fail string
		want         []string
		ok           bool
	}{
		{"wrong", "", nil, false},
		{digest, "arm", []string{"arm"}, false},
		{digest, "install", []string{"arm", "install", "rollback"}, false},
		{digest, "verify", []string{"arm", "install", "start", "verify", "rollback"}, false},
		{digest, "timeout", []string{"arm", "install", "start", "verify", "rollback"}, false},
		{digest, "", []string{"arm", "install", "start", "verify", "enable", "commit"}, true},
	} {
		at := now
		f := &fakeOps{fail: x.fail, clock: &at}
		e = ExecuteClean(p, x.digest, "systemd", "amd64", target, artifact, func() time.Time { return at }, f)
		if (e == nil) != x.ok || !reflect.DeepEqual(f.calls, x.want) {
			t.Fatal(x, f.calls, e)
		}
	}
}
