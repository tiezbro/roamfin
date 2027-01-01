package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type roamingFixture struct {
	a       v1Agent
	ops     agentOps
	now     time.Time
	session identity.Session
	path    identity.PhysicalPath
	worker  rt.WorkerStatus
	changes []bool
	fail    bool
	syncs   int
}

func roaming(t *testing.T) *roamingFixture {
	t.Helper()
	return roamingWithSamples(t, []contract.NetworkSample{{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01"}})
}

func roamingWithSamples(t *testing.T, samples []contract.NetworkSample) *roamingFixture {
	t.Helper()
	u := identity.User{UID: os.Getuid(), Home: t.TempDir()}
	if u.UID < 501 {
		t.Skip("ordinary login required")
	}
	uid := uint32(u.UID)
	store, err := config.UserStore(u.Home, uid, true)
	if err != nil {
		t.Fatal(err)
	}
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "fixture", IPv4: netip.MustParseAddr("100.101.102.10"), Online: true}
	f := &roamingFixture{a: v1Agent{u: u, store: store}, now: time.Now().UTC(), session: identity.Session{Observation: o, TargetConfirmed: true, TargetDualStack: true, TargetOffered: true, TargetOnline: true, DNSReady: true}}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const base = "00000000000000000000000000000001"
	b := contract.BaseNetwork{Schema: 1, ID: base, Name: "Test", Engine: "cidr-file", LAN: []string{"192.168.50.0/24"}, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Samples: samples}
	p := config.Profile{Schema: 1, Base: b, Binding: contract.LocalBinding{Schema: 1, UID: uid, BaseID: base, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: config.Preferences{Mode: "auto", Revision: 1}}
	if err = store.CreateAdmin(p, uid, o, f.now); err != nil {
		t.Fatal(err)
	}
	r := contract.RuleSnapshot{Schema: 1, BaseID: base, Revision: 1, Source: "cidr-file", Issued: f.now.Unix() - 1, Expires: f.now.Unix() + 60, Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
	r.Digest = r.ContentDigest()
	raw, err := contract.SignRules(r, key, f.now)
	if err != nil {
		t.Fatal(err)
	}
	cache := contract.Cache{Dir: store.Dir, BaseID: base, Publisher: pub}
	if _, err = cache.Accept(raw, f.now); err != nil {
		t.Fatal(err)
	}
	fp, _ := rt.ProfileFingerprint(b, p.Binding)
	f.worker = rt.WorkerStatus{Protocol: 1, ModePolicy: true, Build: agentBuild, Epoch: 1, Generation: 1, BindingFingerprint: fp, State: "observing", RoutesCleared: true}
	f.path = identity.PhysicalPath{Gateway: "192.168.77.1", Source: "192.168.77.2", Prefix: "192.168.77.0/24", MAC: "02:00:00:00:77:01", Interface: "en0"}
	f.ops = agentOps{
		now:       func() time.Time { return f.now },
		local:     func() (identity.User, identity.Observation, error) { return u, o, nil },
		worker:    func(now time.Time) (rt.WorkerStatus, error) { f.worker.ObservedAt = now; return f.worker, nil },
		session:   func(identity.User, string, string) (identity.Session, error) { return f.session, nil },
		physical:  func() (identity.PhysicalPath, error) { return f.path, nil },
		dualStack: func(string) bool { return true },
		tunnel:    func(string) bool { return f.session.SelectedID == b.ExitID },
		syncRules: func(context.Context, identity.User, identity.Observation, time.Time) (ruleservice.SyncResult, error) {
			f.syncs++
			return ruleservice.SyncResult{Revision: 1, Expires: r.Expires}, nil
		},
		changeExit: func(_ identity.User, _ identity.Observation, _, _, expected string, selecting bool, ready func() bool) error {
			if !ready() {
				return errors.New("policy changed")
			}
			if expected != f.session.SelectedID {
				t.Fatal("selection changed")
			}
			f.changes = append(f.changes, selecting)
			if f.fail {
				return errors.New("operation failed")
			}
			f.session.SelectedID = ""
			if selecting {
				f.session.SelectedID = b.ExitID
			}
			return nil
		},
	}
	return f
}
func (f *roamingFixture) poll() { f.a.step(f.ops); f.now = f.now.Add(5 * time.Second) }

func TestRoamingReturn(t *testing.T) {
	f := roaming(t)
	f.poll()
	if len(f.changes) != 0 {
		t.Fatal("acted before stable")
	}
	f.poll()
	f.poll()
	file := filepath.Join(f.a.store.Dir, "lease-v1.json")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if lease, err := rt.DecodeLease(raw); err != nil || lease.Sequence != 1 || lease.PreserveExit {
		t.Fatal(lease, err)
	}
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.poll()
	if _, err = os.Stat(file); !os.IsNotExist(err) || len(f.changes) != 1 {
		t.Fatal("kept lease or released before stable")
	}
	f.poll()
	if len(f.changes) != 2 || !f.changes[0] || f.changes[1] {
		t.Fatal(f.changes)
	}
}

func TestRoamingNoFallback(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	f.session.TargetOnline = false
	for range 15 {
		f.poll()
	}
	if len(f.changes) != 1 || f.session.SelectedID == "" || f.a.lastAction != "degraded-full" {
		t.Fatal(f.changes, f.a.lastAction)
	}
	f.session.TargetOnline = true
	f.poll()
	if len(f.changes) != 1 || f.a.lastAction != "degraded-full" {
		t.Fatal("expired rules released exit")
	}
}

func TestFailedSelectionDoesNotClaimManualTarget(t *testing.T) {
	f := roaming(t)
	f.fail = true
	f.poll()
	f.poll()
	f.session.SelectedID = "nExampleGateway"
	f.poll()
	own, err := f.a.store.ReadOwnership(uint32(f.a.u.UID))
	if err != nil || own.Phase != "manual-hold" {
		t.Fatal(own, err)
	}
}

func TestRoamingDecisionRaces(t *testing.T) {
	for _, tc := range []string{"preferences", "physical", "short-ttl", "worker-waiting", "manual-target", "manual-other", "expired-during-sync"} {
		t.Run(tc, func(t *testing.T) {
			f := roaming(t)
			f.poll()
			f.a.nextSync = time.Time{}
			switch tc {
			case "worker-waiting":
				f.worker.State = "network-waiting"
			case "manual-target":
				f.session.SelectedID = "nExampleGateway"
			case "manual-other":
				f.session.SelectedID = "nOther"
			case "short-ttl":
				for range 10 {
					f.poll()
				}
				if f.syncs < 3 {
					t.Fatal("next sync after cache expires", f.a.nextSync)
				}
				return
			case "expired-during-sync":
				f.now = f.now.Add(47 * time.Second)
				f.poll()
				f.a.nextSync = time.Time{}
			}
			f.ops.syncRules = func(_ context.Context, u identity.User, o identity.Observation, now time.Time) (ruleservice.SyncResult, error) {
				switch tc {
				case "preferences":
					if _, err := f.a.store.SetPreferences(uint32(u.UID), o, "full", false, 1, now); err != nil {
						t.Fatal(err)
					}
				case "physical":
					f.path.Source = "192.168.77.3"
				case "expired-during-sync":
					f.now = f.now.Add(4 * time.Second)
				}
				return ruleservice.SyncResult{}, errors.New("offline")
			}
			f.poll()
			if len(f.changes) != 0 {
				t.Fatal("stale exit decision", f.changes)
			}
		})
	}
}

func TestRoamingWorkerChangeBeforeSelectionLeavesNoOwnership(t *testing.T) {
	f := roaming(t)
	f.poll()
	change := f.ops.changeExit
	f.ops.changeExit = func(u identity.User, o identity.Observation, id, ip, sel string, selecting bool, ready func() bool) error {
		f.worker.Generation++
		return change(u, o, id, ip, sel, selecting, ready)
	}
	f.poll()
	if _, err := f.a.store.ReadOwnership(uint32(f.a.u.UID)); !os.IsNotExist(err) {
		t.Fatal("aborted check left pending ownership", err)
	}
	f.ops.changeExit = change
	f.poll()
	f.poll()
	if len(f.changes) != 1 || !f.changes[0] {
		t.Fatal("did not resume after fresh samples", f.changes)
	}
}

func TestRoamingManualChangeAfterGap(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	f.now = f.now.Add(time.Hour)
	f.session.SelectedID = "nOther"
	f.poll()
	f.session.SelectedID = ""
	f.poll()
	if len(f.changes) != 1 {
		t.Fatal("replaced manual choice", f.changes)
	}
	if _, err := os.Stat(filepath.Join(f.a.store.Dir, "lease-v1.json")); !os.IsNotExist(err) {
		t.Fatal("lease survived manual change")
	}
	own, err := f.a.store.ReadOwnership(uint32(f.a.u.UID))
	if err != nil || own.Phase != "manual-hold" {
		t.Fatal(own.Phase, err)
	}
}

func TestRoamingManualSwitchWhilePhysicalLinkUnavailable(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	physical := f.ops.physical
	f.ops.physical = func() (identity.PhysicalPath, error) { return identity.PhysicalPath{}, errors.New("DHCP in progress") }
	f.session.SelectedID = "nOther"
	f.poll()
	f.session.SelectedID = "nExampleGateway"
	f.ops.physical = physical
	f.poll()
	f.poll()
	own, err := f.a.store.ReadOwnership(uint32(f.a.u.UID))
	if err != nil || own.Phase != "manual-hold" {
		t.Fatal("ignored observed manual switch", own.Phase, err)
	}
}

func TestRoamingReleaseFailureThenExternalSelection(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.fail = true
	f.poll()
	f.poll()
	uid := uint32(f.a.u.UID)
	if own, err := f.a.store.ReadOwnership(uid); err != nil || own.Phase != "releasing" || len(f.changes) != 2 || f.changes[1] {
		t.Fatal("failed release lost ownership", own.Phase, f.changes, err)
	}
	f.fail = false
	f.session.SelectedID = "nOther"
	f.worker.State = "network-settling"
	f.poll()
	f.worker.State = "observing"
	f.poll()
	f.poll()
	if own, err := f.a.store.ReadOwnership(uid); err != nil || own.Phase != "manual-hold" || len(f.changes) != 2 || f.session.SelectedID != "nOther" {
		t.Fatal("retried release against another exit", own.Phase, f.changes, err)
	}
}

func TestRoamingPreservedExitDuringWake(t *testing.T) {
	f := roaming(t)
	uid := uint32(f.a.u.UID)
	if _, err := f.a.store.SetPreferences(uid, f.session.Observation, rt.PreserveExitMode, false, 1, f.now); err != nil {
		t.Fatal(err)
	}
	f.worker.AllowPreservedExit = true
	f.session.SelectedID = "nExampleGateway"
	file := filepath.Join(f.a.store.Dir, "lease-v1.json")
	for _, gap := range []time.Duration{0, rt.EvidenceLifetime + time.Second} {
		f.now = f.now.Add(gap)
		f.poll()
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("published before second sample")
		}
		f.poll()
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if lease, err := rt.DecodeLease(raw); err != nil || !lease.PreserveExit || !lease.IssuedAt.Equal(f.now.Add(-5*time.Second)) {
			t.Fatal("expected fresh preserved lease", lease, err)
		}
	}
	f.session.SelectedID = "nOther"
	f.poll()
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("preserved lease survived exit switch")
	}
	if _, err := f.a.store.ReadOwnership(uid); !os.IsNotExist(err) || len(f.changes) != 0 {
		t.Fatal("preserved mode claimed an exit")
	}
}

func (f *roamingFixture) choose(t *testing.T, mode string, resume bool) {
	t.Helper()
	uid := uint32(f.a.u.UID)
	p, err := f.a.store.Load(uid, f.session.Observation, f.now)
	if err != nil {
		t.Fatal(err)
	}
	network := ""
	if mode == "direct" {
		network = rt.NetworkKey(f.path.Prefix, f.path.MAC)
	}
	if _, err = f.a.store.ChooseMode(uid, f.session.Observation, mode, network, resume, p.Preferences.Revision, f.now); err != nil {
		t.Fatal(err)
	}
}

func TestOverrideSurvivesDHCPAndWakeUntilDifferentGateway(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	f.choose(t, "direct", false)
	f.poll()
	f.poll()
	if len(f.changes) != 2 || f.changes[1] {
		t.Fatal("did not release", f.changes)
	}
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.now = f.now.Add(17 * time.Second)
	f.path.Source = "192.168.77.3"
	f.poll()
	f.poll()
	uid := uint32(f.a.u.UID)
	check := func(mode string) {
		p, e := f.a.store.Load(uid, f.session.Observation, f.now)
		if e != nil || p.Preferences.Mode != mode {
			t.Fatal(mode, p.Preferences, e)
		}
	}
	check("direct")
	f.path.MAC = ""
	f.poll()
	check("direct")
	f.path.MAC = "02:00:00:00:77:02"
	f.poll()
	check("direct")
	f.poll()
	check("auto")
	f.path.MAC = "02:00:00:00:77:01"
	f.poll()
	f.poll()
	check("auto")
	if len(f.changes) != 2 {
		t.Fatal("changed exit on expired rules", f.changes)
	}
}

func TestPersistentFullAndExplicitExit(t *testing.T) {
	f := roaming(t)
	f.choose(t, "full", true)
	f.poll()
	f.poll()
	f.poll()
	if f.a.lastAction != "full-exit" {
		t.Fatal(f.a.lastAction)
	}
	f.worker.RoutesCleared = false
	f.poll()
	if f.a.lastAction != "degraded-full" {
		t.Fatal(f.a.lastAction)
	}
	f.worker.RoutesCleared = true
	f.ops.dualStack = func(string) bool { return false }
	f.poll()
	if f.a.lastAction != "degraded-full" {
		t.Fatal(f.a.lastAction)
	}
	f.ops.dualStack = func(string) bool { return true }
	f.choose(t, "split", true)
	f.poll()
	if f.a.lastAction != "split lease published" || len(f.changes) != 1 {
		t.Fatal("unnecessary teardown", f.changes)
	}
	f.choose(t, "full", true)
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.now = f.now.Add(time.Hour)
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01", Prefix: "192.168.50.0/24", Source: "192.168.50.8", Interface: "en0"}
	f.poll()
	f.poll()
	if f.a.lastAction != "full-exit" || len(f.changes) != 1 {
		t.Fatal(f.a.lastAction, f.changes)
	}
	f.choose(t, "split", true)
	f.poll()
	if len(f.changes) != 2 || f.changes[1] {
		t.Fatal("home split should release")
	}
}
func TestManualReleaseNeedsExplicitResume(t *testing.T) {
	for _, preselected := range []bool{false, true} {
		f := roaming(t)
		if preselected {
			f.session.SelectedID = "nExampleGateway"
		}
		f.poll()
		f.poll()
		f.poll()
		f.session.SelectedID = ""
		f.poll()
		n := len(f.changes)
		f.choose(t, "full", false)
		f.poll()
		f.poll()
		if len(f.changes) != n || f.a.lastAction != "respect-manual" {
			t.Fatal("lost manual hold")
		}
		f.choose(t, "full", true)
		f.poll()
		if len(f.changes) != n+1 {
			t.Fatal("did not resume")
		}
	}
}
func TestFailedSelectionRetriesWithoutFallback(t *testing.T) {
	f := roaming(t)
	f.choose(t, "full", true)
	f.fail = true
	for range 9 {
		f.poll()
	}
	if len(f.changes) != 3 || f.a.lastAction != "exit retry backoff" {
		t.Fatal(f.changes, f.a.lastAction)
	}
	f.fail = false
	f.now = f.now.Add(90 * time.Second)
	f.poll()
	f.poll()
	f.poll()
	if len(f.changes) != 4 || f.a.lastAction != "full-exit" {
		t.Fatal(f.changes, f.a.lastAction)
	}
}
func TestExitChangeRequiresObservedResult(t *testing.T) {
	f := roaming(t)
	f.choose(t, "full", true)
	f.poll()
	f.poll()
	f.session.TargetConfirmed = false
	f.poll()
	uid := uint32(f.a.u.UID)
	if o, e := f.a.store.ReadOwnership(uid); e != nil || o.Phase != "pending" {
		t.Fatal(o, e)
	}
	f.session.TargetConfirmed = true
	f.poll()
	f.poll()
	f.choose(t, "direct", true)
	f.poll()
	f.session.SelectedID = "nExampleGateway"
	f.poll()
	if o, e := f.a.store.ReadOwnership(uid); e != nil || o.Phase != "releasing" {
		t.Fatal(o, e)
	}
	f.session.SelectedID = ""
	f.poll()
	if _, e := f.a.store.ReadOwnership(uid); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}

func TestBaseOverlapAndReturn(t *testing.T) {
	f := roaming(t)
	f.choose(t, "auto", false)
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01", Prefix: "192.168.50.0/24", Source: "192.168.50.2", Interface: "en0"}
	f.poll()
	f.poll()
	if f.a.location != rt.AtBase || len(f.changes) != 0 {
		t.Fatal(f.a.location, f.changes)
	}
	f.path.MAC = "02:00:00:00:50:02"
	f.poll()
	if f.a.location != rt.Waiting || len(f.changes) != 0 {
		t.Fatal("changed on first sample")
	}
	f.poll()
	f.poll()
	raw, err := os.ReadFile(filepath.Join(f.a.store.Dir, "lease-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	lease, err := rt.DecodeLease(raw)
	if err != nil || !lease.PublicOverlap || lease.PreserveExit || f.a.location != rt.Conflict {
		t.Fatal(lease, err)
	}
	f.path.MAC = "02:00:00:00:50:01"
	f.poll()
	f.poll()
	f.poll()
	if len(f.changes) != 2 || !f.changes[0] || f.changes[1] || f.session.SelectedID != "" || f.a.location != rt.AtBase {
		t.Fatal(f.changes, f.a.location)
	}
}

func TestDelayedSelectionRecovery(t *testing.T) {
	for _, mode := range []string{"full", "auto"} {
		t.Run(mode, func(t *testing.T) {
			f := roaming(t)
			f.choose(t, mode, true)
			f.poll()
			f.poll()
			f.session.TargetConfirmed, f.session.TargetOnline = false, false
			for range 6 {
				f.poll()
			}
			if f.a.owned || f.a.lastAction != "waiting for selected exit" || len(f.changes) != 1 {
				t.Fatal(f.a.owned, f.a.lastAction, f.changes)
			}
			f.session.TargetConfirmed, f.session.TargetOnline = true, true
			f.poll()
			f.poll()
			expected := map[string]string{"auto": "split lease published", "full": "full-exit"}
			if !f.a.owned || f.a.lastAction != expected[mode] || len(f.changes) != 1 {
				t.Fatal(f.a.owned, f.a.lastAction, f.changes)
			}
		})
	}
}

func TestPendingDoesNotClaimUnprovenOrManualSelection(t *testing.T) {
	for _, action := range []string{"released", "other", "restart", "restart-released", "late-first-observation", "command-error"} {
		t.Run(action, func(t *testing.T) {
			f := roaming(t)
			f.choose(t, "full", true)
			f.fail = action == "command-error"
			f.poll()
			f.poll()
			f.session.TargetConfirmed = false
			if action != "late-first-observation" && !f.fail {
				f.poll()
			}
			switch action {
			case "released":
				f.session.SelectedID = ""
				f.poll()
			case "other":
				f.session.SelectedID = "nOther"
				f.poll()
			case "restart", "restart-released":
				f.a = v1Agent{u: f.a.u, store: f.a.store}
				if action == "restart-released" {
					f.session.SelectedID = ""
					f.poll()
					f.poll()
				}
			case "late-first-observation":
				f.now = f.now.Add(time.Minute)
			}
			f.session.SelectedID, f.session.TargetConfirmed = "nExampleGateway", true
			f.poll()
			f.poll()
			if f.a.owned || f.a.lastAction != "respect-manual" || len(f.changes) != 1 {
				t.Fatal(f.a.owned, f.a.lastAction, f.changes)
			}
		})
	}
}

func TestPartialCoverageKeepsAuthorizedLeaseAndExit(t *testing.T) {
	f := roaming(t)
	f.poll()
	f.poll()
	f.poll()
	f.worker.State = "route-partial"
	f.worker.RoutesCleared = false
	f.worker.Coverage = &rt.RouteCoverage{Covered: 1, Conflicts: 1}
	f.poll()
	if !f.a.owned || f.a.lastAction != "split lease published" || len(f.changes) != 1 || f.a.sequence != 2 {
		t.Fatal(f.a.owned, f.a.lastAction, f.changes, f.a.sequence)
	}
	f.worker.State = "route-active"
	f.worker.Coverage = &rt.RouteCoverage{Covered: 2}
	f.poll()
	if f.a.sequence != 3 || len(f.changes) != 1 {
		t.Fatal(f.a.sequence, f.changes)
	}
}

func TestRoamingDisjointLANRespectsManualExit(t *testing.T) {
	for _, selected := range []string{"nExampleGateway", "nOther"} {
		f := roamingWithSamples(t, nil)
		f.choose(t, "auto", false)
		f.session.SelectedID = selected
		f.poll()
		if f.a.location != rt.Waiting {
			t.Fatal("trusted first sample")
		}
		f.poll()
		if f.a.location != rt.Away || f.a.lastAction != "respect-manual" || f.a.owned || len(f.changes) != 0 || f.a.sequence != 0 {
			t.Fatal(selected, f.a.location, f.a.lastAction, f.changes, f.a.sequence)
		}
	}
	f := roamingWithSamples(t, nil)
	f.choose(t, "auto", false)
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.poll()
	f.poll()
	if f.a.location != rt.Waiting || len(f.changes) != 0 {
		t.Fatal("overlap without a trusted entrance allowed automatic selection", f.a.location, f.changes)
	}
}

func TestLocationSurvivesSelectionFailureWithoutGrantingControl(t *testing.T) {
	f := roaming(t)
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.ops.session = func(identity.User, string, string) (identity.Session, error) {
		return identity.Session{}, errors.New("exit status unavailable")
	}
	check := func(loc rt.Location, reason string) {
		t.Helper()
		f.poll()
		a, err := f.a.store.AgentStatus(uint32(f.a.u.UID), f.worker.BindingFingerprint, f.now)
		if err != nil || a.Location != string(loc) || a.LocationReason != reason || a.PhysicalPrefix != f.path.Prefix ||
			a.Owned || a.State != "selection unavailable" || len(f.changes) != 0 || f.a.sequence != 0 {
			t.Fatalf("location %q/%q, status %q, error %v", a.Location, a.LocationReason, a.State, err)
		}
	}
	check(rt.Waiting, "physical-settling")
	check(rt.AtBase, "entrance-match")
	f.path.MAC = "02:00:00:00:50:02"
	check(rt.Waiting, "physical-settling")
	check(rt.Conflict, "gateway-mismatch")
	f.path.Source = "192.168.50.9"
	check(rt.Waiting, "physical-settling")
	f.now = f.now.Add(time.Hour)
	check(rt.Waiting, "physical-settling")
}

func TestOverrideFollowsMACAndPrefixOnly(t *testing.T) {
	f := roaming(t)
	f.choose(t, "direct", false)
	for _, p := range []struct{ gw, src, prefix, mode string }{
		{"192.168.77.8", "192.168.77.2", "192.168.77.0/24", "direct"},
		{"192.168.77.8", "192.168.77.9", "192.168.77.0/24", "direct"},
		{"192.168.77.8", "192.168.77.9", "192.168.77.0/25", "auto"},
	} {
		f.path.Gateway, f.path.Source, f.path.Prefix = p.gw, p.src, p.prefix
		f.poll()
		f.poll()
		got, e := f.a.store.Load(uint32(f.a.u.UID), f.session.Observation, f.now)
		if e != nil || got.Preferences.Mode != p.mode {
			t.Fatal(p, got.Preferences, e)
		}
	}
}
func TestResumeCannotCrossObservedManualSelection(t *testing.T) {
	f := roaming(t)
	f.session.SelectedID = "nOther"
	f.poll()
	f.session.SelectedID = ""
	f.poll()
	f.choose(t, "auto", true)
	f.session.SelectedID = "nOther"
	f.poll()
	f.session.SelectedID = ""
	f.poll()
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.poll()
	f.poll()
	if len(f.changes) != 0 || f.a.lastAction != "respect-manual" {
		t.Fatal(f.changes, f.a.lastAction)
	}
}
func TestOrdinaryUpgradeInvalidatesTakeover(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		f := roaming(t)
		consent(t, f)
		if claimed {
			f.poll()
			if !f.a.owned {
				t.Fatal("not owned")
			}
		}
		f.a = v1Agent{u: f.a.u, store: f.a.store}
		f.worker.Epoch++
		f.poll()
		f.poll()
		r, e := f.a.store.ReadOwnership(uint32(f.a.u.UID))
		if e != nil || r.Phase != "manual-hold" || f.a.owned || f.a.takeoverOffer == "" || len(f.changes) != 0 {
			t.Fatal(claimed, r, e, f.a.lastAction)
		}
	}
}

func TestOfflineReleaseByDirectAndReturnOnly(t *testing.T) {
	for _, tc := range []string{"direct", "return", "other", "failure"} {
		f := roaming(t)
		f.poll()
		f.poll()
		f.poll()
		f.session.TargetConfirmed = false
		f.session.TargetOnline = false
		f.session.TargetOffered = false
		switch tc {
		case "other":
			f.session.SelectedID = "nOther"
			fallthrough
		case "direct":
			f.choose(t, "direct", false)
		case "return":
			f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
		}
		f.poll()
		f.poll()
		want := 1
		if tc == "direct" || tc == "return" {
			want = 2
		}
		if len(f.changes) != want || want == 2 && f.changes[1] {
			t.Fatal(tc, f.changes)
		}
	}
}

func TestDynamicGatewayDisputesOldProbeAcrossRestart(t *testing.T) {
	f := roaming(t)
	uid := uint32(f.a.u.UID)
	p, e := f.a.store.Load(uid, f.session.Observation, f.now)
	if e != nil {
		t.Fatal(e)
	}
	next := p
	next.Base.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: f.now.Unix(), Complete: true, RouterPin: strings.Repeat("a", 64), ProbeRouter: p.Base.Samples[0].Gateway}
	sample := p.Base.Samples[0]
	sample.CIDR, sample.Role, sample.Source = p.Base.LAN[0], "lan", "dhcp"
	next.Base.Samples = []contract.NetworkSample{sample}
	if e = f.a.store.ReplaceUninstalled(uid, f.session.Observation, p, next, f.now, func() bool { return false }); e != nil {
		t.Fatal(e)
	}
	f.worker.BindingFingerprint, _ = rt.ProfileFingerprint(next.Base, next.Binding)
	away := f.path
	f.path = identity.PhysicalPath{Gateway: "192.168.50.99", MAC: sample.MAC, Prefix: sample.CIDR, Source: "192.168.50.8", Interface: "en0"}
	f.poll()
	f.poll()
	if f.a.location != rt.AtBase || f.a.locationReason != "entrance-match" || len(f.changes) != 0 {
		t.Fatal(f.a.location, f.changes)
	}
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.path = away
	f.poll()
	f.poll()
	a, e := f.a.store.AgentStatus(uid, f.worker.BindingFingerprint, f.now)
	if e != nil || !a.RouterDisputed || a.Location != "away" {
		t.Fatal(a, e)
	}
}

func TestOldAddressKeyDoesNotProveCurrentNetwork(t *testing.T) {
	f := roaming(t)
	h := sha256.Sum256([]byte(f.path.Gateway + "|" + f.path.MAC))
	uid := uint32(f.a.u.UID)
	if _, e := f.a.store.ChooseMode(uid, f.session.Observation, "direct", hex.EncodeToString(h[:]), false, 1, f.now); e != nil {
		t.Fatal(e)
	}
	f.poll()
	f.poll()
	p, e := f.a.store.Load(uid, f.session.Observation, f.now)
	if e != nil || p.Preferences.DirectNetwork != "" || p.Preferences.Mode != "auto" || len(f.changes) != 0 {
		t.Fatal(p.Preferences, e, f.changes)
	}
}
