package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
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
	f := &roamingFixture{a: v1Agent{u: u, store: store}, now: time.Now().UTC(), session: identity.Session{Observation: o, TargetOffered: true, TargetOnline: true, DNSReady: true}}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const base = "00000000000000000000000000000001"
	b := contract.BaseNetwork{Schema: 1, ID: base, Name: "Test", Engine: "cidr-file", LAN: []string{"192.168.50.0/24"}, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Samples: []contract.NetworkSample{{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01"}}}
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
	f.worker = rt.WorkerStatus{Protocol: 1, Epoch: 1, Generation: 1, BindingFingerprint: fp, State: "observing"}
	f.path = identity.PhysicalPath{Gateway: "192.168.77.1", Source: "192.168.77.2", Prefix: "192.168.77.0/24", MAC: "02:00:00:00:77:01", Interface: "en0"}
	f.ops = agentOps{
		now:      func() time.Time { return f.now },
		local:    func() (identity.User, identity.Observation, error) { return u, o, nil },
		worker:   func(now time.Time) (rt.WorkerStatus, error) { f.worker.ObservedAt = now; return f.worker, nil },
		session:  func(identity.User, string, string) (identity.Session, error) { return f.session, nil },
		physical: func() (identity.PhysicalPath, error) { return f.path, nil },
		tunnel:   func(string) bool { return f.session.SelectedID == b.ExitID },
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

func TestRoamingFailedReselection(t *testing.T) {
	f := roaming(t)
	if _, err := f.a.store.SetPreferences(uint32(f.a.u.UID), f.session.Observation, "auto", true, 1, f.now); err != nil {
		t.Fatal(err)
	}
	f.poll()
	f.poll()
	// An explicit fallback releases the first selection. Its confirmation
	// window must not carry over into the failed retry.
	f.session.TargetOnline = false
	f.poll()
	f.session.TargetOnline = true
	f.fail = true
	f.poll()
	if len(f.changes) != 3 || !f.changes[0] || f.changes[1] || !f.changes[2] {
		t.Fatal(f.changes)
	}
	f.session.SelectedID = "nExampleGateway"
	f.poll()
	own, err := f.a.store.ReadOwnership(uint32(f.a.u.UID))
	if err != nil || own.Phase != "manual-hold" {
		t.Fatal("claimed manual exit after failure", own.Phase, err)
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
					if _, err := f.a.store.SetPreferences(uint32(u.UID), o, "direct", false, 1, now); err != nil {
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
	if own, err := f.a.store.ReadOwnership(uid); err != nil || own.Phase != "owned" || len(f.changes) != 2 || f.changes[1] {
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
