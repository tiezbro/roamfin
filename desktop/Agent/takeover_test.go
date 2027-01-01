package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func consent(t *testing.T, f *roamingFixture) {
	t.Helper()
	f.session.SelectedID = "nExampleGateway"
	f.poll()
	f.poll()
	uid := uint32(f.a.u.UID)
	a, err := f.a.store.AgentStatus(uid, f.worker.BindingFingerprint, f.now)
	if err != nil || a.State != "respect-manual" || a.TakeoverOffer == "" || a.Owned || len(f.changes) != 0 {
		t.Fatal("no safe offer", a.State, err)
	}
	if _, err = f.a.store.ConfirmTakeover(uid, f.session.Observation, a.Revision, a.TakeoverOffer, f.worker.Epoch, f.now); err != nil {
		t.Fatal(err)
	}
}

func TestTakeoverRoaming(t *testing.T) {
	f := roaming(t)
	consent(t, f)
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.poll()
	if f.a.owned || f.a.sequence != 0 {
		t.Fatal("claimed before stable")
	}
	f.poll()
	if !f.a.owned || len(f.changes) != 0 || f.a.sequence != 1 {
		t.Fatal("existing exit was not reused", f.a.lastAction, f.changes)
	}
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.now = f.now.Add(18 * time.Second)
	f.poll()
	f.poll()
	if !f.a.owned || len(f.changes) != 0 || f.a.lastAction != "split lease published" {
		t.Fatal("restart", f.a.lastAction)
	}
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.poll()
	f.poll()
	if len(f.changes) != 1 || f.changes[0] {
		t.Fatal("expected one release at Base", f.changes)
	}
	f.poll()
	f.session.SelectedID = "nExampleGateway"
	f.poll()
	if f.a.owned || f.a.lastAction != "respect-manual" || len(f.changes) != 1 {
		t.Fatal("consent replayed after release")
	}
}

func TestTakeoverWaitAndRevocation(t *testing.T) {
	for _, cause := range []string{"rules", "location", "offline", "offered", "tunnel", "dns", "status", "worker", "cleared", "changed", "race", "revision", "epoch", "lost-record", "identity", "sleep", "cancel"} {
		t.Run(cause, func(t *testing.T) {
			f := roamingWithSamples(t, nil)
			consent(t, f)
			oldOps, oldSession, worker, path := f.ops, f.session, f.worker, f.path
			uid := uint32(f.a.u.UID)
			retry := true
			cache := filepath.Join(f.a.store.Dir, "rules-cache.json")
			switch cause {
			case "rules":
				if e := os.Rename(cache, cache+".old"); e != nil {
					t.Fatal(e)
				}
			case "location":
				f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
			case "offline":
				f.session.TargetOnline = false
			case "offered":
				f.session.TargetOffered = false
			case "dns":
				f.session.DNSReady = false
			case "status":
				f.session.TargetConfirmed = false
			case "tunnel":
				f.ops.tunnel = func(string) bool { return false }
			case "worker":
				f.worker.State = "network-settling"
			case "identity":
				f.ops.local = func() (identity.User, identity.Observation, error) {
					return f.a.u, identity.Observation{}, os.ErrNotExist
				}
			case "sleep":
				f.now = f.now.Add(20 * time.Second)
			case "cleared", "changed", "race", "revision", "epoch", "lost-record", "cancel":
				retry = false
				switch cause {
				case "cleared":
					f.session.SelectedID = ""
				case "changed":
					f.session.SelectedID = "nOther"
				case "race":
					calls := 0
					f.ops.session = func(identity.User, string, string) (identity.Session, error) {
						calls++
						if calls == 2 {
							f.session.SelectedID = "nOther"
						}
						return f.session, nil
					}
				case "revision":
					f.choose(t, "auto", false)
				case "epoch":
					f.worker.Epoch++
				case "lost-record":
					if e := f.a.store.RemoveOwnership(uid); e != nil {
						t.Fatal(e)
					}
				case "cancel":
					p, _ := f.a.store.Load(uid, f.session.Observation, f.now)
					if _, e := f.a.store.CancelTakeover(uid, f.session.Observation, p.Preferences.Revision, p.Preferences.Takeover, f.now); e != nil {
						t.Fatal(e)
					}
				}
			}
			f.poll()
			if f.a.owned || f.a.sequence != 0 || len(f.changes) != 0 {
				t.Fatal("claimed despite missing or changed evidence", f.a.lastAction)
			}
			if cause == "rules" {
				if e := os.Rename(cache+".old", cache); e != nil {
					t.Fatal(e)
				}
			}
			f.ops, f.session, f.worker, f.path = oldOps, oldSession, worker, path
			f.a = v1Agent{u: f.a.u, store: f.a.store}
			f.poll()
			f.poll()
			if f.a.owned != retry || (f.a.sequence > 0) != retry || len(f.changes) != 0 {
				t.Fatal("unexpected recovery", f.a.lastAction, f.changes)
			}
			f.session.SelectedID = ""
			f.poll()
			f.poll()
			if f.a.owned || len(f.changes) != 0 || f.a.lastAction != string(rt.RespectManual) {
				t.Fatal("reclaimed after manual release")
			}
		})
	}
}

func TestTakeoverLostHoldAndManualClearNeverSelect(t *testing.T) {
	f := roaming(t)
	consent(t, f)
	if e := f.a.store.RemoveOwnership(uint32(f.a.u.UID)); e != nil {
		t.Fatal(e)
	}
	f.session.SelectedID = ""
	f.poll()
	f.poll()
	if f.a.owned || len(f.changes) != 0 || f.a.lastAction != "respect-manual" {
		t.Fatal("missing consent record reselected exit", f.changes)
	}
}

func TestTakeoverReentersAutomaticManagement(t *testing.T) {
	f := roaming(t)
	away := f.path
	consent(t, f)
	f.poll()
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:01", Interface: "en0"}
	f.poll()
	f.poll()
	f.poll()
	f.path = away
	f.poll()
	f.poll()
	f.poll()
	if !f.a.owned || len(f.changes) != 2 || f.changes[0] || !f.changes[1] || f.a.lastAction != "split lease published" {
		t.Fatal("did not resume authorized roaming", f.changes, f.a.lastAction)
	}
}

func TestTakeoverDeclinedDuringFinalCheck(t *testing.T) {
	f := roaming(t)
	consent(t, f)
	initial := f.ops.worker
	calls := 0
	f.ops.worker = func(now time.Time) (rt.WorkerStatus, error) {
		calls++
		if calls == 2 {
			uid := uint32(f.a.u.UID)
			p, err := f.a.store.Load(uid, f.session.Observation, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.a.store.CancelTakeover(uid, f.session.Observation, p.Preferences.Revision, p.Preferences.Takeover, now); err != nil {
				t.Fatal(err)
			}
		}
		return initial(now)
	}
	f.poll()
	f.poll()
	if f.a.owned || f.a.sequence != 0 || len(f.changes) != 0 || f.a.lastAction != "respect-manual" {
		t.Fatal("replayed concurrent cancellation")
	}
}

func TestTakeoverLegacyHoldAndPublicOverlap(t *testing.T) {
	f := roaming(t)
	uid := uint32(f.a.u.UID)
	// Canonical pre-takeover hold, with neither nonce nor consent.
	legacy := config.Ownership{BindingFingerprint: f.worker.BindingFingerprint, ExitID: "nExampleGateway", PreferenceRevision: 1, Phase: "manual-hold"}
	if err := f.a.store.WriteOwnership(uid, legacy); err != nil {
		t.Fatal(err)
	}
	f.path = identity.PhysicalPath{Gateway: "192.168.50.1", Source: "192.168.50.2", Prefix: "192.168.50.0/24", MAC: "02:00:00:00:50:02", Interface: "en0"}
	consent(t, f)
	f.poll()
	raw, err := os.ReadFile(filepath.Join(f.a.store.Dir, "lease-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := rt.DecodeLease(raw)
	if err != nil || !l.PublicOverlap || l.PreserveExit || l.PreferenceRevision != 2 || f.a.location != rt.Conflict || len(f.changes) != 0 {
		t.Fatal("unscoped overlap", l, err)
	}
	f.session.SelectedID = "nOther"
	f.poll()
	f.session.SelectedID = "nExampleGateway"
	f.a = v1Agent{u: f.a.u, store: f.a.store}
	f.poll()
	f.poll()
	if f.a.owned || len(f.changes) != 0 || f.a.lastAction != "respect-manual" {
		t.Fatal("re-adopted after a manual change")
	}
	if _, err = os.Stat(filepath.Join(f.a.store.Dir, "lease-v1.json")); !os.IsNotExist(err) {
		t.Fatal("lease survived manual change")
	}
}

func TestTakeoverFinalEvidence(t *testing.T) {
	for _, cause := range []string{"worker", "physical", "sleep", "changed-selection", "identity"} {
		t.Run(cause, func(t *testing.T) {
			f := roaming(t)
			consent(t, f)
			original := f.ops
			calls := 0
			switch cause {
			case "worker", "sleep":
				f.ops.worker = func(now time.Time) (rt.WorkerStatus, error) {
					calls++
					if calls == 2 {
						if cause == "worker" {
							f.worker.Generation++
						} else {
							f.now = f.now.Add(time.Hour)
						}
					}
					return original.worker(now)
				}
			case "physical":
				f.ops.physical = func() (identity.PhysicalPath, error) {
					calls++
					if calls == 2 {
						f.path.MAC = "02:00:00:00:77:02"
					}
					return f.path, nil
				}
			case "identity", "changed-selection":
				f.ops.session = func(identity.User, string, string) (identity.Session, error) {
					calls++
					s := f.session
					if calls == 2 {
						if cause == "changed-selection" {
							return identity.Session{}, identity.ErrSelectionChanged
						}
						s.Observation.DeviceID = "nOther"
					}
					return s, nil
				}
			}
			f.poll()
			if calls < 2 || f.a.owned || f.a.sequence != 0 || len(f.changes) != 0 {
				t.Fatal("accepted stale claim", cause, f.a.lastAction)
			}
		})
	}
}

func TestTakeoverDiscardsContradictedPair(t *testing.T) {
	f := roaming(t)
	consent(t, f)
	original, n := f.ops.physical, 0
	f.ops.physical = func() (identity.PhysicalPath, error) {
		p := f.path
		n++
		if n == 2 {
			p.MAC = "02:00:00:00:77:02"
		}
		return p, nil
	}
	f.poll()
	if f.a.location != rt.Waiting || f.a.owned || f.a.sequence != 0 {
		t.Fatal("contradicted physical location published")
	}
	f.ops.physical = original
	f.poll()
	if f.a.location != rt.Waiting || f.a.owned || f.a.sequence != 0 {
		t.Fatal("reused an observation preceding a network change")
	}
	f.poll()
	if f.a.location != rt.Away || !f.a.owned || f.a.sequence != 1 {
		t.Fatal("did not retry with two fresh observations")
	}
}
