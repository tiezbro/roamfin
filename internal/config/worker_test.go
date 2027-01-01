//go:build darwin || linux

package config

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type recordingSink struct{ applies, clears int }

func (s *recordingSink) Apply(rt.Candidate) error { s.applies++; return nil }
func (s *recordingSink) Clear() error             { s.clears++; return nil }

func TestWorkerRenewalWithUnconsumedLease(t *testing.T) {
	store, home, uid := changeStore(t)
	now, o := time.Unix(1000000, 0), identityFixture()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	team := demo(now)
	team.Samples = []contract.NetworkSample{{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01"}}
	wire, err := contract.SignTeam(team, key, now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.AcceptTeam(wire, pub, demoID, uid, o, now)
	if err != nil {
		t.Fatal(err)
	}
	a := changeAttestation(t, p, 2)
	link := rt.LinkEvidence{Gateway: "192.168.77.1", MAC: "02:00:00:00:77:01", Source: "192.168.77.2", Prefix: "192.168.77.0/24", Interface: "en0", Generation: 1, ObservedAt: now, Stable: true, DefaultTailscale: true, ExitOnline: true, ExitID: team.ExitID, ExitIPv4: team.ExitIPv4}
	cache := contract.Cache{Dir: store.Dir, BaseID: demoID, Publisher: pub}
	r := contract.RuleSnapshot{Schema: 1, BaseID: demoID, Source: "cidr-file", Issued: now.Unix() - 1, Expires: now.Unix() + 10, Direct: []string{"1.1.1.0/24"}, Exceptions: []string{}}
	r.Digest = r.ContentDigest()
	publish := func(rev uint64) {
		t.Helper()
		r.Revision = rev
		signed, err := contract.SignRules(r, key, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cache.Accept(signed, now); err != nil {
			t.Fatal(err)
		}
	}
	write := func(seq uint64) {
		t.Helper()
		lease := rt.NewLease(a.PolicyEpoch, seq, link.Generation, demoID, o.DeviceID, team.ExitID, r.Revision, r.Digest, now)
		lease.PreferenceRevision = p.Preferences.Revision
		raw, err := lease.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err = store.WriteLease(uid, raw); err != nil {
			t.Fatal(err)
		}
	}
	sink := &recordingSink{}
	var persisted rt.Gate
	c := rt.Controller{Floor: rt.Gate{Epoch: a.PolicyEpoch}, Sink: sink, Persist: func(g rt.Gate) error { persisted = g; return nil }}
	check := func(seq, rev uint64) {
		t.Helper()
		input, err := readWorkerInput(home, uid, o, now)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Tick(a, input.Profile.Base, input.Profile.Binding, o, link, input.Lease, input.SignedRules, now)
		if err != nil || persisted.Sequence != seq || persisted.Revision != rev || sink.clears != 0 || sink.applies != 1 {
			t.Fatalf("want sequence %d revision %d without route churn, got %+v sink %+v: %v", seq, rev, persisted, sink, err)
		}
	}
	publish(4)
	write(1)
	check(1, 4)
	originalDeadline := c.ActiveUntil()
	// The agent has published N+1 against R. Its next sync atomically
	// replaces R before the worker sees N+1 or the agent writes N+2.
	now = now.Add(2 * time.Second)
	write(2)
	r.Expires += 60
	publish(5)
	check(2, 4)
	check(2, 4)
	if c.ActiveUntil() != originalDeadline {
		t.Fatal("renewal extended the original snapshot deadline")
	}
	write(3)
	check(3, 5)
	if c.ActiveUntil() <= originalDeadline {
		t.Fatal("matched successor never took effect")
	}
	// A publisher can also shorten a window. Status and a blocking
	// apply must not outlive either of the two validated snapshots.
	write(4)
	r.Expires = now.Unix() + 1
	publish(6)
	check(4, 5)
	if c.ActiveUntil() != r.Expires {
		t.Fatal("renewal exceeded shorter successor deadline")
	}
}
