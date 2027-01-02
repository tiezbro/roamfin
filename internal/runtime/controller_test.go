package runtime

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/rulesource"
)

type fakeSink struct {
	last            Candidate
	applies, clears int
	fail            bool
}

func (f *fakeSink) Apply(v Candidate) error {
	f.last = v
	f.applies++
	if f.fail {
		return errors.New("apply failed")
	}
	return nil
}
func (f *fakeSink) Clear() error { f.clears++; return nil }
func TestControllerPersistentSequenceAndClear(t *testing.T) {
	f := setup(t)
	s := &fakeSink{}
	var floor Gate
	c := Controller{Floor: Gate{Epoch: 2}, Sink: s, Persist: func(g Gate) error { floor = g; return nil }}
	raw, e := f.lease.Encode()
	if e != nil {
		t.Fatal(e)
	}
	tick := func(c *Controller) error { return c.Tick(f.a, f.base, f.b, f.o, f.l, raw, f.wire, f.now) }
	if e = tick(&c); e != nil || floor.Sequence != 1 || s.applies != 1 {
		t.Fatal(e, floor, s)
	}
	if e = tick(&c); e != nil || s.applies != 1 {
		t.Fatal("same lease churn", e, s)
	}
	// A restarted controller cannot replay the last accepted lease.
	restart := Controller{Floor: floor, Sink: s, Persist: c.Persist}
	if e = tick(&restart); e == nil || s.clears == 0 {
		t.Fatal("restart replay", e)
	}
	f.lease.Sequence++
	raw, _ = f.lease.Encode()
	if e = tick(&restart); e != nil {
		t.Fatal(e)
	}
	f.now = f.now.Add(time.Minute)
	if e = tick(&restart); e == nil || s.clears < 2 {
		t.Fatal("expired evidence retained routes")
	}
}
func TestControllerPersistBeforeApply(t *testing.T) {
	f := setup(t)
	s := &fakeSink{}
	c := Controller{Floor: Gate{Epoch: 2}, Sink: s, Persist: func(Gate) error { return errors.New("disk full") }}
	raw, _ := f.lease.Encode()
	if e := c.Tick(f.a, f.base, f.b, f.o, f.l, raw, f.wire, f.now); e == nil || s.applies != 0 || s.clears != 1 {
		t.Fatal("route applied without durable floor", e)
	}
}

func TestSignedSplitFromCIDRToRouteSink(t *testing.T) {
	f := setup(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.a.PublisherKey, f.b.PublisherKey = pub, pub
	// A mixed-family input must not silently become an IPv4 policy.
	direct := []byte("1.1.1.0/24\n198.18.0.0/15\n100.64.0.0/10\n10.0.0.0/8\n")
	if _, err = rulesource.FromCIDR(f.base.ID, 1, f.now, time.Minute, append(direct, []byte("2001:db8::/32\n")...), nil); err == nil {
		t.Fatal("IPv6 silently ignored")
	}
	r, err := rulesource.FromCIDR(f.base.ID, 1, f.now, time.Minute, direct, []byte("1.1.1.64/26\n"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := contract.SignRules(r, key, f.now)
	if err != nil {
		t.Fatal(err)
	}
	lease := NewLease(f.a.PolicyEpoch, 1, f.l.Generation, f.base.ID, f.b.DeviceID, f.base.ExitID, r.Revision, r.Digest, f.now)
	raw, err := lease.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{}
	c := Controller{Floor: Gate{Epoch: f.a.PolicyEpoch}, Sink: sink, Persist: func(Gate) error { return nil }}
	tick := func() error { return c.Tick(f.a, f.base, f.b, f.o, f.l, raw, wire, f.now) }
	if err = tick(); err != nil {
		t.Fatal(err)
	}
	if sink.applies != 1 || !slices.Equal(sink.last.Prefixes, []string{"1.1.1.0/26", "1.1.1.128/25"}) {
		t.Fatal("unexpected route set", sink.last.Prefixes)
	}
	if !sink.last.ValidAt(f.now) || sink.last.ValidAt(f.now.Add(-time.Nanosecond)) || sink.last.ValidAt(f.now.Add(EvidenceLifetime)) {
		t.Fatal("candidate outside its wall-clock authorization interval")
	}
	f.l.DefaultTailscale = false
	if err = tick(); err == nil || sink.clears != 1 {
		t.Fatal("lost tunnel did not clear owned routes")
	}
	f.l.DefaultTailscale = true
	if err = tick(); err == nil || sink.applies != 1 {
		t.Fatal("reused pre-switch lease")
	}
}

func TestSameContentRenewalDuringActiveLease(t *testing.T) {
	f := setup(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	f.a.PublisherKey, f.b.PublisherKey = pub, pub
	s := contract.RuleSnapshot{Schema: 1, BaseID: f.base.ID, Revision: 4, Issued: f.now.Unix() - 1, Expires: f.now.Unix() + 60, Source: "cidr-file", Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
	s.Digest = s.ContentDigest()
	sink := &fakeSink{}
	c := Controller{Floor: Gate{Epoch: 2}, Sink: sink, Persist: func(Gate) error { return nil }}
	tick := func() error {
		wire, err := contract.SignRules(s, key, f.now)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := f.lease.Encode()
		return c.Tick(f.a, f.base, f.b, f.o, f.l, raw, wire, f.now)
	}
	if err := tick(); err != nil {
		t.Fatal(err)
	}
	s.Revision++
	s.Expires += 60
	if err := tick(); err != nil || c.Floor.Revision != 4 || sink.clears != 0 {
		t.Fatal("renewal interrupted still authorized lease", err)
	}
	f.lease.Sequence++
	f.lease.RulesRevision++
	if err := tick(); err != nil || c.Floor.Revision != 5 || sink.applies != 1 {
		t.Fatal("renewal reapplied routes", err)
	}
	s.Revision++
	s.Direct = []string{"8.8.8.0/24"}
	s.Digest = s.ContentDigest()
	if err := tick(); err == nil || sink.clears != 1 {
		t.Fatal("changed rules bypassed lease")
	}
}

func TestPendingLeaseRenewalRequiresBothSnapshotsAndIndependentEvidence(t *testing.T) {
	for _, tc := range []string{
		"expired original", "expired renewal", "invalid signature", "other publisher", "other base",
		"changed content", "same revision", "older revision", "wrong digest", "unseen revision",
		"mutated replay", "stale sequence", "expired lease", "wrong generation", "lost exit",
		"changed link", "clock rollback", "restart", "persist failure",
	} {
		t.Run(tc, func(t *testing.T) {
			f := setup(t)
			pub, key, _ := ed25519.GenerateKey(nil)
			f.a.PublisherKey, f.b.PublisherKey = pub, pub
			s := contract.RuleSnapshot{Schema: 1, BaseID: f.base.ID, Revision: 4, Issued: f.now.Unix(), Expires: f.now.Unix() + 9, Source: "cidr-file", Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
			s.Digest = s.ContentDigest()
			sign := func() []byte {
				t.Helper()
				wire, e := contract.SignRules(s, key, time.Unix(s.Issued, 0))
				if e != nil {
					t.Fatal(e)
				}
				return wire
			}
			sink := &fakeSink{}
			c := Controller{Floor: Gate{Epoch: 2}, Sink: sink, Persist: func(Gate) error { return nil }}
			tick := func(wire []byte) error {
				t.Helper()
				raw, e := f.lease.Encode()
				if e != nil {
					t.Fatal(e)
				}
				return c.Tick(f.a, f.base, f.b, f.o, f.l, raw, wire, f.now)
			}
			f.lease.Sequence = 2
			if e := tick(sign()); e != nil {
				t.Fatal(e)
			}
			f.lease.Sequence++
			f.now = f.now.Add(3 * time.Second)
			s.Revision++
			s.Expires += 60
			switch tc {
			case "expired original":
				f.now = f.now.Add(6 * time.Second)
			case "expired renewal":
				s.Expires = f.now.Unix()
			case "other publisher":
				_, key, _ = ed25519.GenerateKey(nil)
			case "other base":
				s.BaseID = "00000000000000000000000000000002"
			case "changed content":
				s.Direct = []string{"8.8.8.0/24"}
				s.Digest = s.ContentDigest()
			case "same revision":
				s.Revision = 4
			case "older revision":
				s.Revision = 3
			case "wrong digest":
				f.lease.RulesDigest = "wrong"
			case "unseen revision":
				f.lease.RulesRevision = 3
			case "mutated replay":
				f.lease.Sequence = 2
				f.lease.ExpiresAt = f.lease.ExpiresAt.Add(-time.Second)
			case "stale sequence":
				f.lease.Sequence = 1
			case "expired lease":
				f.lease.ExpiresAt = f.now
			case "wrong generation":
				f.l.Generation++
			case "lost exit":
				f.l.ExitOnline = false
			case "changed link":
				f.l.Gateway = "1.1.1.1"
				f.l.Source = "1.1.1.2"
				f.l.Prefix = "1.1.1.0/24"
			case "clock rollback":
				f.now = f.now.Add(-4 * time.Second)
				s.Issued = f.now.Unix()
				f.lease.IssuedAt = f.now
				f.l.ObservedAt = f.now
			case "restart":
				c = Controller{Floor: c.Floor, Sink: sink, Persist: c.Persist}
			case "persist failure":
				c.Persist = func(Gate) error { return errors.New("full") }
			}
			wire := sign()
			if tc == "invalid signature" {
				wire[len(wire)-5] ^= 1
			}
			before := c.Floor
			if err := tick(wire); err == nil || c.Floor != before || sink.applies != 1 || sink.clears != 1 {
				t.Fatalf("accepted unauthorized renewal: %v, floor=%+v, sink=%+v", err, c.Floor, sink)
			}
		})
	}
}

func TestTeamTransportControllerAppliesAndFailsClosed(t *testing.T) {
	f := setup(t)
	f.base.RuleEndpoint = "http://100.101.102.1:18443/v1/rules"
	f.o.StableID = "control-scoped-identity"
	f.o.ControlBound = true
	f.b.TailnetID = f.o.BindingID(true)
	f.a.TailnetID = f.b.TailnetID
	var e error
	f.a.BaseDigest, e = BaseDigest(f.base)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := f.lease.Encode()
	if e != nil {
		t.Fatal(e)
	}
	s := &fakeSink{}
	c := Controller{Floor: Gate{Epoch: f.a.PolicyEpoch}, Sink: s, Persist: func(Gate) error { return nil }}
	tick := func() error { return c.Tick(f.a, f.base, f.b, f.o, f.l, raw, f.wire, f.now) }
	if e = tick(); e != nil || s.applies != 1 || len(s.last.Prefixes) == 0 {
		t.Fatal("new authorization failed to reach route sink", e)
	}
	f.now = f.now.Add(time.Second)
	f.l.ObservedAt = f.now
	f.lease.Sequence++
	f.lease.IssuedAt = f.now
	f.lease.ExpiresAt = f.now.Add(30 * time.Second)
	raw, _ = f.lease.Encode()
	f.o.StableID = "different-control"
	if e = tick(); e == nil || s.clears == 0 {
		t.Fatal("wrong authority retained route", e)
	}
}
