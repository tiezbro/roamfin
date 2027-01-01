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
