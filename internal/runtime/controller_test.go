package runtime

import (
	"errors"
	"testing"
	"time"
)

type fakeSink struct {
	applies, clears int
	fail            bool
}

func (f *fakeSink) Apply(_ Candidate) error {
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
