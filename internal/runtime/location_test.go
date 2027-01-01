package runtime

import (
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

func identityFixture(t *testing.T) fixture {
	t.Helper()
	f := setup(t)
	f.base.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: f.now.Add(-time.Hour).Unix(), Complete: true}
	f.base.LAN = append(f.base.LAN, "192.168.51.0/24")
	for i := range f.base.Samples {
		s := &f.base.Samples[i]
		s.Role, s.Source, s.CIDR = "lan", "physical", f.base.LAN[i]
	}
	f.a.BaseDigest, _ = BaseDigest(f.base)
	return f
}

func TestResolveLocation(t *testing.T) {
	f := identityFixture(t)
	check := func(location Location, reason string) {
		t.Helper()
		want := LocationResult{Location: location, Reason: reason}
		if got := ResolveLocation(f.base, f.b.Role, f.l, f.now); got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	check(Away, "disjoint-lan")
	f.l.ExitID, f.l.ExitIPv4, f.l.ExitOnline, f.l.DefaultTailscale = "", "", false, false
	check(Away, "disjoint-lan")
	f.base.Identity.Complete = false
	check(Waiting, "lan-incomplete")
	f.l.Gateway, f.l.MAC = f.base.Samples[1].Gateway, f.base.Samples[1].MAC
	f.l.Prefix, f.l.Source = f.base.LAN[1], "192.168.51.10"
	check(AtBase, "entrance-match")
	f.l.Prefix = "192.168.50.0/23"
	check(Conflict, "prefix-mismatch")
	f.l.Prefix = f.base.LAN[1]
	f.l.MAC = "02:00:00:00:51:ff"
	check(Conflict, "gateway-mismatch")
	f.l.Gateway = "192.168.51.3"
	check(Conflict, "lan-overlap")
	f.base.Samples = f.base.Samples[:1]
	check(Waiting, "entrance-missing")
	f.base.Identity.Complete = true
	check(Waiting, "entrance-missing")
	f.l.Stable = false
	check(Waiting, "physical-settling")
	f.l.Stable = true
	f.l.Source = "2001:db8::5"
	check(Waiting, "physical-unavailable")
	f.l.Source = "192.168.51.10"
	f.base.Samples[0].Role = "wan"
	check(Waiting, "identity-invalid")
}

func TestWorkerUsesAttestedIdentityAndOwnLocation(t *testing.T) {
	f := identityFixture(t)
	if _, err := f.authorize(&Gate{Epoch: 2}); err != nil {
		t.Fatal(err)
	}
	f.base.Identity.Revision++
	if _, err := f.authorize(&Gate{Epoch: 2}); err == nil {
		t.Fatal("replayed old attestation after identity revision")
	}
	f.a.BaseDigest, _ = BaseDigest(f.base)
	f.l.Gateway, f.l.MAC = f.base.Samples[0].Gateway, f.base.Samples[0].MAC
	f.l.Prefix, f.l.Source = f.base.LAN[0], "192.168.50.9"
	f.l.Gateway = "192.168.50.99" // A dynamic address or spoofed MAC cannot grant a lease.
	for _, overlap := range []bool{false, true} {
		f.lease.PublicOverlap = overlap
		if _, err := f.authorize(&Gate{Epoch: 2}); err == nil {
			t.Fatal("worker issued direct routes at Base")
		}
	}
	f.base.Samples = nil
	f.a.BaseDigest, _ = BaseDigest(f.base)
	if _, err := f.authorize(&Gate{Epoch: 2}); err == nil {
		t.Fatal("worker treated missing entrance evidence as a proven conflict")
	}
	f.l = setup(t).l
	f.lease.PublicOverlap = false
	if _, err := f.authorize(&Gate{Epoch: 2}); err != nil {
		t.Fatal("confirmed disjoint LAN should not need samples", err)
	}
	f.base.Identity.Complete = false
	f.a.BaseDigest, _ = BaseDigest(f.base)
	if _, err := f.authorize(&Gate{Epoch: 2}); err == nil {
		t.Fatal("incomplete disjoint LAN allowed split")
	}
}

func TestMACScopedLocationAndLegacyOrder(t *testing.T) {
	f := identityFixture(t)
	l := f.l
	l.Gateway, l.Source, l.Prefix, l.MAC = "192.168.50.99", "192.168.50.11", f.base.LAN[0], f.base.Samples[0].MAC
	check := func(want Location) {
		t.Helper()
		if got := ResolveLocation(f.base, f.b.Role, l, f.now); got.Location != want {
			t.Fatalf("%+v want %v", got, want)
		}
	}
	check(AtBase)
	l.Stable = false
	check(Waiting)
	l.Stable = true
	l.MAC = ""
	check(Waiting)
	l.MAC = f.base.Samples[1].MAC
	check(Conflict)
	l.MAC = f.base.Samples[0].MAC
	l.Prefix = "192.168.50.0/25"
	check(Conflict)
	l.Prefix, l.Source, l.Gateway = f.base.LAN[1], "192.168.51.3", "192.168.51.6"
	check(Conflict)
	f.base.Samples[1].MAC = l.MAC
	check(AtBase)
	duplicate := f.base.Samples[1]
	duplicate.Gateway = "192.168.51.4"
	f.base.Samples = append(f.base.Samples, duplicate)
	check(Waiting)
	f.base.Samples = f.base.Samples[:2]
	l.Prefix, l.Source, l.Gateway = f.l.Prefix, f.l.Source, f.l.Gateway
	check(Away)
	f = setup(t)
	a := f.base.Samples[0]
	b := a
	b.MAC = "02:00:00:00:50:04"
	l.Prefix, l.Source, l.Gateway = f.base.LAN[0], "192.168.50.3", a.Gateway
	for _, pair := range [][]contract.NetworkSample{{a, b}, {b, a}} {
		f.base.Samples = pair
		l.MAC = a.MAC
		check(AtBase)
		l.MAC = b.MAC
		check(AtBase)
		l.MAC = "02:00:00:00:50:07"
		check(Conflict)
	}
	f.base.LAN = []string{}
	l.MAC = a.MAC
	l.Gateway = "192.168.50.99"
	check(Conflict)
}
