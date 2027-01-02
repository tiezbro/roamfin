package runtime

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

type fixture struct {
	a     Attestation
	base  contract.BaseNetwork
	b     contract.LocalBinding
	o     identity.Observation
	l     LinkEvidence
	lease Lease
	wire  []byte
	now   time.Time
}

func setup(t *testing.T) fixture {
	t.Helper()
	var f fixture
	f.now = time.Unix(1000000, 0)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	f.base = contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Example", Samples: []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01"}, {Gateway: "192.168.51.2", MAC: "02:00:00:00:51:01"}}, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "cidr-file", LAN: []string{"192.168.50.0/24"}}
	f.b = contract.LocalBinding{Schema: 1, BaseID: f.base.ID, UID: 503, DeviceID: "nExampleLocal", TailnetID: "tailnet-a", Role: contract.TeamMember, PublisherKey: pub}
	f.o = identity.Observation{DeviceID: f.b.DeviceID, TailnetID: f.b.TailnetID, Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	d, e := BaseDigest(f.base)
	if e != nil {
		t.Fatal(e)
	}
	f.a = Attestation{Protocol: Protocol, PolicyEpoch: 2, UID: f.b.UID, BaseID: f.base.ID, DeviceID: f.b.DeviceID, TailnetID: f.b.TailnetID, Role: f.b.Role, PublisherKey: pub, BaseDigest: d}
	f.l = LinkEvidence{Gateway: "192.168.77.1", MAC: "02:00:00:00:77:01", Interface: "en0", Source: "192.168.77.2", Prefix: "192.168.77.0/24", Generation: 3, ObservedAt: f.now, Stable: true, DefaultTailscale: true, ExitID: f.base.ExitID, ExitIPv4: f.base.ExitIPv4, ExitOnline: true}
	s := contract.RuleSnapshot{Schema: 1, BaseID: f.base.ID, Revision: 4, Issued: f.now.Unix() - 5, Expires: f.now.Unix() + 60, Source: "cidr-file", Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
	s.Digest = s.ContentDigest()
	f.wire, e = contract.SignRules(s, key, f.now)
	if e != nil {
		t.Fatal(e)
	}
	f.lease = Lease{Protocol: Protocol, PolicyEpoch: 2, Sequence: 1, Generation: 3, BaseID: f.base.ID, DeviceID: f.b.DeviceID, ExitID: f.base.ExitID, RulesRevision: s.Revision, RulesDigest: s.Digest, IssuedAt: f.now, ExpiresAt: f.now.Add(30 * time.Second)}
	return f
}
func (f fixture) authorize(g *Gate) (Candidate, error) {
	return g.Authorize(f.a, f.base, f.b, f.o, f.l, f.lease, f.wire, f.now)
}
func TestMultiEntrance(t *testing.T) {
	f := setup(t)
	if MatchLocation(f.base, f.l, f.now) != Away {
		t.Fatal("away")
	}
	f.l.Gateway = "192.168.51.2"
	f.l.Prefix = "192.168.51.0/24"
	f.l.Source = "192.168.51.8"
	f.l.MAC = "02:00:00:00:51:01"
	if MatchLocation(f.base, f.l, f.now) != AtBase {
		t.Fatal("second entrance")
	}
	f.l.MAC = "02:00:00:00:77:01"
	if MatchLocation(f.base, f.l, f.now) != Conflict {
		t.Fatal("reused gateway")
	}
	f.l.MAC = ""
	if MatchLocation(f.base, f.l, f.now) != Waiting {
		t.Fatal("missing MAC")
	}
}
func TestGateReusesValidRulesWithNewLease(t *testing.T) {
	f := setup(t)
	g := Gate{Epoch: 2}
	c, e := f.authorize(&g)
	if e != nil || len(c.Prefixes) == 0 || c.Source != f.l.Source {
		t.Fatal(c, e)
	}
	if _, e = f.authorize(&g); e == nil {
		t.Fatal("replay accepted")
	}
	f.lease.Sequence++
	f.l.Source = "192.168.77.3"
	f.l.Generation++
	f.lease.Generation = f.l.Generation
	if _, e = f.authorize(&g); e != nil {
		t.Fatal("DHCP new generation rejected", e)
	}
}
func TestGateRejectsMissingOrChangedEvidence(t *testing.T) {
	for name, mutate := range map[string]func(*fixture){
		"uid":      func(f *fixture) { f.b.UID++ },
		"identity": func(f *fixture) { f.o.TailnetID = "different" },
		"unbound":  func(f *fixture) { f.a = Attestation{} },
		"policy":   func(f *fixture) { f.base.Name = "changed" },
		"role":     func(f *fixture) { f.b.Role = contract.SharedExit },
		"gateway reuse": func(f *fixture) {
			f.l.Gateway = "192.168.50.2"
			f.l.Source = "192.168.50.8"
			f.l.Prefix = "192.168.50.0/24"
		},
		"wrong exit":        func(f *fixture) { f.l.ExitID = "nOther" },
		"wrong tunnel":      func(f *fixture) { f.l.DefaultTailscale = false },
		"stale sample":      func(f *fixture) { f.l.ObservedAt = f.now.Add(-time.Minute) },
		"stale lease":       func(f *fixture) { f.lease.ExpiresAt = f.now },
		"generation":        func(f *fixture) { f.l.Generation++ },
		"revoked signature": func(f *fixture) { f.wire[0] ^= 1 },
		"wrong digest":      func(f *fixture) { f.lease.RulesDigest = "wrong" },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			mutate(&f)
			g := Gate{Epoch: 2}
			if _, e := f.authorize(&g); e == nil {
				t.Fatal("unexpected candidate")
			}
			if g.Sequence != 0 {
				t.Fatal("rejected lease advanced floor")
			}
		})
	}
}

func TestSameBindingAuthorityUpgrade(t *testing.T) {
	a := Attestation{Protocol: Protocol, PolicyEpoch: 1, UID: 503, BaseID: "example", DeviceID: "device", TailnetID: "account", Role: contract.Administrator, PublisherKey: make([]byte, 32), BaseDigest: "old"}
	b := a
	b.PolicyEpoch = 2
	b.BaseDigest = "new"
	if !SameBindingAuthority(a, b) {
		t.Fatal("same authority new configuration")
	}
	b.UID = 504
	if SameBindingAuthority(a, b) {
		t.Fatal("different login")
	}
	b = a
	b.PublisherKey = append([]byte(nil), a.PublisherKey...)
	b.PublisherKey[0] = 1
	if SameBindingAuthority(a, b) {
		t.Fatal("different publisher")
	}
	b = a
	b.Role = contract.TeamMember
	if SameBindingAuthority(a, b) {
		t.Fatal("different role")
	}
}

func TestGateExplicitPreservedExit(t *testing.T) {
	f := setup(t)
	f.l.Gateway = "192.168.50.1"
	f.l.Source = "192.168.50.8"
	f.l.Prefix = "192.168.50.0/24"
	if MatchLocation(f.base, f.l, f.now) != Conflict {
		t.Fatal("not conflict")
	}
	f.lease.PreserveExit = true
	g := Gate{Epoch: 2}
	if _, e := f.authorize(&g); e == nil || g.Sequence != 0 {
		t.Fatal("without root approval")
	}
	f.a.AllowPreservedExit = true
	c, e := f.authorize(&g)
	if e != nil || len(c.Prefixes) == 0 {
		t.Fatal(c, e)
	}
	// Public direct rules must not include the conflicting local or Tailnet CIDR.
	for _, v := range c.Prefixes {
		p := netip.MustParsePrefix(v)
		if p.Overlaps(netip.MustParsePrefix(f.l.Prefix)) || p.Overlaps(netip.MustParsePrefix("100.64.0.0/10")) {
			t.Fatal(p)
		}
	}
	for name, mutate := range map[string]func(*fixture){
		"normal-lease":         func(f *fixture) { f.lease.PreserveExit = false },
		"wrong-exit":           func(f *fixture) { f.l.ExitID = "nExampleOther" },
		"unstable":             func(f *fixture) { f.l.Stable = false },
		"stale-evidence":       func(f *fixture) { f.l.ObservedAt = f.now.Add(-time.Minute) },
		"public-local-overlap": func(f *fixture) { f.l.Gateway = "1.1.1.1"; f.l.Source = "1.1.1.2"; f.l.Prefix = "1.1.1.0/24" },
		"tamper":               func(f *fixture) { f.wire[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			x := f
			x.wire = append([]byte(nil), f.wire...)
			mutate(&x)
			newGate := Gate{Epoch: 2}
			if _, e := x.authorize(&newGate); e == nil || newGate.Sequence != 0 {
				t.Fatal("unsafe lease accepted")
			}
		})
	}
}

func TestPhysicalEvidenceRejectsUnusableHosts(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ gateway, source, prefix string }{
		{"198.18.0.1", "198.18.0.2", "198.18.0.0/24"},
		{"100.64.0.1", "100.64.0.2", "100.64.0.0/24"},
		{"192.168.77.255", "192.168.77.2", "192.168.77.0/24"},
		{"192.168.77.1", "192.168.77.0", "192.168.77.0/24"},
		{"192.168.77.1", "192.168.77.2", "0.0.0.0/0"},
	} {
		f.l.Gateway, f.l.Source, f.l.Prefix = tc.gateway, tc.source, tc.prefix
		if got := MatchLocation(f.base, f.l, f.now); got != Waiting {
			t.Errorf("%v classified as %s", tc, got)
		}
		if _, e := f.authorize(&Gate{Epoch: 2}); e == nil {
			t.Errorf("%v authorized routes", tc)
		}
	}
}

func TestPublicOverlapRequiresIndependentEvidence(t *testing.T) {
	f := setup(t)
	f.l.Gateway = "192.168.50.2"
	f.l.Source = "192.168.50.5"
	f.l.Prefix = "192.168.50.0/24"
	f.lease.PublicOverlap = true
	for _, change := range []func(*fixture){
		func(x *fixture) { x.l.Stable = false }, func(x *fixture) { x.l.MAC = "" }, func(x *fixture) { x.l.MAC = x.base.Samples[0].MAC },
		func(x *fixture) { x.l.DefaultTailscale = false }, func(x *fixture) { x.l.ExitID = "other" }, func(x *fixture) { x.lease.PreserveExit = true },
	} {
		x := f
		change(&x)
		if _, e := x.authorize(&Gate{Epoch: 2}); e == nil {
			t.Fatal("unsafe overlap")
		}
	}
	c, e := f.authorize(&Gate{Epoch: 2})
	if e != nil || len(c.Prefixes) == 0 {
		t.Fatal(c, e)
	}
	for _, raw := range c.Prefixes {
		if netip.MustParsePrefix(raw).Overlaps(netip.MustParsePrefix(f.l.Prefix)) {
			t.Fatal(raw)
		}
	}
}

func TestDisjointLANWithoutEntrance(t *testing.T) {
	f := setup(t)
	f.base.Samples = nil
	for _, role := range []contract.Role{contract.Administrator, contract.TeamMember} {
		if got := MatchProfileLocation(f.base, role, f.l, f.now); got != Away {
			t.Errorf("stable disjoint LAN for %s: got %s, want away", role, got)
		}
	}
	for _, role := range []contract.Role{contract.SharedExit, "other"} {
		if got := MatchProfileLocation(f.base, role, f.l, f.now); got != Waiting {
			t.Errorf("unauthorized LAN role %s: %s", role, got)
		}
	}
	for name, mutate := range map[string]func(*fixture){
		"empty":             func(x *fixture) { x.base.LAN = []string{} },
		"host only":         func(x *fixture) { x.base.LAN = []string{"192.168.50.2/32"} },
		"public":            func(x *fixture) { x.base.LAN = []string{"1.1.1.0/24"} },
		"invalid":           func(x *fixture) { x.base.LAN = []string{"192.168.50.0/24", "bad"} },
		"noncanonical":      func(x *fixture) { x.base.LAN = []string{"192.168.50.1/24"} },
		"overlap":           func(x *fixture) { x.base.LAN = []string{"192.168.50.0/24", "192.168.77.128/25"} },
		"contains physical": func(x *fixture) { x.base.LAN = []string{"192.168.0.0/16"} },
		"same network":      func(x *fixture) { x.base.LAN = []string{x.l.Prefix} },
		"unstable":          func(x *fixture) { x.l.Stable = false },
		"stale":             func(x *fixture) { x.l.ObservedAt = f.now.Add(-EvidenceLifetime - time.Second) },
		"virtual":           func(x *fixture) { x.l.Interface = "utun7" },
		"missing MAC":       func(x *fixture) { x.l.MAC = "" },
		"outside gateway":   func(x *fixture) { x.l.Gateway = "192.168.50.2" },
	} {
		t.Run(name, func(t *testing.T) {
			x := f
			mutate(&x)
			if got := MatchProfileLocation(x.base, x.b.Role, x.l, x.now); got != Waiting {
				t.Errorf("insufficient evidence classified as %s", got)
			}
			x.a.BaseDigest, _ = BaseDigest(x.base)
			for _, overlap := range []bool{false, true} {
				x.lease.PublicOverlap = overlap
				if _, err := x.authorize(&Gate{Epoch: 2}); err == nil {
					t.Fatalf("authorized weak evidence, PublicOverlap=%t", overlap)
				}
			}
		})
	}
	if _, err := f.authorize(&Gate{Epoch: 2}); err == nil {
		t.Fatal("accepted changed base without attestation")
	}
	f.a.BaseDigest, _ = BaseDigest(f.base)
	if _, err := f.authorize(&Gate{Epoch: 2}); err != nil {
		t.Fatal("attested disjoint LAN rejected", err)
	}
	f.base.LAN = []string{}
	if got := MatchProfileLocation(f.base, contract.SharedExit, f.l, f.now); got != Away {
		t.Fatal("shared exit without LAN", got)
	}
}

// Production v0.2.8 migrated the verified profile to the control-scoped ID.
// The privileged route gate must use exactly the same identity contract as
// the profile store and agent; the legacy display hash is never authority
// for the new transport.
func TestTeamTransportRouteGateUsesControlScopedBinding(t *testing.T) {
	f := setup(t)
	f.base.RuleEndpoint = "http://100.101.102.1:18443/v1/rules"
	f.o.StableID = "stable-scope"
	f.o.ControlBound = true
	f.a.TailnetID = f.o.BindingID(true)
	f.b.TailnetID = f.a.TailnetID
	d, e := BaseDigest(f.base)
	if e != nil {
		t.Fatal(e)
	}
	f.a.BaseDigest = d
	if c, e := f.authorize(&Gate{Epoch: 2}); e != nil || len(c.Prefixes) == 0 {
		t.Fatal("new transport worker rejected valid signed rules", e)
	}
	renamed := f
	renamed.o.TailnetID = "different-display"
	if _, e = renamed.authorize(&Gate{Epoch: 2}); e != nil {
		t.Fatal("display rename changed actual authority", e)
	}
	for _, mutate := range []func(*fixture){
		func(x *fixture) { x.o.StableID = "different-control" },
		func(x *fixture) { x.o.ControlBound = false },
		func(x *fixture) { x.a.TailnetID = x.o.TailnetID; x.b.TailnetID = x.o.TailnetID },
	} {
		v := f
		mutate(&v)
		if _, e = v.authorize(&Gate{Epoch: 2}); e == nil {
			t.Fatal("unscoped or unrelated identity authorized")
		}
	}
}
