package installplan

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPlanBindsKnownProfileAndArtifacts(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "example", Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	base := contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Example", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "openclash", LAN: []string{}}
	p := config.Profile{Schema: 1, Base: base, Binding: contract.LocalBinding{Schema: 1, BaseID: base.ID, UID: 503, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: config.Preferences{Mode: "direct", Revision: 1}}
	a := Artifacts{WorkerSHA256: strings.Repeat("a", 64), RouteSHA256: strings.Repeat("b", 64), AgentSHA256: strings.Repeat("c", 64), PostinstallSHA256: strings.Repeat("e", 64), PlistSHA256: strings.Repeat("f", 64), Build: "development"}
	plan, e := Build(p, o, 503, 1, a, now)
	if e != nil {
		t.Fatal(e)
	}
	want, _ := rt.ProfileFingerprint(p.Base, p.Binding)
	if rt.BindingFingerprint(plan.Attestation) != want {
		t.Fatal("attestation differs from profile")
	}
	d, _ := plan.Digest()
	a.AgentSHA256 = strings.Repeat("d", 64)
	changed, e := Build(p, o, 503, 1, a, now)
	if e != nil {
		t.Fatal(e)
	}
	newDigest, _ := changed.Digest()
	if d == newDigest {
		t.Fatal("artifact substitution not reflected")
	}
	if _, e = Build(p, o, 504, 1, a, now); e == nil {
		t.Fatal("wrong UID")
	}
}
