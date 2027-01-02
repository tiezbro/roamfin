package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	"github.com/tiezbro/roamfin/internal/gatewayservice"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

const exampleBase = "00000000000000000000000000000001"

type identityFixture struct {
	t       *testing.T
	user    localUser
	o       identity.Observation
	ops     modeObservations
	worker  rt.WorkerStatus
	now     time.Time
	init    []string
	report  gateway.LANReport
	exitPin string
	reads   int
	path    physicalObservation
}

func newIdentityFixture(t *testing.T) *identityFixture {
	if os.Getuid() < 501 {
		t.Skip("ordinary login only")
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	f := &identityFixture{t: t, user: localUser{UID: os.Getuid(), Home: t.TempDir()}, now: time.Now(),
		o:    identity.Observation{Online: true, DeviceID: "nExampleLocal", TailnetID: "fixture", IPv4: netip.MustParseAddr("100.101.102.10")},
		init: []string{"init-admin", "--base", exampleBase, "--name", "Fixture", "--publisher", hex.EncodeToString(pub), "--exit-id", "nExampleGateway", "--exit-ip", "100.101.102.1", "--endpoint", "https://100.101.102.1/v1/rules", "--ssh-router", "fixture-router", "--ssh-exit", "fixture-exit", "--lan", "192.168.50.0/24,192.168.51.0/24"},
		report: gateway.LANReport{Fingerprint: strings.Repeat("a", 64), Samples: []contract.NetworkSample{
			{CIDR: "192.168.50.0/24", Role: "lan", Gateway: "192.168.50.7", MAC: "02:00:00:00:50:07", Source: "dhcp"},
			{CIDR: "192.168.51.0/24", Role: "lan", Gateway: "192.168.51.9", MAC: "02:00:00:00:51:09", Source: "interface"},
		}}, exitPin: strings.Repeat("b", 64),
		path: physicalObservation{Interface: "en0", Gateway: "192.168.77.1", MAC: "02:00:00:00:77:01", Source: "192.168.77.5", Prefix: "192.168.77.0/24"}}
	f.ops = modeObservations{
		installed: func() bool { return f.worker.Epoch != 0 },
		worker: func(time.Time) (rt.WorkerStatus, error) {
			if f.worker.Epoch == 0 {
				return rt.WorkerStatus{}, os.ErrNotExist
			}
			return f.worker, nil
		},
		physical: func() (physicalObservation, error) { return f.path, nil },
		lan: func(ctx context.Context, alias string, lan []string, pin string) (gateway.LANReport, error) {
			if alias != "fixture-router" && alias != "new-alias" {
				t.Fatalf("queried LAN on %q", alias)
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded request")
			}
			f.reads++
			return f.report, nil
		},
		host: func(ctx context.Context, alias string) (string, error) {
			if alias != "fixture-exit" {
				t.Fatal("wrong exit")
			}
			f.reads++
			return f.exitPin, nil
		}}
	return f
}
func (f *identityFixture) probe() (localUser, identity.Observation, error) { return f.user, f.o, nil }
func (f *identityFixture) invoke(args ...string) []byte {
	f.t.Helper()
	var buf bytes.Buffer
	if e := f.ops.run(args, &buf, f.probe, f.now); e != nil {
		f.t.Fatal(args[0], e)
	}
	return buf.Bytes()
}
func (f *identityFixture) reject(args ...string) {
	f.t.Helper()
	if e := f.ops.run(args, io.Discard, f.probe, f.now); e == nil {
		f.t.Fatal("accepted", args[0])
	}
}
func (f *identityFixture) store() config.Store {
	st, e := config.UserStore(f.user.Home, uint32(f.user.UID), false)
	if e != nil {
		f.t.Fatal(e)
	}
	return st
}
func (f *identityFixture) current() config.Profile {
	p, e := f.store().Load(uint32(f.user.UID), f.o, f.now)
	if e != nil {
		f.t.Fatal(e)
	}
	return p
}
func (f *identityFixture) authorize() {
	p := f.current()
	fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
	if e != nil {
		f.t.Fatal(e)
	}
	f.worker = rt.WorkerStatus{Build: "fixture", Protocol: 1, Epoch: 3, Generation: 8, State: "observing", ModePolicy: true, ObservedAt: f.now, BindingFingerprint: fp}
}
func (f *identityFixture) preview(args ...string) identityReview {
	f.t.Helper()
	var r identityReview
	if e := json.Unmarshal(f.invoke(append(slices.Clone(args), "--preview")...), &r); e != nil || r.Status != "identity-preview" || r.Confirmation == "" {
		f.t.Fatal(e, r)
	}
	return r
}
func (f *identityFixture) confirm(r identityReview, args ...string) identityReview {
	f.t.Helper()
	started := time.Now()
	var v identityReview
	if e := json.Unmarshal(f.invoke(append(slices.Clone(args), "--confirm", r.Confirmation)...), &v); e != nil {
		f.t.Fatal(e)
	}
	// The CLI timestamps the new evidence after re-observation. Subsequent
	// fixture reads must not run at the earlier start of the confirmation.
	f.now = f.now.Add(time.Since(started))
	return v
}
func TestIdentitySetupAndRefreshEntry(t *testing.T) {
	f := newIdentityFixture(t)
	f.reject(f.init...)
	r := f.preview(f.init...)
	if len(r.Samples) != 1 || len(r.Candidates) != 1 || !slices.Equal(r.Missing, []string{"192.168.51.0/24"}) || r.RouterPin != f.report.Fingerprint || r.ExitPin != f.exitPin {
		t.Fatal(r)
	}
	if _, e := os.Stat(filepath.Join(f.user.Home, ".local")); !os.IsNotExist(e) {
		t.Fatal("preview wrote profile")
	}
	f.exitPin = strings.Repeat("c", 64)
	f.reject(append(f.init, "--confirm", r.Confirmation)...)
	f.exitPin = r.ExitPin
	f.now = f.now.Add(301 * time.Second)
	f.reject(append(f.init, "--confirm", r.Confirmation)...)
	r = f.preview(f.init...)
	f.now = f.now.Add(time.Second)
	if v := f.confirm(r, f.init...); v.Status != "profile-saved" || len(v.Samples) != 1 {
		t.Fatal(v)
	}
	f.authorize()
	prior := f.current()
	if prior.Base.Identity.Revision != 1 || !prior.Base.Identity.Complete || len(prior.Base.Samples) != 1 {
		t.Fatal("lost identity")
	}
	reads := f.reads
	f.invoke("inspect")
	f.invoke("inspect", "--include-rules")
	if f.reads != reads {
		t.Fatal("daily observation used SSH")
	}
	r = f.preview("refresh-identity")
	if s := f.confirm(r, "refresh-identity"); s.Status != "identity-unchanged" || s.Revision != 1 {
		t.Fatal(s)
	}
	r = f.preview("refresh-identity")
	v := f.confirm(r, "refresh-identity", "--accept-interface")
	if v.Status != "identity-staged" || len(v.IdentityDigest) != 64 {
		t.Fatal(v)
	}
	if f.current().Base.Identity.Revision != 1 || !bytes.Contains(f.invoke("inspect"), []byte(v.IdentityDigest)) {
		t.Fatal("pending replaced active or not discoverable")
	}
	next, e := f.store().PreparedIdentity(uint32(f.user.UID), f.o, f.worker.BindingFingerprint, 3, v.IdentityDigest, f.now)
	if e != nil || len(next.Base.Samples) != 2 || next.Base.Identity.Revision != 2 {
		t.Fatal(e)
	}
	f.report.Fingerprint = strings.Repeat("e", 64)
	f.reject("refresh-identity", "--preview")
	f.reject("management-aliases", "--old-router", "fixture-router", "--old-exit", "fixture-exit", "--router", "new-alias", "--exit", "fixture-exit", "--preview")
	f.report.Fingerprint = r.RouterPin
	f.exitPin = strings.Repeat("d", 64)
	f.reject("refresh-identity", "--preview")
	f.exitPin = r.ExitPin
	f.report.Samples[0].MAC = "02:00:00:00:50:99"
	f.reject("refresh-identity", "--preview")
	f.reject("trust-sample", "--preview", "--gateway", f.path.Gateway, "--mac", f.path.MAC)
	f.worker.Epoch++
	if bytes.Contains(f.invoke("inspect"), []byte(v.IdentityDigest)) {
		t.Fatal("candidate survived changed epoch")
	}
}
func TestOfflineLocationNoAuthorization(t *testing.T) {
	f := newIdentityFixture(t)
	f.confirm(f.preview(f.init...), f.init...)
	f.authorize()
	f.o.Online = false
	f.worker.State = "identity-unavailable"
	reads := f.reads
	var v inspector
	if e := json.Unmarshal(f.invoke("inspect"), &v); e != nil || v.Location != "away" || v.LocationReason != "disjoint-lan" || v.Identity != "unavailable" || v.ProfileStatus != "location-only" || v.RouterAlias != "" || v.ExitID != "" || v.Owned || v.RulesApplied || f.reads != reads {
		t.Fatal(e, v)
	}
	f.worker.BindingFingerprint = strings.Repeat("f", 64)
	if bytes.Contains(f.invoke("inspect"), []byte("disjoint-lan")) {
		t.Fatal("mismatched authority")
	}
}
func TestIdentityDiscoveryAndExport(t *testing.T) {
	f := newIdentityFixture(t)
	args := f.init[:len(f.init)-2]
	f.reject(append(slices.Clone(args), "--router-pin", strings.Repeat("f", 64), "--preview")...)
	f.report.Samples = f.report.Samples[:1]
	r := f.preview(args...)
	if !slices.Equal(r.LAN, []string{"192.168.50.0/24"}) {
		t.Fatal(r)
	}
	f.confirm(r, args...)
	output := filepath.Join(f.user.Home, "base.json")
	receipt := f.invoke("export-base", "--output", output)
	raw, e := os.ReadFile(output)
	if e != nil || bytes.Contains(raw, []byte("fixture-router")) || bytes.Contains(raw, []byte("publisherKey")) || !bytes.Contains(receipt, []byte(fmt.Sprintf("%x", sha256.Sum256(raw)))) {
		t.Fatal(e)
	}
	if b, e := contract.DecodeBase(raw); e != nil || b.ID != exampleBase {
		t.Fatal(e)
	}
	f.reject("export-base", "--output", output)
	f.reject("init-admin", "--file", output, "--publisher", f.init[6])
}
func TestSignedIdentityEntryNeverUsesSSH(t *testing.T) {
	f := newIdentityFixture(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	team := contract.TeamProfile{Schema: 1, BaseID: exampleBase, Name: "Fixture", Role: contract.TeamMember, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: "https://100.101.102.1/v1/rules", LAN: []string{"192.168.50.0/24"}, Samples: f.report.Samples[:1],
		Identity: &contract.NetworkIdentity{Version: 1, Complete: true, RouterPin: f.report.Fingerprint}}
	file := filepath.Join(f.user.Home, "signed")
	grant := func(rev uint64) []string {
		team.Revision, team.Identity.Revision = rev, rev
		team.Issued, team.Expires, team.Identity.ObservedAt = f.now.Unix(), f.now.Unix()+60, f.now.Unix()
		raw, e := contract.SignTeam(team, key, f.now)
		if e != nil || os.WriteFile(file, raw, 0600) != nil {
			t.Fatal(e)
		}
		return []string{"join", "--kind", "team", "--base", exampleBase, "--publisher", hex.EncodeToString(pub), "--file", file, "--digest", fmt.Sprintf("%x", sha256.Sum256(raw))}
	}
	first := grant(1)
	f.invoke(first...)
	f.authorize()
	f.reject(first...)
	f.reject("refresh-identity", "--preview")
	f.reject("trust-sample", "--preview", "--gateway", f.path.Gateway, "--mac", f.path.MAC)
	f.reject("export-base", "--output", filepath.Join(f.user.Home, "export"))
	f.now = f.now.Add(61 * time.Second)
	f.worker.ObservedAt = f.now
	team.Samples[0].Gateway = "192.168.50.8"
	second := grant(2)
	if b := f.invoke(second...); !bytes.Contains(b, []byte("identity-staged")) {
		t.Fatal(string(b))
	}
	f.reject(second...)
	if b := f.invoke("inspect"); !bytes.Contains(b, []byte("identity-renewal-pending")) || bytes.Contains(b, []byte("profile-saved")) || !bytes.Contains(b, []byte("identityDigest")) || f.reads != 0 {
		t.Fatal(string(b))
	}
}

func TestMACReplacementRequiresFreshReview(t *testing.T) {
	f := newIdentityFixture(t)
	f.confirm(f.preview(f.init...), f.init...)
	f.report.Samples[0].MAC = "02:00:00:00:50:08"
	f.reject("refresh-identity", "--preview")
	args := []string{"refresh-identity", "--replace-entrances"}
	r := f.preview(args...)
	f.reject("refresh-identity", "--confirm", r.Confirmation)
	f.confirm(r, args...)
	if b := f.current().Base; b.Identity.Revision != 2 || len(b.Samples) != 1 || b.Samples[0].MAC != f.report.Samples[0].MAC {
		t.Fatal(b)
	}
	f.report.Samples = nil
	r = f.preview(args...)
	f.reject(append(args, "--confirm", r.Confirmation)...)
	if len(f.current().Base.Samples) != 1 {
		t.Fatal("missing observation erased existing identity")
	}
}

func TestAdditionalLANRequiresScopedEntrance(t *testing.T) {
	f := newIdentityFixture(t)
	f.confirm(f.preview(f.init...), f.init...)
	f.authorize()
	args := []string{"refresh-identity", "--lan", f.path.Prefix}
	r := f.preview(args...)
	f.reject(append(args, "--confirm", r.Confirmation)...)
	manual := []string{"trust-sample", "--lan", f.path.Prefix, "--gateway", f.path.Gateway, "--mac", f.path.MAC}
	// The physical pair spans the next second boundary during confirmation.
	// Move strictly forward; rounding the current second to .990 could put
	// the already attested worker observation in the future.
	f.now = f.now.Truncate(time.Second).Add(time.Second + 990*time.Millisecond)
	v := f.confirm(f.preview(manual...), manual...)
	if v.Status != "identity-staged" || len(v.LAN) != 3 || len(f.current().Base.LAN) != 2 {
		t.Fatal("new LAN was not staged independently")
	}
	var view inspector
	if e := json.Unmarshal(f.invoke("inspect"), &view); e != nil || view.ProposedBase == nil || !slices.Equal(view.ProposedBase.LAN, v.LAN) || len(view.LAN) != 2 {
		t.Fatal("active and proposed scope confused", e)
	}
}

func TestAdministratorUsesReviewedDirectGateway(t *testing.T) {
	f := newIdentityFixture(t)
	cfg := gatewayservice.Config{Schema: 1, Base: exampleBase, Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	plan, e := gatewayservice.NewInstallPlan("procd", "arm64", strings.Repeat("d", 64), strings.Repeat("e", 64), cfg, f.now)
	if e != nil {
		t.Fatal(e)
	}
	proposal := gateway.RemoteProposal{Schema: 1, Host: gateway.PinnedHost{Address: "192.0.2.7", Port: 2222, Fingerprint: f.report.Fingerprint}, Stage: strings.Repeat("e", 32), Plan: plan}
	raw, _ := json.Marshal(proposal)
	digest, e := proposal.Digest()
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(f.user.Home, "fixture.json")
	if e = writeProposal(path, raw); e != nil {
		t.Fatal(e)
	}
	args := slices.Clone(f.init[:slices.Index(f.init, "--endpoint")])
	direct := []string{"--proposal", path, "--digest", digest}
	args = append(args, "--endpoint", cfg.Endpoint, "--router-pin", proposal.Host.Fingerprint)
	args = append(args, direct...)
	calls := 0
	f.ops.directLAN = func(_ context.Context, host gateway.PinnedHost, identity string, lan []string) (gateway.LANReport, error) {
		if host != proposal.Host || identity != "" {
			t.Fatal("wrong target")
		}
		calls++
		return f.report, nil
	}
	bad := slices.Clone(args)
	bad[len(bad)-1] = strings.Repeat("b", 64)
	f.reject(append(bad, "--preview")...)
	if calls != 0 {
		t.Fatal("opened unverified proposal")
	}
	f.confirm(f.preview(args...), args...)
	refresh := append([]string{"refresh-identity"}, direct...)
	if v := f.confirm(f.preview(refresh...), refresh...); v.Status != "identity-unchanged" || calls != 4 || f.reads != 0 {
		t.Fatal(v, calls)
	}
}

func TestLegacyEntrancesRequireAttestedScope(t *testing.T) {
	f := newIdentityFixture(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	uid := uint32(f.user.UID)
	st, e := config.UserStore(f.user.Home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	b := contract.BaseNetwork{Schema: 1, ID: exampleBase, Name: "Fixture", LAN: []string{"192.168.50.0/24"}, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "openclash",
		Samples: []contract.NetworkSample{{Gateway: "192.168.50.3", MAC: "02:00:00:00:50:03"}}}
	old := config.Profile{Schema: 1, Base: b, Binding: contract.LocalBinding{Schema: 1, UID: uid, BaseID: b.ID, DeviceID: f.o.DeviceID, TailnetID: f.o.TailnetID, Role: contract.Administrator, PublisherKey: pub}, Preferences: config.Preferences{Mode: "auto", Revision: 5}}
	if e = st.CreateAdmin(old, uid, f.o, f.now); e != nil {
		t.Fatal(e)
	}
	f.reject("refresh-identity", "--preview")
	f.authorize()
	v := f.preview("refresh-identity")
	if len(v.Samples) != 1 || v.Samples[0].Source != "legacy" || v.Samples[0].CIDR != b.LAN[0] {
		t.Fatal(v)
	}
	f.worker.BindingFingerprint = strings.Repeat("b", 64)
	f.reject("refresh-identity", "--confirm", v.Confirmation)
	if f.current().Base.Identity != nil {
		t.Fatal("rewrote legacy installation")
	}
	b.LAN = []string{"192.168.51.0/24"}
	if _, e = priorEntrances(b, 1); e == nil {
		t.Fatal("imported out-of-scope legacy gateway")
	}
}

func TestNoFreshEntranceCannotSaveOrRenew(t *testing.T) {
	for _, existing := range []bool{false, true} {
		f := newIdentityFixture(t)
		args := f.init
		if existing {
			f.confirm(f.preview(args...), args...)
			f.authorize()
			args = []string{"refresh-identity"}
		}
		f.report.Samples = f.report.Samples[:1]
		f.report.Samples[0].Source = "interface"
		r := f.preview(args...)
		f.reject(append(slices.Clone(args), "--confirm", r.Confirmation)...)
		if existing {
			if f.current().Base.Identity.Revision != 1 {
				t.Fatal("changed active profile")
			}
		} else if _, err := config.UserStore(f.user.Home, uint32(f.user.UID), false); !os.IsNotExist(err) {
			t.Fatal("draft saved")
		}
		v := f.confirm(r, append(slices.Clone(args), "--accept-interface")...)
		if len(v.Samples) != 1 || v.Samples[0].Source != "interface" || existing && v.Status != "identity-staged" {
			t.Fatal(v)
		}
	}
}

func TestRefreshReportsThisReadOnly(t *testing.T) {
	for _, reason := range []string{"disabled", "section-missing", "option-missing", "other-router", "unobserved"} {
		t.Run(reason, func(t *testing.T) {
			f := newIdentityFixture(t)
			f.confirm(f.preview(f.init...), f.init...)
			f.authorize()
			prior := f.current()
			cidr := prior.Base.LAN[0]
			f.report.Issues = map[string]string{cidr: reason}
			f.report.Missing = []string{cidr}
			f.report.Samples = f.report.Samples[:1]
			f.report.Samples[0].Source = "interface"
			if reason == "other-router" || reason == "unobserved" {
				f.report.Samples = nil
			}
			r := f.preview("refresh-identity")
			if r.Issues[cidr] != reason || len(r.History) != 1 || len(r.Observed) != 0 || !slices.Contains(r.Missing, cidr) {
				t.Fatal(r)
			}
			f.reject("refresh-identity", "--confirm", r.Confirmation)
			if reason == "other-router" || reason == "unobserved" {
				if r.Blocked == "" {
					t.Fatal("missing block")
				}
				f.reject("refresh-identity", "--accept-interface", "--confirm", r.Confirmation)
			}
			if !slices.Equal(prior.Base.Samples, f.current().Base.Samples) || prior.Base.Identity.Revision != f.current().Base.Identity.Revision {
				t.Fatal("changed active profile")
			}
		})
	}
}
func TestDynamicRouterInspectAndHistoricalMigration(t *testing.T) {
	f := newIdentityFixture(t)
	f.confirm(f.preview(f.init...), f.init...)
	f.authorize()
	p := f.current()
	s := p.Base.Samples[0]
	a := config.AgentStatus{Protocol: 1, Build: f.worker.Build, BindingFingerprint: f.worker.BindingFingerprint, ObservedAt: f.now, State: "wait", Location: "base", LocationReason: "entrance-match", PhysicalGateway: "192.168.50.99", PhysicalMAC: s.MAC, PhysicalPrefix: s.CIDR, PhysicalSource: "192.168.50.8", PhysicalInterface: "en0", PID: os.Getpid(), Generation: f.worker.Generation, Epoch: f.worker.Epoch, Revision: 1}
	if e := f.store().PublishAgentStatus(uint32(f.user.UID), a); e != nil {
		t.Fatal(e)
	}
	var v inspector
	if e := json.Unmarshal(f.invoke("inspect"), &v); e != nil || v.Router != a.PhysicalGateway || v.RouterLAN != s.CIDR || v.LocationReason != "entrance-match" {
		t.Fatal(v.Router, e)
	}
	a.Location = "away"
	a.PhysicalGateway, a.PhysicalSource, a.PhysicalPrefix, a.PhysicalMAC = f.path.Gateway, f.path.Source, f.path.Prefix, f.path.MAC
	if ip, cidr := trustedRouter(p, a); ip != s.Gateway || cidr != s.CIDR {
		t.Fatal("unique verified entrance not used as default probe", ip, cidr)
	}
	// Historical, explicitly bound SSH targets retain their stricter contract.
	p.Base.Identity.ProbeRouter = s.Gateway
	if ip, _ := trustedRouter(p, a); ip != s.Gateway {
		t.Fatal("lost confirmed SSH target")
	}
	a.RouterDisputed = true
	if ip, _ := trustedRouter(p, a); ip != "" {
		t.Fatal("disputed target exposed")
	}
	a.RouterDisputed = false
	p.Base.Identity.ProbeRouter = ""
	if ip, _ := trustedRouter(p, a); ip != s.Gateway {
		t.Fatal("lost default verified entrance")
	}
	p.Base.Samples[0].TCPProbePort = 2222
	if port := p.Base.RouterTCPPort(s.Gateway, s.CIDR); port != 2222 {
		t.Fatal("lost authorized TCP port")
	}
	if port := p.Base.RouterTCPPort("192.168.50.9", s.CIDR); port != 0 {
		t.Fatal("port leaked to a different host")
	}
	p.Base.Samples[0].TCPProbePort = 0
	// Multiple confirmed entrances require an explicit selection.
	extra := s
	extra.Gateway = "192.168.50.8"
	extra.MAC = "02:00:00:00:50:09"
	p.Base.Samples = append(p.Base.Samples, extra)
	if ip, _ := p.Base.RouterProbe(); ip != "" {
		t.Fatal("ambiguously selected a remote target")
	}
	p.Base.Samples = []contract.NetworkSample{s}

	p.Base.Identity = nil
	s.Role, s.Source, s.CIDR = "", "", ""
	other := s
	other.MAC = "02:00:00:00:50:09"
	for _, pair := range [][]contract.NetworkSample{{s, other}, {other, s}} {
		p.Base.Samples = pair
		if _, e := priorEntrances(p.Base, 1); e == nil || !strings.Contains(e.Error(), "duplicate legacy gateway") {
			t.Fatal(e)
		}
	}
}

func TestOtherRouterRequiresPhysicalConfirmation(t *testing.T) {
	f := newIdentityFixture(t)
	f.report.Samples = nil
	f.report.Issues = map[string]string{f.path.Prefix: "other-router"}
	f.report.OtherRouters = map[string]string{f.path.Prefix: f.path.Gateway}
	args := slices.Clone(f.init[:len(f.init)-2])
	r := f.preview(args...)
	if r.Blocked != "dhcp-conflict" {
		t.Fatal(r)
	}
	f.reject(append(slices.Clone(args), "--confirm", r.Confirmation)...)
	args = append(args, "--gateway", f.path.Gateway, "--mac", f.path.MAC)
	r = f.preview(args...)
	f.confirm(r, args...)
	p := f.current()
	if len(p.Base.Samples) != 1 || p.Base.Samples[0].Source != "physical" || p.Base.Identity.ProbeRouter != "" {
		t.Fatal(p.Base.Samples)
	}
}

func TestReviewedProbeSeparateFromSSHAndEntrance(t *testing.T) {
	f := newIdentityFixture(t)
	f.path.Prefix, f.path.Gateway, f.path.Source = "192.168.50.0/24", "192.168.50.1", "192.168.50.8"
	f.report.Samples[0].Source = "interface"
	args := append(slices.Clone(f.init), "--gateway", f.path.Gateway, "--mac", f.path.MAC, "--probe-router", "192.168.50.9")
	r := f.preview(args...)
	f.reject(append(slices.Clone(args[:len(args)-1]), "192.168.50.10", "--confirm", r.Confirmation)...)
	f.confirm(r, args...)
	p := f.current()
	if len(p.Base.Samples) != 1 || p.Base.Samples[0].Gateway != f.path.Gateway || p.Base.Samples[0].Source != "physical" || p.Binding.SSHRouter != "fixture-router" {
		t.Fatal("inferred SSH entrance or changed authority")
	}
	a := config.AgentStatus{Location: "away", PhysicalGateway: "192.168.77.1", PhysicalSource: "192.168.77.2", PhysicalPrefix: "192.168.77.0/24", PhysicalMAC: "02:00:00:00:77:02", PhysicalInterface: "en0", Generation: 1, ObservedAt: f.now}
	if ip, cidr := trustedRouter(p, a); ip != "192.168.50.9" || cidr != f.path.Prefix {
		t.Fatal("missing independent probe")
	}
	for _, bad := range []string{"192.168.52.2", "192.168.50.0", "192.168.50.255", p.Base.ExitIPv4} {
		f.reject("trust-sample", "--gateway", f.path.Gateway, "--mac", f.path.MAC, "--probe-router", bad, "--preview")
	}
}

func TestProbeReviewTransactions(t *testing.T) {
	aliases := []string{"management-aliases", "--old-router", "fixture-router", "--old-exit", "fixture-exit", "--router", "new-alias", "--exit", "fixture-exit"}
	for _, tc := range []struct {
		name              string
		args              []string
		legacy, installed bool
		target            string
	}{
		{"legacy-refresh-removal", []string{"refresh-identity"}, true, true, ""},
		{"alias-only-removal", aliases, false, true, ""},
		{"legacy-alias-removal", aliases, true, true, ""},
		{"alias-only-preserve", aliases, false, true, "192.168.50.7"},
		{"uninstalled-alias-removal", aliases, false, false, ""},
		{"legacy-target-upgrade", aliases, true, true, "192.168.50.7"},
		{"refresh-replacement", []string{"refresh-identity"}, false, true, "192.168.51.5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIdentityFixture(t)
			old := f.report.Samples[0]
			args := append(slices.Clone(f.init), "--probe-router", old.Gateway)
			f.confirm(f.preview(args...), args...)
			prior := f.current()
			uid := uint32(f.user.UID)
			if tc.legacy {
				// The old format allowed only the pinned SSH entrance, without probeLan.
				prior.Base.Identity.ProbeLAN = ""
				f.user.Home = t.TempDir()
				store, err := config.UserStore(f.user.Home, uid, true)
				if err != nil {
					t.Fatal(err)
				}
				if err = store.CreateAdmin(prior, uid, f.o, f.now); err != nil {
					t.Fatal(err)
				}
			}
			if tc.installed {
				f.authorize()
			}
			args = slices.Clone(tc.args)
			if tc.target != "" {
				args = append(args, "--probe-router", tc.target)
			}
			review := f.preview(args...)
			if review.PreviousProbeRouter != old.Gateway || review.PreviousProbeLAN != prior.Base.Identity.ProbeLAN || review.ProbeRouter != tc.target || review.RemovesProbe != (tc.target == "") {
				t.Fatal("preview failed to disclose target transition", review)
			}
			other := slices.Clone(tc.args)
			if tc.target == "" {
				other = append(other, "--probe-router", old.Gateway)
			}
			f.reject(append(other, "--confirm", review.Confirmation)...)
			if !reflect.DeepEqual(f.current(), prior) {
				t.Fatal("preview or changed confirmation modified the profile")
			}
			result := f.confirm(review, args...)
			if result.PreviousProbeRouter != review.PreviousProbeRouter || result.PreviousProbeLAN != review.PreviousProbeLAN || result.ProbeRouter != review.ProbeRouter || result.ProbeLAN != review.ProbeLAN || result.RemovesProbe != review.RemovesProbe {
				t.Fatal("receipt differs from reviewed target transition", result)
			}
			after := f.current()
			changed := tc.legacy || tc.target != old.Gateway
			if tc.installed && changed {
				if result.Status != "identity-staged" || !reflect.DeepEqual(after, prior) {
					t.Fatal("staging changed active authorization")
				}
				var err error
				after, err = f.store().PreparedIdentity(uid, f.o, f.worker.BindingFingerprint, f.worker.Epoch, result.IdentityDigest, f.now)
				if err != nil {
					t.Fatal(err)
				}
			} else if result.Status != "profile-saved" || result.IdentityDigest != "" {
				t.Fatal("unexpected staged identity", result)
			}
			wantAlias := prior.Binding.SSHRouter
			if args[0] == "management-aliases" {
				wantAlias = "new-alias"
			}
			if after.Binding.SSHRouter != wantAlias || after.Preferences != prior.Preferences || after.Base.Identity.ProbeRouter != tc.target || after.Base.Identity.ProbeLAN != review.ProbeLAN ||
				(!changed && !reflect.DeepEqual(after.Base, prior.Base)) || (changed && after.Base.Identity.Revision != prior.Base.Identity.Revision+1) {
				t.Fatal("unexpected candidate or saved state", after.Base.Identity)
			}
		})
	}
}
