package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func TestGatewayShareRequiresPinnedActiveBase(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	now := time.Unix(1000000, 0)
	u := localUser{UID: os.Getuid(), Home: t.TempDir()}
	uid := uint32(u.UID)
	o := identity.Observation{DeviceID: "nExampleLocal", TailnetID: "fixture", Online: true, IPv4: netip.MustParseAddr("100.101.102.10")}
	probe := func() (localUser, identity.Observation, error) { return u, o, nil }
	store, err := config.UserStore(u.Home, uid, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := gs.Config{Schema: 1, Base: "00000000000000000000000000000001", Endpoint: "https://100.101.102.1:8443/v1/rules", Source: "openclash", TTLSeconds: 3600, IntervalSeconds: 60}
	pub, _, _ := ed25519.GenerateKey(nil)
	pin := strings.Repeat("a", 64)
	p := config.Profile{Schema: 1, Base: contract.BaseNetwork{Schema: 1, ID: cfg.Base, Name: "Example", Engine: cfg.Source, RuleEndpoint: cfg.Endpoint, ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", LAN: []string{"192.168.50.0/24"}, Identity: &contract.NetworkIdentity{Version: 1, Revision: 1, ObservedAt: now.Unix(), RouterPin: pin, Complete: true}},
		Binding:     contract.LocalBinding{Schema: 1, BaseID: cfg.Base, UID: uid, DeviceID: o.DeviceID, TailnetID: o.TailnetID, PublisherKey: pub, Role: contract.Administrator},
		Preferences: config.Preferences{Mode: "auto", Revision: 1}}
	p.Base.Samples = []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:01", CIDR: p.Base.LAN[0], Role: "lan", Source: "dhcp"}}
	if err = store.CreateAdmin(p, uid, o, now); err != nil {
		t.Fatal(err)
	}
	plan, err := gs.NewInstallPlan("systemd", "amd64", strings.Repeat("c", 64), strings.Repeat("d", 64), cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	ops := modeObservations{worker: func(time.Time) (rt.WorkerStatus, error) { return rt.WorkerStatus{}, os.ErrNotExist }, installed: func() bool { return true }}
	for fp, want := range map[string]string{strings.Repeat("b", 64): "gateway differs from pinned Base router", pin: "worker authority unavailable or changed"} {
		proposal := gateway.RemoteProposal{Schema: 1, Stage: strings.Repeat("e", 32), Plan: plan, Host: gateway.PinnedHost{Address: "192.0.2.2", Port: 22, Fingerprint: fp}}
		raw, _ := json.Marshal(proposal)
		digest, err := proposal.Digest()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "proposal.json")
		if err = writeProposal(path, raw); err != nil {
			t.Fatal(err)
		}
		if fp != pin {
			current, _ := rt.ProfileFingerprint(p.Base, p.Binding)
			ops.worker = func(time.Time) (rt.WorkerStatus, error) {
				return rt.WorkerStatus{Protocol: 1, Epoch: 1, Generation: 1, State: "observing", ObservedAt: now, BindingFingerprint: current}, nil
			}
		} else {
			ops.worker = func(time.Time) (rt.WorkerStatus, error) { return rt.WorkerStatus{}, os.ErrNotExist }
		}
		// Invalid relative identity prevents SSH even if a gate regresses.
		args := []string{"gateway-share", "--proposal", path, "--digest", digest, "--role", "team-member", "--output", filepath.Join(u.Home, "share.roamfin"), "--identity", "invalid-relative-path"}
		if err = ops.run(args, io.Discard, probe, now); err == nil || err.Error() != want {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
}

func TestEveryManagementEntryChecksInstalledAuthorityBeforeTransport(t *testing.T) {
	for _, condition := range []string{"missing-profile", "missing-status", "wrong-fingerprint", "stale"} {
		t.Run(condition, func(t *testing.T) {
			f := newIdentityFixture(t)
			if condition != "missing-profile" {
				f.confirm(f.preview(f.init...), f.init...)
				f.authorize()
			}
			f.ops.installed = func() bool { return true }
			switch condition {
			case "missing-status":
				f.worker.Epoch = 0
			case "wrong-fingerprint":
				f.worker.BindingFingerprint = strings.Repeat("0", 64)
			case "stale":
				f.worker.ObservedAt = f.now.Add(-time.Hour)
			}
			f.ops.inventory = func(context.Context, string, string) (gateway.Report, error) {
				t.Fatal("remote inventory reached")
				return gateway.Report{}, nil
			}
			f.ops.transport = func(context.Context, gateway.PinnedHost, string) (gateway.RemoteCommand, func(), error) {
				t.Fatal("remote transport reached")
				return nil, nil, nil
			}
			before := f.reads
			for _, command := range []string{"gateway-share", "gateway-grant", "gateway-revoke", "gateway-prepare", "gateway-apply", "gateway-status", "gateway-account", "inspect-gateway", "gateway-path", "gateway-inventory"} {
				args := []string{command}
				switch command {
				case "gateway-path", "gateway-inventory":
				case "inspect-gateway":
					args = append(args, "--alias", "fixture-router")
				default:
					args = append(args, "--proposal", "fixture", "--digest", "fixture")
				}
				e := f.ops.run(args, io.Discard, f.probe, f.now)
				if e == nil || !strings.Contains(e.Error(), "authority") && !strings.Contains(e.Error(), "administrator") && !strings.Contains(e.Error(), "profile") && !os.IsNotExist(e) {
					t.Fatalf("%s bypassed authority: %v", command, e)
				}
			}
			f.reject("refresh-identity", "--preview")
			f.reject(append(f.init, "--preview")...)
			if f.reads != before {
				t.Fatal("read external evidence")
			}
		})
	}
}
