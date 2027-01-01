package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/deploy"
	"github.com/tiezbro/roamfin/internal/gateway"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type pinnedProbe func(context.Context, string, string) (gateway.Report, error)
type gatewayProbe func(context.Context, string) (gateway.Report, error)

// Only the simultaneous absence of an installation and a binding permits
// setup. A failed status read or a missing user file alone is insufficient.
func (ops modeObservations) uninstalled(now time.Time) bool {
	if ops.installed == nil || ops.worker == nil || ops.installed() {
		return false
	}
	_, err := ops.worker(now)
	return os.IsNotExist(err)
}

func (ops modeObservations) gatewayAuthority(probe identityProbe, now time.Time, setup bool) (config.Profile, error) {
	denied := errors.New("gateway setup requires an unbound login or verified administrator")
	u, o, e := probe()
	if e != nil || !o.Online || u.UID != os.Getuid() || u.UID < 501 {
		return config.Profile{}, denied
	}
	uid := uint32(u.UID)
	st, err := config.UserStore(u.Home, uid, false)
	var p config.Profile
	if err == nil {
		p, err = st.Load(uid, o, now)
	}
	if setup && os.IsNotExist(err) && ops.uninstalled(now) {
		return config.Profile{}, nil
	}
	if err != nil || p.Binding.Role != contract.Administrator {
		return config.Profile{}, denied
	}
	if _, err = ops.priorEpoch(p, now); err != nil {
		return config.Profile{}, err
	}
	if p.Base.Identity == nil || p.Base.Identity.RouterPin == "" || p.Binding.SSHExit != "" && p.Base.Identity.ExitPin == "" {
		return config.Profile{}, errors.New("refresh the pinned management identity first")
	}
	return p, nil
}

func pinnedInventory(p config.Profile, remote pinnedProbe) gatewayProbe {
	return func(ctx context.Context, alias string) (gateway.Report, error) {
		pin := ""
		if id := p.Base.Identity; id != nil {
			pin = id.RouterPin
			if alias == p.Binding.SSHExit && alias != "" {
				pin = id.ExitPin
			}
		}
		report, e := remote(ctx, alias, pin)
		if e != nil {
			return gateway.Report{}, e
		}
		if pin != "" && report.Fingerprint != pin {
			return gateway.Report{}, errors.New("management SSH pin changed")
		}
		return report, nil
	}
}
func inspectGateway(args []string, out io.Writer, probe gatewayProbe) error {
	f := flag.NewFlagSet("inspect-gateway", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	alias := f.String("alias", "", "locally trusted SSH alias")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *alias == "" {
		return errors.New("SSH alias required")
	}
	report, e := probe(context.Background(), *alias)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(report)
}
func (ops modeObservations) gatewayInventory(out io.Writer, local identityProbe, remote pinnedProbe, now time.Time) error {
	u, o, e := local()
	if e != nil || !o.Online {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	p, e := ops.gatewayAuthority(func() (localUser, identity.Observation, error) { return u, o, nil }, now, false)
	if e != nil {
		return e
	}
	if p.Binding.Role != contract.Administrator || p.Binding.SSHRouter == "" {
		return errors.New("administrator management reference required")
	}
	read := pinnedInventory(p, remote)
	router, e := read(context.Background(), p.Binding.SSHRouter)
	if e != nil {
		return e
	}
	exit := router
	separate := p.Binding.SSHExit != ""
	if separate {
		exit, e = read(context.Background(), p.Binding.SSHExit)
		if e != nil {
			return e
		}
	}
	inv := deploy.Inventory{
		Local:  deploy.Target{Scope: deploy.Local, Identity: fingerprint(u, o)},
		Router: deploy.Target{Scope: deploy.Router, Identity: router.Fingerprint}, Separate: separate,
		Components: map[deploy.Component]deploy.State{},
	}
	if separate {
		inv.Exit = deploy.Target{Scope: deploy.Exit, Identity: exit.Fingerprint}
	}
	fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
	if e == nil {
		if w, e := ops.worker(now); e == nil && w.BindingFingerprint == fp {
			inv.Components[deploy.LocalWorker] = deploy.Ready
			if a, e := st.AgentStatus(uint32(u.UID), fp, now); e == nil && a.Build == w.Build {
				inv.Components[deploy.LocalAgent] = deploy.Ready
			}
		}
	}
	if _, ok := inv.Components[deploy.LocalWorker]; !ok {
		inv.Components[deploy.LocalWorker] = deploy.Unknown
	}
	if _, ok := inv.Components[deploy.LocalAgent]; !ok {
		inv.Components[deploy.LocalAgent] = deploy.Unknown
	}
	inv.Components[deploy.RemoteEngine] = deploy.Unknown
	if router.Platform == "openwrt" && router.OpenClashInstalled && router.EngineRunning && router.FW4Observed {
		// Existing engine is a reusable candidate, not verified packet flow.
		inv.Components[deploy.RemoteEngine] = deploy.Ready
	}
	inv.Components[deploy.RemoteExit] = deploy.Unknown
	if !exit.TailscaleInstalled {
		inv.Components[deploy.RemoteExit] = deploy.Missing
	}
	if exit.TailscaleInstalled && exit.TailscaledRunning && exit.Forwarding && (!separate || gateway.SeparateForwardingCandidate(router, exit)) {
		// Approval/use rights must be checked separately before activation.
		inv.Components[deploy.RemoteExit] = deploy.Ready
	}
	inv.Components[deploy.RemotePublisher] = deploy.Missing
	if router.PublisherPresent {
		inv.Components[deploy.RemotePublisher] = deploy.Unknown
	}
	// OS/service manager presence is NOT independent rollback proof.
	inv.RemoteRollback = false
	return json.NewEncoder(out).Encode(inv)
}

func (ops modeObservations) gatewayPath(out io.Writer, local identityProbe, remote pinnedProbe, now time.Time) error {
	p, e := ops.gatewayAuthority(local, now, false)
	if e != nil || p.Binding.Role != contract.Administrator || p.Binding.SSHRouter == "" {
		return errors.New("administrator router reference required")
	}
	read := pinnedInventory(p, remote)
	router, e := read(context.Background(), p.Binding.SSHRouter)
	if e != nil {
		return e
	}
	result := "not-confirmed"
	if p.Binding.SSHExit == "" {
		if router.OpenClashInstalled && router.EngineRunning && router.FW4Observed && router.TailscaleInstalled && router.TailscaledRunning && router.Forwarding {
			result = "same-host-candidate"
		}
	} else {
		exit, e := read(context.Background(), p.Binding.SSHExit)
		if e != nil {
			return e
		}
		if gateway.SeparateForwardingCandidate(router, exit) {
			result = "separate-default-gateway-candidate"
		}
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": result, "evidence": "read-only-observation-not-packet-trace"})
}
