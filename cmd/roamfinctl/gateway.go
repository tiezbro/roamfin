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
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type gatewayProbe func(context.Context, string) (gateway.Report, error)

// Clean setup precedes the first publisher pin. Once a profile exists,
// require its verified administrator role even for direct CLI invocations.
func canConfigureGateway(probe identityProbe, now time.Time) bool {
	u, o, probeErr := probe()
	uid := uint32(u.UID)
	st, err := config.UserStore(u.Home, uid, false)
	if err != nil {
		return os.IsNotExist(err)
	}
	p, err := st.Load(uid, o, now)
	return os.IsNotExist(err) || (probeErr == nil && err == nil && p.Binding.Role == contract.Administrator)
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
func gatewayInventory(out io.Writer, local identityProbe, remote gatewayProbe, now time.Time) error {
	u, o, e := local()
	if e != nil || !o.Online {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil {
		return e
	}
	if p.Binding.Role != contract.Administrator || p.Binding.SSHRouter == "" {
		return errors.New("administrator management reference required")
	}
	router, e := remote(context.Background(), p.Binding.SSHRouter)
	if e != nil {
		return e
	}
	exit := router
	separate := p.Binding.SSHExit != ""
	if separate {
		exit, e = remote(context.Background(), p.Binding.SSHExit)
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
		if w, e := rt.ReadSystemStatus(now); e == nil && w.BindingFingerprint == fp {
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

func gatewayPath(out io.Writer, local identityProbe, remote gatewayProbe, now time.Time) error {
	u, o, e := local()
	if e != nil || !o.Online {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil || p.Binding.Role != contract.Administrator || p.Binding.SSHRouter == "" {
		return errors.New("administrator router reference required")
	}
	router, e := remote(context.Background(), p.Binding.SSHRouter)
	if e != nil {
		return e
	}
	result := "not-confirmed"
	if p.Binding.SSHExit == "" {
		if router.OpenClashInstalled && router.EngineRunning && router.FW4Observed && router.TailscaleInstalled && router.TailscaledRunning && router.Forwarding {
			result = "same-host-candidate"
		}
	} else {
		exit, e := remote(context.Background(), p.Binding.SSHExit)
		if e != nil {
			return e
		}
		if gateway.SeparateForwardingCandidate(router, exit) {
			result = "separate-default-gateway-candidate"
		}
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": result, "evidence": "read-only-observation-not-packet-trace"})
}

func managementAliases(args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet("management-aliases", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	oldRouter := f.String("old-router", "", "expected prior router")
	oldExit := f.String("old-exit", "", "expected prior exit")
	router := f.String("router", "", "trusted local SSH alias")
	exit := f.String("exit", "", "distinct local SSH alias or empty")
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid management aliases")
	}
	u, o, e := probe()
	if e != nil || !o.Online || u.UID < 501 {
		return errors.New("identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	if e = st.UpdateManagement(uint32(u.UID), o, *oldRouter, *oldExit, *router, *exit, now); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "management-aliases-saved"})
}
