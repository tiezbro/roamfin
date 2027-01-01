// The generic user service is deliberately a separate entry point. It
// requires a verified local profile and a matching live root worker status;
// it is not installed by the existing v0.1 site package.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

var agentBuild = "development"

type v1Agent struct {
	u                  identity.User
	store              config.Store
	sample             agentSample
	nextSync           time.Time
	pendingUntil       time.Time
	lastAction         string
	bindingFingerprint string
	sequence           uint64
	location           rt.Location
}

type agentSample struct {
	path       identity.PhysicalPath
	generation uint64
	started    time.Time
}

func (s agentSample) stableAfter(previous agentSample, now time.Time) bool {
	return s.path == previous.path && s.generation == previous.generation &&
		!s.started.Before(previous.started) && !now.Before(s.started) && now.Sub(previous.started) <= rt.EvidenceLifetime
}

func workerReady(w rt.WorkerStatus, now time.Time) bool {
	return !now.Before(w.ObservedAt) && now.Sub(w.ObservedAt) <= 20*time.Second &&
		w.State != "attestation-changed" && w.State != "stopped" && w.State != "identity-unavailable"
}

func sameWorker(previous, latest rt.WorkerStatus, started, now time.Time) bool {
	return !now.Before(started) && now.Sub(started) <= rt.EvidenceLifetime && workerReady(latest, now) &&
		latest.BindingFingerprint == previous.BindingFingerprint && latest.Epoch == previous.Epoch && latest.Generation == previous.Generation
}

func (a *v1Agent) say(action string) {
	if a.bindingFingerprint != "" {
		_ = a.store.PublishAgentStatus(uint32(a.u.UID), config.AgentStatus{Protocol: 1, Build: agentBuild, BindingFingerprint: a.bindingFingerprint, State: action, Location: string(a.location), PhysicalGateway: a.sample.path.Gateway, PhysicalMAC: a.sample.path.MAC, PID: os.Getpid(), ObservedAt: time.Now()})
	}
	if action != a.lastAction {
		log.Print("v1: ", action)
		a.lastAction = action
	}
}
func (a *v1Agent) noLease(action string) {
	_ = a.store.RemoveLease(uint32(a.u.UID))
	a.say(action)
}
func (a *v1Agent) step() {
	a.location = rt.Waiting
	// Wall time includes sleep. A failed poll must break the sample pair.
	started := time.Now().UTC()
	previous := a.sample
	a.sample = agentSample{}
	now := started
	uid := uint32(a.u.UID)
	u, o, e := identity.ObserveLocal()
	if e != nil || u != a.u {
		a.noLease("identity unavailable")
		return
	}
	profile, e := a.store.Load(uid, o, now)
	if e != nil {
		a.noLease("profile unavailable")
		return
	}
	fp, e := rt.ProfileFingerprint(profile.Base, profile.Binding)
	if e != nil {
		a.noLease("profile fingerprint unavailable")
		return
	}
	a.bindingFingerprint = fp
	now = time.Now()
	worker, e := rt.ReadSystemStatus(now)
	if e != nil || worker.BindingFingerprint != fp || !workerReady(worker, now) {
		a.noLease("worker not ready")
		return
	}
	session, e := identity.ReadSession(u, profile.Base.ExitID, profile.Base.ExitIPv4)
	if e != nil || session.Observation.DeviceID != o.DeviceID || session.Observation.TailnetID != o.TailnetID {
		a.noLease("selection unavailable")
		return
	}
	physical, e := identity.ObservePhysical()
	if e != nil {
		a.noLease("physical network unavailable")
		return
	}
	now = time.Now()
	a.sample = agentSample{physical, worker.Generation, started}
	stable := a.sample.stableAfter(previous, now)
	link := rt.LinkEvidence{Gateway: physical.Gateway, MAC: physical.MAC, Interface: physical.Interface, Source: physical.Source, Prefix: physical.Prefix, Generation: worker.Generation, ObservedAt: started, Stable: stable}
	loc := rt.MatchProfileLocation(profile.Base, profile.Binding.Role, link, now)
	a.location = loc

	// Rules update is independent of route application. Failure keeps the
	// last signed snapshot until its explicit expiry; no SSH is used by members.
	cache := contract.Cache{Dir: a.store.Dir, BaseID: profile.Base.ID, Publisher: ed25519.PublicKey(profile.Binding.PublisherKey)}
	rules, ruleErr := cache.Current(now)
	if !now.Before(a.nextSync) {
		a.nextSync = now.Add(5 * time.Minute)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		_, syncErr := ruleservice.SyncLocalProfile(ctx, u, o, now)
		cancel()
		if syncErr == nil {
			rules, ruleErr = cache.Current(time.Now())
		}
	}
	owned, recordErr := a.store.ReadOwnership(uid)
	if recordErr != nil && !os.IsNotExist(recordErr) {
		a.noLease("ownership record invalid")
		return
	}
	manual := false
	ours := false
	if profile.Preferences.Mode == rt.PreserveExitMode && recordErr == nil {
		a.noLease("detach existing ownership before preserved exit")
		return
	}
	if recordErr == nil {
		if owned.BindingFingerprint != fp || owned.ExitID != profile.Base.ExitID {
			a.noLease("ownership belongs to another policy")
			return
		}
		switch owned.Phase {
		case "pending":
			if !a.pendingUntil.IsZero() && time.Now().Before(a.pendingUntil) && session.SelectedID == profile.Base.ExitID {
				owned.Phase = "owned"
				if a.store.WriteOwnership(uid, owned) != nil {
					a.noLease("cannot record selection ownership")
					return
				}
				ours = true
			} else if !a.pendingUntil.IsZero() && time.Now().Before(a.pendingUntil) && session.SelectedID == "" {
				a.noLease("waiting for selected exit")
				return
			} else {
				owned.Phase = "manual-hold"
				owned.PreferenceRevision = profile.Preferences.Revision
				manual = true
				if a.store.WriteOwnership(uid, owned) != nil {
					a.noLease("cannot preserve manual hold")
					return
				}
			}
		case "owned":
			if session.SelectedID == profile.Base.ExitID {
				ours = true
			} else {
				owned.Phase = "manual-hold"
				owned.PreferenceRevision = profile.Preferences.Revision
				manual = true
				if a.store.WriteOwnership(uid, owned) != nil {
					a.noLease("cannot preserve manual hold")
					return
				}
			}
		case "manual-hold":
			manual = owned.PreferenceRevision == profile.Preferences.Revision
			if !manual {
				// Explicit user preference revision permits reconsideration, not
				// seizure of an already manually selected exit.
				if a.store.RemoveOwnership(uid) != nil {
					a.noLease("cannot reset manual hold")
					return
				}
			}
		}
	}
	input := rt.AgentInput{Mode: profile.Preferences.Mode, Location: loc, WorkerReady: true, IdentityReady: true, Selected: session.SelectedID, Target: profile.Base.ExitID, Owned: ours, ManualHold: manual, ExitOffered: session.TargetOffered && session.DNSReady, ExitOnline: session.TargetOnline, TunnelConfirmed: identity.DefaultTunnel(o.IPv4.String()), RulesFresh: ruleErr == nil, AllowFallback: profile.Preferences.AllowFallback, PreserveExitAllowed: worker.AllowPreservedExit, StablePhysical: stable}
	action := rt.DecideAgent(input)
	switch action {
	case rt.SelectExit:
		a.noLease("selecting authorized exit")
		// Check the same worker and identity again immediately before mutation.
		if latest, e := rt.ReadSystemStatus(time.Now()); e != nil || !sameWorker(worker, latest, started, time.Now()) {
			return
		}
		rec := config.Ownership{BindingFingerprint: fp, ExitID: profile.Base.ExitID, PreferenceRevision: profile.Preferences.Revision, Phase: "pending"}
		if e := a.store.WriteOwnership(uid, rec); e != nil {
			return
		}
		if e := identity.ChangeExit(u, o, profile.Base.ExitID, profile.Base.ExitIPv4, "", true); e != nil {
			return
		}
		a.pendingUntil = time.Now().UTC().Add(25 * time.Second)
	case rt.ReleaseExit:
		a.noLease("releasing owned exit")
		if latest, e := rt.ReadSystemStatus(time.Now()); e != nil || !sameWorker(worker, latest, started, time.Now()) {
			return
		}
		if e := identity.ChangeExit(u, o, profile.Base.ExitID, profile.Base.ExitIPv4, profile.Base.ExitID, false); e != nil {
			return
		}
		_ = a.store.RemoveOwnership(uid)
	case rt.RenewSplit:
		latest, e := rt.ReadSystemStatus(time.Now())
		if e != nil || !sameWorker(worker, latest, started, time.Now()) || (profile.Preferences.Mode == rt.PreserveExitMode && !latest.AllowPreservedExit) {
			a.noLease("worker generation changed")
			return
		}
		if latest.Sequence >= a.sequence {
			a.sequence = latest.Sequence
		}
		if a.sequence == ^uint64(0) {
			a.noLease("lease sequence exhausted")
			return
		}
		a.sequence++
		now = time.Now()
		if _, e := cache.Current(now); e != nil {
			a.noLease("rules expired")
			return
		}
		lease := rt.NewLease(latest.Epoch, a.sequence, latest.Generation, profile.Base.ID, profile.Binding.DeviceID, profile.Base.ExitID, rules.Revision, rules.Digest, now)
		lease.PreserveExit = profile.Preferences.Mode == rt.PreserveExitMode
		raw, e := lease.Encode()
		if e != nil || a.store.WriteLease(uid, raw) != nil {
			a.noLease("cannot renew route lease")
			return
		}
		a.say("split lease published")
	default:
		a.noLease(string(action))
	}
}
func runAgentV1() error {
	u, e := identity.CurrentUser()
	if e != nil {
		return e
	}
	store, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return errors.New("local profile not initialized")
	}
	lock, e := store.LockUserAgent(uint32(u.UID))
	if e != nil {
		return e
	}
	defer lock.Close()
	a := v1Agent{u: u, store: store}
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	defer store.RemoveLease(uint32(u.UID))
	for {
		a.step()
		select {
		case <-quit:
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}
