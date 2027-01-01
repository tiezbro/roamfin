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
	selectionAttempt   config.Ownership
	failures           int
	retryAt            time.Time
	revision, epoch    uint64
	owned              bool
	observed           time.Time
	lastAction         string
	bindingFingerprint string
	sequence           uint64
	location           rt.Location
}

type agentSample struct {
	path              identity.PhysicalPath
	generation, epoch uint64
	started           time.Time
}

func (s agentSample) stableAfter(previous agentSample, now time.Time) bool {
	return s.path == previous.path && s.generation == previous.generation && s.epoch == previous.epoch &&
		!s.started.Before(previous.started) && !now.Before(s.started) && now.Sub(previous.started) <= rt.EvidenceLifetime
}

func workerReady(w rt.WorkerStatus, now time.Time) bool {
	switch w.State {
	case "observing", "route-partial", "profile-or-lease-unavailable", "mode-does-not-authorize-split", "route-not-authorized", "route-active":
		return !now.Before(w.ObservedAt) && now.Sub(w.ObservedAt) <= 20*time.Second
	}
	return false
}

func sameWorker(previous, latest rt.WorkerStatus, started, now time.Time) bool {
	return !now.Before(started) && now.Sub(started) <= rt.EvidenceLifetime && workerReady(latest, now) &&
		latest.Build == previous.Build && latest.ModePolicy == previous.ModePolicy && latest.BindingFingerprint == previous.BindingFingerprint && latest.Epoch == previous.Epoch && latest.Generation == previous.Generation
}

func (a *v1Agent) say(action string) {
	if a.bindingFingerprint != "" {
		_ = a.store.PublishAgentStatus(uint32(a.u.UID), config.AgentStatus{Protocol: 1, Build: agentBuild, BindingFingerprint: a.bindingFingerprint, State: action, Location: string(a.location), PhysicalGateway: a.sample.path.Gateway, PhysicalMAC: a.sample.path.MAC, PhysicalInterface: a.sample.path.Interface, PhysicalSource: a.sample.path.Source, Revision: a.revision, Generation: a.sample.generation, Epoch: a.epoch, Owned: a.owned, PID: os.Getpid(), ObservedAt: a.observed})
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

// The polling loop supplies the system operations. Tests run one complete
// decision at a time against a temporary user store and synthetic observations.
type agentOps struct {
	now        func() time.Time
	local      func() (identity.User, identity.Observation, error)
	worker     func(time.Time) (rt.WorkerStatus, error)
	session    func(identity.User, string, string) (identity.Session, error)
	physical   func() (identity.PhysicalPath, error)
	syncRules  func(context.Context, identity.User, identity.Observation, time.Time) (ruleservice.SyncResult, error)
	tunnel     func(string) bool
	dualStack  func(string) bool
	changeExit func(identity.User, identity.Observation, string, string, string, bool, func() bool) error
}

func (a *v1Agent) step(ops agentOps) {
	a.location = rt.Waiting
	// Wall time includes sleep. A failed poll must break the sample pair.
	started := ops.now().UTC()
	a.observed = started
	a.owned = false
	a.epoch = 0
	previous := a.sample
	a.sample = agentSample{}
	now := started
	uid := uint32(a.u.UID)
	u, o, e := ops.local()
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
	if a.bindingFingerprint != fp || a.revision != profile.Preferences.Revision {
		a.resetRetry()
	}
	if a.bindingFingerprint != fp {
		previous = agentSample{}
		a.pendingUntil = time.Time{}
		a.selectionAttempt = config.Ownership{}
		a.nextSync = time.Time{}
	}
	a.revision = profile.Preferences.Revision
	a.bindingFingerprint = fp
	now = ops.now()
	worker, e := ops.worker(now)
	owned, recordErr := a.store.ReadOwnership(uid)
	if recordErr != nil && !os.IsNotExist(recordErr) {
		a.noLease("ownership record invalid")
		return
	}
	// An observed manual switch relinquishes ownership even while the
	// worker or DHCP is settling. Never use that interval for mutation.
	readyWorker := e == nil && worker.ModePolicy && worker.Build == agentBuild && worker.BindingFingerprint == fp && workerReady(worker, now)
	if readyWorker {
		a.epoch = worker.Epoch
	}
	// A network fetch may block across a network change or a manual switch.
	// Sample selection and the physical link only after it completes.
	cache := contract.Cache{Dir: a.store.Dir, BaseID: profile.Base.ID, Publisher: ed25519.PublicKey(profile.Binding.PublisherKey)}
	if readyWorker && (!now.Before(a.nextSync) || a.nextSync.Sub(now) > 5*time.Minute) {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		result, err := ops.syncRules(ctx, u, o, now)
		cancel()
		now = ops.now().UTC()
		delay := 30 * time.Second
		if err == nil {
			delay = min(5*time.Minute, max(5*time.Second, time.Unix(result.Expires, 0).Sub(now)/2))
		}
		a.nextSync = now.Add(delay)
	}
	session, e := ops.session(u, profile.Base.ExitID, profile.Base.ExitIPv4)
	if e != nil || session.Observation != o {
		a.noLease("selection unavailable")
		return
	}
	ours, manual, wait := a.reconcile(profile, session, owned, recordErr == nil, ops.now().UTC())
	if wait != "" {
		a.noLease(wait)
		return
	}
	a.owned = ours
	if !readyWorker {
		a.noLease("worker not ready")
		return
	}
	physical, e := ops.physical()
	if e != nil {
		a.noLease("physical network unavailable")
		return
	}
	now = ops.now()
	a.sample = agentSample{path: physical, generation: worker.Generation, epoch: worker.Epoch, started: started}
	stable := a.sample.stableAfter(previous, now)
	link := rt.LinkEvidence{Gateway: physical.Gateway, MAC: physical.MAC, Interface: physical.Interface, Source: physical.Source, Prefix: physical.Prefix, Generation: worker.Generation, ObservedAt: started, Stable: stable}
	loc := rt.MatchProfileLocation(profile.Base, profile.Binding.Role, link, now)
	a.location = loc
	pref := profile.Preferences
	if pref.DirectNetwork != "" && loc != rt.Waiting && (loc == rt.AtBase || pref.DirectNetwork != rt.NetworkKey(physical.Gateway, physical.MAC)) {
		// Consume the override permanently, even when the previous network
		// returns. Do not mutate the exit in this preference-writing poll.
		if _, e := a.store.ChooseMode(uid, o, "auto", "", false, pref.Revision, now); e != nil {
			a.noLease("network override changed")
			return
		}
		a.noLease("restoring automatic policy")
		return
	}
	dual := pref.Mode == "full" && session.TargetDualStack && session.TargetConfirmed && ops.dualStack != nil && ops.dualStack(o.IPv4.String())

	_, ruleErr := cache.Current(ops.now())
	input := rt.AgentInput{
		Mode: pref.Mode, Location: loc, WorkerReady: true, IdentityReady: true,
		Selected: session.SelectedID, Target: profile.Base.ExitID, Owned: ours, ManualHold: manual,
		ExitOffered: session.TargetOffered && session.DNSReady, ExitOnline: session.TargetOnline,
		TunnelConfirmed: session.TargetConfirmed && ops.tunnel(o.IPv4.String()),
		DualStack:       dual, Cleared: worker.RoutesCleared, PublicOverlap: pref.NetworkPolicy,
		RulesFresh: ruleErr == nil, AllowFallback: pref.AllowFallback,
		PreserveExitAllowed: worker.AllowPreservedExit, StablePhysical: link.ValidPhysical(now),
	}
	action := rt.DecideAgent(input)
	// Recheck after any blocking CLI work, including the final selection
	// read in ChangeExitChecked. Do not act on a superseded preference.
	current := func() bool {
		p, err := a.store.Load(uid, o, ops.now())
		if err != nil || p.Preferences != profile.Preferences {
			return false
		}
		currentFP, err := rt.ProfileFingerprint(p.Base, p.Binding)
		return err == nil && currentFP == fp
	}
	switch action {
	case rt.SelectExit, rt.ReleaseExit:
		selecting := action == rt.SelectExit
		if delay := a.retryAt.Sub(ops.now().UTC()); delay > 0 && delay <= 90*time.Second {
			a.noLease("exit retry backoff")
			return
		}
		if selecting {
			a.noLease("selecting authorized exit")
			a.pendingUntil = time.Time{}
			a.selectionAttempt = config.Ownership{}
		} else {
			a.noLease("releasing owned exit")
		}
		// Do the blocking link check before re-reading exit preferences.
		if path, err := ops.physical(); err != nil || path != physical {
			a.noLease("physical network changed")
			return
		}
		var attempt config.Ownership
		ready := func() bool {
			if !current() {
				return false
			}
			if selecting && profile.Preferences.Mode != "full" {
				if _, err := cache.Current(ops.now()); err != nil {
					return false
				}
			}
			latest, err := ops.worker(ops.now())
			if err != nil || !sameWorker(worker, latest, started, ops.now()) {
				return false
			}
			if !selecting {
				owned.Phase = "releasing"
				return a.store.WriteOwnership(uid, owned) == nil
			}
			// Prepare recovery only for a selection we are about to attempt.
			attempt = config.Ownership{BindingFingerprint: fp, ExitID: profile.Base.ExitID, PreferenceRevision: profile.Preferences.Revision, Phase: "pending"}
			return a.store.WriteOwnership(uid, attempt) == nil
		}
		if e := ops.changeExit(u, o, profile.Base.ExitID, profile.Base.ExitIPv4, session.SelectedID, selecting, ready); e != nil {
			a.failed(ops.now().UTC())
			a.noLease("exit change not confirmed")
			return
		}
		// A successful command is only a request. The next observation
		// must confirm the change before ownership or leases advance.
		a.selectionAttempt = attempt
		a.pendingUntil = ops.now().UTC().Add(25 * time.Second)
	case rt.RenewSplit:
		rules, e := cache.Current(ops.now())
		if e != nil || !current() {
			a.noLease("rules or profile changed")
			return
		}
		latest, e := ops.worker(ops.now())
		if e != nil || !sameWorker(worker, latest, started, ops.now()) || (profile.Preferences.Mode == rt.PreserveExitMode && !latest.AllowPreservedExit) {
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
		now = ops.now()
		lease := rt.NewLease(latest.Epoch, a.sequence, latest.Generation, profile.Base.ID, profile.Binding.DeviceID, profile.Base.ExitID, rules.Revision, rules.Digest, now)
		lease.PreserveExit = profile.Preferences.Mode == rt.PreserveExitMode
		lease.PublicOverlap = loc == rt.Conflict && !lease.PreserveExit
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
	ops := agentOps{
		now: time.Now, local: identity.ObserveLocal, worker: rt.ReadSystemStatus,
		session: identity.ReadSession, physical: identity.ObservePhysical, tunnel: identity.DefaultTunnel, dualStack: identity.DualStackTunnel,
		syncRules: ruleservice.SyncLocalProfile, changeExit: identity.ChangeExitChecked,
	}
	for {
		a.step(ops)
		select {
		case <-quit:
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}

func (a *v1Agent) resetRetry() { a.failures = 0; a.retryAt = time.Time{} }
func (a *v1Agent) failed(now time.Time) {
	a.failures++
	if a.failures >= 3 {
		a.retryAt = now.Add(90 * time.Second)
		a.failures = 0
	}
}

// The issuing process must observe the requested preference within 25s.
// Peer availability can recover later. A pending file alone (including
// after a crash or failed command) never grants ownership.
func (a *v1Agent) reconcile(p config.Profile, s identity.Session, rec config.Ownership, exists bool, now time.Time) (ours, manual bool, wait string) {
	uid := uint32(a.u.UID)
	target := p.Base.ExitID
	if p.Preferences.Mode == rt.PreserveExitMode {
		if exists {
			return false, false, "detach existing ownership before preserved exit"
		}
		return false, false, ""
	}
	if exists && (rec.BindingFingerprint != a.bindingFingerprint || rec.ExitID != target) {
		return false, false, "ownership belongs to another policy"
	}
	hold := func() (bool, bool, string) {
		a.pendingUntil = time.Time{}
		a.selectionAttempt = config.Ownership{}
		r := config.Ownership{BindingFingerprint: a.bindingFingerprint, ExitID: target, Phase: "manual-hold", PreferenceRevision: p.Preferences.Revision}
		if a.store.WriteOwnership(uid, r) != nil {
			return false, false, "cannot record manual hold"
		}
		return false, true, ""
	}
	clear := func() (bool, bool, string) {
		if a.store.RemoveOwnership(uid) != nil {
			return false, false, "cannot clear exit ownership"
		}
		return false, false, ""
	}
	remaining := a.pendingUntil.Sub(now)
	pending := remaining > 0 && remaining <= 25*time.Second
	switch rec.Phase {
	case "manual-hold":
		if p.Preferences.ResumeRevision > rec.PreferenceRevision && s.SelectedID == "" {
			return clear()
		}
		return false, true, ""
	case "pending":
		issued := a.selectionAttempt == rec && !a.pendingUntil.IsZero() && remaining <= 25*time.Second
		// Persist a witnessed preference only as a guard against silently
		// undoing a manual release across restart. It cannot grant authority.
		if rec.SelectionObserved && (!issued || s.SelectedID != target) {
			return hold()
		}
		if issued && pending && s.SelectedID == target && !s.TargetConfirmed && !rec.SelectionObserved {
			rec.SelectionObserved = true
			if a.store.WriteOwnership(uid, rec) != nil {
				return false, false, "cannot record selected preference"
			}
			a.selectionAttempt = rec
		}
		if issued && pending && s.SelectedID == "" || rec.SelectionObserved && !s.TargetConfirmed {
			return false, false, "waiting for selected exit"
		}
		if s.SelectedID == "" {
			if !a.pendingUntil.IsZero() {
				a.failed(now)
			}
			a.pendingUntil = time.Time{}
			a.selectionAttempt = config.Ownership{}
			return clear()
		}
		if !issued || (!pending && !rec.SelectionObserved) || s.SelectedID != target || !s.TargetConfirmed {
			return hold()
		}
		rec.SelectionObserved = false
		rec.Phase = "owned"
		if a.store.WriteOwnership(uid, rec) != nil {
			return false, false, "cannot record exit ownership"
		}
		a.pendingUntil = time.Time{}
		a.selectionAttempt = config.Ownership{}
		a.resetRetry()
		return true, false, ""
	case "releasing":
		if s.SelectedID == "" {
			a.pendingUntil = time.Time{}
			a.selectionAttempt = config.Ownership{}
			a.resetRetry()
			return clear()
		}
		if s.SelectedID != target {
			return hold()
		}
		if pending {
			return false, false, "releasing owned exit"
		}
		if !a.pendingUntil.IsZero() {
			a.failed(now)
		}
		a.pendingUntil = time.Time{}
		a.selectionAttempt = config.Ownership{}
		rec.Phase = "owned"
		if a.store.WriteOwnership(uid, rec) != nil {
			return false, false, "cannot record exit ownership"
		}
		return true, false, ""
	case "owned":
		if s.SelectedID != target {
			return hold()
		}
		return true, false, ""
	default:
		if s.SelectedID != "" {
			return hold()
		}
		return false, false, ""
	}
}
