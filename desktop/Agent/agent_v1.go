// The generic user service is deliberately a separate entry point. It
// requires a verified local profile and a matching live root worker status;
// it is not installed by the existing v0.1 site package.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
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
	policy             rt.ModeSession
	nextSync           time.Time
	pendingUntil       time.Time
	selectionAttempt   config.Ownership
	failures           int
	retryAt            time.Time
	revision, epoch    uint64
	owned              bool
	observed           time.Time
	lastAction         string
	takeoverOffer      string
	bindingFingerprint string
	sequence           uint64
	location           rt.Location
	routerDisputed     bool
	locationReason     string
}

type agentSample struct {
	path              identity.PhysicalPath
	generation, epoch uint64
	started           time.Time
}

func (s agentSample) stableAfter(previous agentSample, now time.Time) bool {
	return s.path == previous.path && s.generation == previous.generation && s.epoch == previous.epoch &&
		rt.FreshPair(previous.started, s.started, now)
}

func sameWorker(previous, latest rt.WorkerStatus, started, now time.Time) bool {
	return !now.Before(started) && now.Sub(started) <= rt.EvidenceLifetime && latest.Ready(now) &&
		latest.Protocol == previous.Protocol && latest.Build == previous.Build && latest.ModePolicy == previous.ModePolicy && latest.BindingFingerprint == previous.BindingFingerprint && latest.Epoch == previous.Epoch && latest.Generation == previous.Generation
}

func (a *v1Agent) say(action string) {
	if a.bindingFingerprint != "" {
		path := a.sample.path
		_ = a.store.PublishAgentStatus(uint32(a.u.UID), config.AgentStatus{
			Protocol: 1, Build: agentBuild, BindingFingerprint: a.bindingFingerprint, State: action,
			Location: string(a.location), LocationReason: a.locationReason, RouterDisputed: a.routerDisputed,
			PhysicalGateway: path.Gateway, PhysicalMAC: path.MAC, PhysicalInterface: path.Interface,
			PhysicalSource: path.Source, PhysicalPrefix: path.Prefix,
			Revision: a.revision, Generation: a.sample.generation, Epoch: a.epoch, Owned: a.owned,
			TakeoverOffer: a.takeoverOffer, PID: os.Getpid(), ObservedAt: a.observed,
		})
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
	a.location, a.locationReason = rt.Waiting, "physical-unavailable"
	a.takeoverOffer = ""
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
	if e != nil && (!now.Before(a.nextSync) || a.nextSync.Sub(now) > 5*time.Minute) {
		if prior, err := a.store.RenewalSource(uid, o, now); err == nil && prior.Base.UsesTeamTransport() && prior.Binding.Role != contract.Administrator {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			_, _ = ops.syncRules(ctx, u, o, now)
			cancel()
			now = ops.now().UTC()
			a.nextSync = now.Add(30 * time.Second)
			profile, e = a.store.Load(uid, o, now)
		}
	}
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
		a.routerDisputed = false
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
	readyWorker := e == nil && worker.Protocol == rt.Protocol && worker.Generation > 0 && worker.Epoch > 0 && worker.ModePolicy && worker.Build == agentBuild && worker.BindingFingerprint == fp && worker.Ready(now)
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
	// A missing exit observation blocks all actions, but cannot turn a
	// verified physical entrance into an unknown or external network.
	var link rt.LinkEvidence
	if readyWorker {
		if path, err := ops.physical(); err == nil {
			now = ops.now()
			a.sample = agentSample{path: path, generation: worker.Generation, epoch: worker.Epoch, started: started}
			link = rt.LinkEvidence{
				Gateway: path.Gateway, MAC: path.MAC, Interface: path.Interface, Source: path.Source, Prefix: path.Prefix,
				Generation: worker.Generation, ObservedAt: started, Stable: a.sample.stableAfter(previous, now),
			}
			result := rt.ResolveLocation(profile.Base, profile.Binding.Role, link, now)
			a.location, a.locationReason = result.Location, result.Reason
			if probe, _ := profile.Base.RouterProbe(); result.Location == rt.AtBase && probe != "" && probe != link.Gateway {
				for _, sample := range profile.Base.Samples {
					if sample.Gateway == probe && sample.CIDR == link.Prefix && sample.MAC == link.MAC {
						a.routerDisputed = true
					}
				}
			}
		}
	}
	if e != nil || session.Observation != o {
		if errors.Is(e, identity.ErrSelectionChanged) && owned.BindingFingerprint == fp && (owned.Phase == "owned" || owned.SelectionNonce != "" || profile.Preferences.ResumeRevision > owned.PreferenceRevision) {
			if !a.hold(profile, "") {
				a.noLease("cannot record manual hold")
				return
			}
		}
		a.noLease("selection unavailable")
		return
	}
	ours, manual, wait := a.reconcile(profile, session, owned, recordErr == nil, ops.now().UTC())
	if wait != "" {
		a.noLease(wait)
		return
	}
	a.owned = ours
	// reconcile may have just created or migrated a manual hold.
	if manual && session.SelectedID == profile.Base.ExitID && readyWorker {
		owned, e = a.store.ReadOwnership(uid)
		if e != nil || owned.BindingFingerprint != fp || owned.Phase != "manual-hold" {
			a.noLease("ownership record invalid")
			return
		}
		if session.TargetConfirmed && session.TargetOnline && session.TargetOffered {
			a.takeoverOffer = owned.TakeoverKey(profile, worker.Epoch, a.revision+1)
		}
	}
	if !readyWorker {
		a.noLease("worker not ready")
		return
	}
	if link.Generation == 0 {
		a.noLease("physical network unavailable")
		return
	}
	loc, physical := a.location, a.sample.path
	pref := profile.Preferences
	if pref.DirectNetwork != "" && link.ValidPhysical(now) && (loc == rt.AtBase || pref.DirectNetwork != rt.NetworkKey(physical.Prefix, physical.MAC)) {
		// Consume the override permanently, even when the previous network
		// returns. Do not mutate the exit in this preference-writing poll.
		if _, e := a.store.ChooseMode(uid, o, "auto", "", false, pref.Revision, now); e != nil {
			a.noLease("network override changed")
			return
		}
		a.noLease("restoring automatic policy")
		return
	}
	if manual && pref.Takeover != "" && owned.SelectionNonce != "" && session.SelectedID == profile.Base.ExitID {
		if pref.Takeover == owned.TakeoverKey(profile, worker.Epoch, pref.Revision) {
			a.takeoverOffer = ""
			if reason := a.claim(ops, profile, owned, worker, session, cache, loc); reason != "" {
				a.noLease(reason)
				return
			}
			ours, manual, a.owned = true, false, true
		} else if owned.PreferenceRevision < pref.Revision {
			// A different authority or grant must not rearm a stale approval.
			if !a.hold(profile, profile.Base.ExitID) {
				a.noLease("cannot record manual hold")
				return
			}
			a.noLease(string(rt.RespectManual))
			return
		}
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
	event := rt.PolicyEvent{Network: rt.NetworkKey(physical.Prefix, physical.MAC), Authority: fp, Revision: pref.Revision}
	action, changed := a.policy.Reconcile(event, input)
	if changed {
		a.resetRetry()
	}
	// Recheck after any blocking CLI work, including the final selection
	// read in ChangeExitChecked. Do not act on a superseded preference.
	current := func() bool {
		p, err := a.store.Load(uid, o, ops.now())
		if err != nil || p.Preferences != profile.Preferences || p.TeamRevision != profile.TeamRevision {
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
		if !a.recheckPhysical(ops) {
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
				record, err := a.store.ReadOwnership(uid)
				if err != nil || record.Phase != "owned" || record.PolicyEpoch != worker.Epoch || record.BindingFingerprint != fp || record.ExitID != profile.Base.ExitID || record.PreferenceRevision > pref.Revision {
					return false
				}
				record.Phase = "releasing"
				return a.store.WriteOwnership(uid, record) == nil
			}
			// Prepare recovery only for a selection we are about to attempt.
			attempt = config.Ownership{PolicyEpoch: worker.Epoch, BindingFingerprint: fp, ExitID: profile.Base.ExitID, PreferenceRevision: profile.Preferences.Revision, Phase: "pending"}
			return a.store.WriteOwnership(uid, attempt) == nil
		}
		if e := ops.changeExit(u, o, profile.Base.ExitID, profile.Base.ExitIPv4, session.SelectedID, selecting, ready); e != nil {
			if errors.Is(e, identity.ErrSelectionChanged) {
				if !a.hold(profile, "") {
					a.noLease("cannot record manual hold")
					return
				}
				a.noLease(string(rt.RespectManual))
				return
			}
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
		lease.PreferenceRevision = pref.Revision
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
	if exists && (rec.BindingFingerprint != a.bindingFingerprint || rec.ExitID != target || rec.PreferenceRevision > p.Preferences.Revision) {
		return false, false, "ownership belongs to another policy"
	}
	hold := func() (bool, bool, string) {
		if !a.hold(p, s.SelectedID) {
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
	// A missing epoch on an older ownership record is not a new grant.
	if exists && rec.Phase != "manual-hold" && a.epoch != 0 && rec.PolicyEpoch != a.epoch {
		return hold()
	}
	remaining := a.pendingUntil.Sub(now)
	pending := remaining > 0 && remaining <= 25*time.Second
	switch rec.Phase {
	case "manual-hold":
		if (rec.SelectionNonce != "") != (s.SelectedID == target) || rec.OtherSelected != (s.SelectedID != "" && s.SelectedID != target) || s.SelectedID != "" && p.Preferences.ResumeRevision > rec.PreferenceRevision {
			return hold()
		}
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
			// Retire the single-use grant only after our release is observed.
			// A lost hold plus an empty selection must never authorize set.
			if p.Preferences.Takeover != "" {
				if _, err := a.store.ChooseMode(uid, s.Observation, "auto", "", false, p.Preferences.Revision, now); err != nil {
					return false, false, "cannot retire takeover authorization"
				}
			}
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
		if s.SelectedID != "" || p.Preferences.Takeover != "" {
			return hold()
		}
		return false, false, ""
	}
}

func (a *v1Agent) hold(p config.Profile, selected string) bool {
	a.pendingUntil = time.Time{}
	a.selectionAttempt = config.Ownership{}
	a.takeoverOffer = ""
	r := config.Ownership{BindingFingerprint: a.bindingFingerprint, ExitID: p.Base.ExitID, Phase: "manual-hold", PreferenceRevision: p.Preferences.Revision}
	r.OtherSelected = selected != "" && selected != p.Base.ExitID
	if selected == p.Base.ExitID {
		var nonce [32]byte
		rand.Read(nonce[:])
		r.SelectionNonce = hex.EncodeToString(nonce[:])
	}
	return a.store.WriteOwnership(uint32(a.u.UID), r) == nil
}

// A contradictory final observation invalidates both the displayed result
// and the prior half of the next pair, even if the old path soon returns.
func (a *v1Agent) recheckPhysical(ops agentOps) bool {
	path, err := ops.physical()
	if err == nil && path == a.sample.path {
		return true
	}
	a.sample = agentSample{}
	a.location, a.locationReason = rt.Waiting, "physical-settling"
	return false
}

// Claim only the already selected peer. Missing evidence leaves the hold
// intact for the next poll. No call to tailscale set is part of the claim.
func (a *v1Agent) claim(ops agentOps, p config.Profile, r config.Ownership, w rt.WorkerStatus, s identity.Session, cache contract.Cache, loc rt.Location) string {
	if loc != rt.Away && loc != rt.AtBase && loc != rt.Conflict {
		return "takeover waiting for location"
	}
	if !s.TargetConfirmed || !s.TargetOnline || !s.TargetOffered || !s.DNSReady || !ops.tunnel(s.Observation.IPv4.String()) {
		return "takeover waiting for exit"
	}
	if !a.recheckPhysical(ops) {
		return "takeover waiting for location"
	}
	latest, e := ops.session(a.u, p.Base.ExitID, p.Base.ExitIPv4)
	if errors.Is(e, identity.ErrSelectionChanged) || e == nil && latest.Observation == s.Observation && latest.SelectedID != p.Base.ExitID {
		if !a.hold(p, "") {
			return "cannot record manual hold"
		}
		return string(rt.RespectManual)
	}
	if e != nil || latest != s {
		return "takeover waiting for exit"
	}
	rules, e := cache.Current(ops.now())
	if e != nil {
		return "takeover waiting for rules"
	}
	if _, e = rules.EffectiveDirect(); e != nil {
		return "takeover waiting for rules"
	}
	current, e := ops.worker(ops.now())
	now := ops.now().UTC()
	if e != nil || !sameWorker(w, current, a.sample.started, now) || current.Protocol != rt.Protocol || now.Unix() >= rules.Expires {
		return "takeover waiting for worker"
	}
	if a.store.ClaimTakeover(uint32(a.u.UID), s.Observation, r, w.Epoch, now) != nil {
		return "takeover authorization changed"
	}
	a.resetRetry()
	return ""
}
