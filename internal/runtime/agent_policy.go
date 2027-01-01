package runtime

// Agent policy is independent of the mutation runner. The user agent may
// only release a verified exit it selected or was explicitly authorized to adopt.
type AgentAction string

const (
	WaitAgent     AgentAction = "wait"
	RespectManual AgentAction = "respect-manual"
	SelectExit    AgentAction = "select-exit"
	ReleaseExit   AgentAction = "release-exit"
	UseFull       AgentAction = "full-exit"
	RenewSplit    AgentAction = "renew-split"
	DegradedFull  AgentAction = "degraded-full"
)

type AgentInput struct {
	Mode                string
	Location            Location
	WorkerReady         bool
	IdentityReady       bool
	Selected            string
	Target              string
	Owned               bool
	ManualHold          bool
	ExitOffered         bool
	ExitOnline          bool
	TunnelConfirmed     bool
	RulesFresh          bool
	AllowFallback       bool
	PreserveExitAllowed bool
	StablePhysical      bool
	PublicOverlap       bool
	DualStack           bool
	Cleared             bool
}

// PolicyEvent identifies durable inputs only. The preference revision and
// scoped direct choice are persisted in the profile. A restart reconstructs
// intent only after the same independent physical checks as a network change.
type PolicyEvent struct {
	Authority, Network string
	Revision           uint64
}
type ModeSession struct {
	event      PolicyEvent
	preference string
	location   Location
	desired    string
}

func DecideAgent(i AgentInput) AgentAction {
	var session ModeSession
	action, _ := session.Reconcile(PolicyEvent{}, i)
	return action
}

// Reconcile never remembers permission, liveness, selection or lease evidence.
// A failed check suspends action without replacing the user's intent.
func (s *ModeSession) Reconcile(event PolicyEvent, i AgentInput) (action AgentAction, changed bool) {
	if !i.IdentityReady || !i.WorkerReady || i.Target == "" {
		return WaitAgent, false
	}
	if i.Mode == PreserveExitMode {
		// This mode never changes Tailscale. A user-selected matching live
		// exit is required, and loss of any evidence stops only our lease.
		if i.PreserveExitAllowed && i.StablePhysical && !i.Owned && !i.ManualHold && i.Selected == i.Target && i.ExitOffered && i.ExitOnline && i.TunnelConfirmed && i.RulesFresh && !i.AllowFallback {
			return RenewSplit, false
		}
		return WaitAgent, false
	}
	if i.ManualHold || i.Owned && i.Selected == "" || i.Selected != "" && !i.Owned || i.Selected != "" && i.Selected != i.Target {
		return RespectManual, false
	}
	if i.Location != AtBase && i.Location != Away && !(i.Location == Conflict && i.PublicOverlap && i.StablePhysical) {
		return WaitAgent, false
	}
	// Location is checked independently even on the same MAC and prefix:
	// an unscoped legacy pair still requires its original address.
	if s.event != event || s.preference != i.Mode || s.location != i.Location {
		*s = ModeSession{event: event, preference: i.Mode, location: i.Location, desired: i.Mode}
		if i.Mode == "auto" || i.Mode == "split" {
			s.desired = "split"
			if i.Location == AtBase {
				s.desired = "direct"
			}
		}
		changed = true
	}
	return s.healthAction(i), changed
}

func (s ModeSession) healthAction(i AgentInput) AgentAction {
	if s.desired == "direct" {
		if i.Owned && i.Selected == i.Target {
			return ReleaseExit
		}
		return WaitAgent
	}
	wantSplit := s.desired == "split"
	if !wantSplit && s.desired != "full" {
		return WaitAgent
	}
	if !i.ExitOffered || !i.ExitOnline || wantSplit && !i.RulesFresh {
		if i.Owned && i.Selected == i.Target {
			return DegradedFull
		}
		return WaitAgent
	}
	if i.Selected == "" {
		return SelectExit
	}
	if !i.TunnelConfirmed || !wantSplit && (!i.DualStack || !i.Cleared) {
		return DegradedFull
	}
	if wantSplit {
		return RenewSplit
	}
	return UseFull
}
