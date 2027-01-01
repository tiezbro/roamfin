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

func DecideAgent(i AgentInput) AgentAction {
	if !i.IdentityReady || !i.WorkerReady || i.Target == "" {
		return WaitAgent
	}
	if i.Mode == PreserveExitMode {
		// This mode never changes Tailscale. A user-selected matching live
		// exit is required, and loss of any evidence stops only our lease.
		if i.PreserveExitAllowed && i.StablePhysical && !i.Owned && !i.ManualHold && i.Selected == i.Target && i.ExitOffered && i.ExitOnline && i.TunnelConfirmed && i.RulesFresh && !i.AllowFallback {
			return RenewSplit
		}
		return WaitAgent
	}
	if i.ManualHold || i.Owned && i.Selected == "" || i.Selected != "" && !i.Owned || i.Selected != "" && i.Selected != i.Target {
		return RespectManual
	}
	if i.Location != AtBase && i.Location != Away && !(i.Location == Conflict && i.PublicOverlap && i.StablePhysical) {
		return WaitAgent
	}
	if i.Mode == "direct" || i.Mode == "auto" && i.Location == AtBase || i.Mode == "split" && i.Location == AtBase {
		if i.Owned && i.Selected == i.Target {
			return ReleaseExit
		}
		return WaitAgent
	}
	wantSplit := i.Mode == "auto" || i.Mode == "split"
	if !wantSplit && i.Mode != "full" {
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
