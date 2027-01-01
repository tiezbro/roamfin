package runtime

import "testing"

func TestAgentModesAndManual(t *testing.T) {
	i := AgentInput{Mode: "auto", Location: Away, WorkerReady: true, IdentityReady: true, Target: "target", ExitOffered: true, ExitOnline: true, RulesFresh: true}
	if DecideAgent(i) != SelectExit {
		t.Fatal("auto away")
	}
	i.Selected = "target"
	i.Owned = true
	i.TunnelConfirmed = true
	if DecideAgent(i) != RenewSplit {
		t.Fatal("split lease")
	}
	i.Location = ""
	if DecideAgent(i) != WaitAgent {
		t.Fatal("missing location authorized renewal")
	}
	i.Location = AtBase
	if DecideAgent(i) != ReleaseExit {
		t.Fatal("return home")
	}
	i.Location = Away
	i.Mode = "full"
	if DecideAgent(i) != DegradedFull {
		t.Fatal("unverified full")
	}
	i.DualStack = true
	if DecideAgent(i) != DegradedFull {
		t.Fatal("uncleared routes")
	}
	i.Cleared = true
	if DecideAgent(i) != UseFull {
		t.Fatal("full")
	}
	i.Mode = "direct"
	if DecideAgent(i) != ReleaseExit {
		t.Fatal("direct")
	}
	i.Mode = "auto"
	i.Selected = "other"
	if DecideAgent(i) != RespectManual {
		t.Fatal("other exit overwritten")
	}
	i.Selected = "target"
	i.Owned = false
	if DecideAgent(i) != RespectManual {
		t.Fatal("manual target overwritten")
	}
	i.Owned = true
	i.RulesFresh = false
	if DecideAgent(i) != DegradedFull {
		t.Fatal("silently leaked direct fallback")
	}
	i.AllowFallback = true
	if DecideAgent(i) != DegradedFull {
		t.Fatal("obsolete fallback flag released the exit")
	}
	i.IdentityReady = false
	if DecideAgent(i) != WaitAgent {
		t.Fatal("stale identity mutation")
	}
}

func TestPreserveExitNeverMutatesSelection(t *testing.T) {
	base := AgentInput{Mode: PreserveExitMode, Location: Conflict, WorkerReady: true, IdentityReady: true, Selected: "target", Target: "target", ExitOffered: true, ExitOnline: true, TunnelConfirmed: true, RulesFresh: true, PreserveExitAllowed: true, StablePhysical: true}
	for _, loc := range []Location{Conflict, Waiting, AtBase, Away} {
		i := base
		i.Location = loc
		if got := DecideAgent(i); got != RenewSplit {
			t.Fatal(loc, got)
		}
	}
	for name, mutate := range map[string]func(*AgentInput){
		"no-root-approval": func(i *AgentInput) { i.PreserveExitAllowed = false },
		"unstable":         func(i *AgentInput) { i.StablePhysical = false },
		"manual-hold":      func(i *AgentInput) { i.ManualHold = true },
		"old-owned":        func(i *AgentInput) { i.Owned = true },
		"no-exit":          func(i *AgentInput) { i.Selected = "" },
		"other-exit":       func(i *AgentInput) { i.Selected = "other" },
		"no-fallback":      func(i *AgentInput) { i.AllowFallback = true },
		"stale-rules":      func(i *AgentInput) { i.RulesFresh = false },
		"offline":          func(i *AgentInput) { i.ExitOnline = false },
		"no-tunnel":        func(i *AgentInput) { i.TunnelConfirmed = false },
	} {
		t.Run(name, func(t *testing.T) {
			i := base
			mutate(&i)
			if got := DecideAgent(i); got != WaitAgent {
				t.Fatal(got)
			}
		})
	}
}

func TestModeSessionRechecksAuthorityWithoutReelecting(t *testing.T) {
	var session ModeSession
	i := AgentInput{Mode: "auto", Location: Away, IdentityReady: true, WorkerReady: true, StablePhysical: true, Target: "target", Selected: "target", Owned: true, ExitOffered: true, ExitOnline: true, RulesFresh: true, TunnelConfirmed: true}
	event := PolicyEvent{Network: "confirmed", Authority: "bound", Revision: 1}
	check := func(want AgentAction, transition bool) {
		t.Helper()
		if got, changed := session.Reconcile(event, i); got != want || changed != transition {
			t.Fatal(got, changed)
		}
	}
	check(RenewSplit, true)
	for range 12 {
		check(RenewSplit, false)
	}
	i.RulesFresh = false
	check(DegradedFull, false)
	i.RulesFresh = true
	i.ExitOnline = false
	check(DegradedFull, false)
	i.ExitOnline = true
	i.Location = Waiting
	check(WaitAgent, false)
	i.Location = Away
	check(RenewSplit, false)
	i.ManualHold = true
	check(RespectManual, false)
	i.ManualHold = false
	event.Revision++
	i.Mode = "full"
	i.Cleared = true
	i.DualStack = true
	check(UseFull, true)
	event.Network = "different"
	check(UseFull, true)
	i.WorkerReady = false
	check(WaitAgent, false)
}
