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
	i.Location = AtBase
	if DecideAgent(i) != ReleaseExit {
		t.Fatal("return home")
	}
	i.Location = Away
	i.Mode = "full"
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
	if DecideAgent(i) != ReleaseExit {
		t.Fatal("explicit fallback")
	}
	i.IdentityReady = false
	if DecideAgent(i) != WaitAgent {
		t.Fatal("stale identity mutation")
	}
}
