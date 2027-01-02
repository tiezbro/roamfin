package identity

import (
	"encoding/json"
	"testing"
)

func makeStatus(user int, ip string) map[string]any {
	return map[string]any{"BackendState": "Running", "AuthURL": "not-retained",
		"Self":           map[string]any{"ID": "nExampleLocal", "UserID": user, "Online": true, "TailscaleIPs": []string{ip, "fd7a:115c:a1e0::1"}},
		"CurrentTailnet": map[string]any{"Name": "example.invalid", "MagicDNSSuffix": "example.invalid", "StableID": "tailnet1"}}
}
func parse(t *testing.T, m map[string]any) (Observation, error) {
	t.Helper()
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	o, e := ParseStatus(raw)
	return ScopeControl(o, []byte(`{"ControlURL":"https://controlplane.tailscale.com"}`)), e
}
func TestStableObservation(t *testing.T) {
	a, e := parse(t, makeStatus(1, "100.101.102.10"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := parse(t, makeStatus(1, "100.101.102.11"))
	if e != nil {
		t.Fatal(e)
	}
	if a.TailnetID != b.TailnetID || a.DeviceID != b.DeviceID || a.IPv4 == b.IPv4 {
		t.Fatal("address change altered binding or not observed")
	}
	c, e := parse(t, makeStatus(2, "100.101.102.10"))
	if e != nil {
		t.Fatal(e)
	}
	if c.TailnetID == a.TailnetID {
		t.Fatal("different account reused identity")
	}
	m := makeStatus(1, "100.101.102.10")
	m["CurrentTailnet"] = map[string]any{"Name": "other.invalid", "MagicDNSSuffix": "other.invalid", "StableID": "tailnet1"}
	d, e := parse(t, m)
	if e != nil || d.TailnetID == a.TailnetID {
		t.Fatal("changed Tailnet reused identity", e)
	}
	if d.BindingID(true) != a.BindingID(true) || a.BindingID(true) == c.BindingID(true) || a.BindingID(true) == "" {
		t.Fatal("display name changed stable binding, or account identity collapsed")
	}
	m["Self"].(map[string]any)["ID"] = "nOtherNode"
	other, e := parse(t, m)
	if e != nil || other.BindingID(true) == a.BindingID(true) {
		t.Fatal("different node reused stable binding")
	}

}
func TestFailClosed(t *testing.T) {
	for _, ip := range []string{"", "100.100.100.100", "192.168.50.2", "fd7a:115c:a1e0::2", "bad"} {
		if _, e := parse(t, makeStatus(1, ip)); e == nil {
			t.Fatal("accepted", ip)
		}
	}
	m := makeStatus(1, "100.101.102.10")
	m["BackendState"] = "Stopped"
	if _, e := parse(t, m); e == nil {
		t.Fatal("accepted stopped identity")
	}
	m = makeStatus(0, "100.101.102.10")
	if _, e := parse(t, m); e == nil {
		t.Fatal("missing user accepted")
	}
	m = makeStatus(1, "100.101.102.10")
	m["Self"].(map[string]any)["TailscaleIPs"] = []string{"100.101.102.1", "100.101.102.2"}
	if _, e := parse(t, m); e == nil {
		t.Fatal("ambiguous address accepted")
	}
}

func TestSelectedExitRequiresPeer(t *testing.T) {
	m := makeStatus(1, "100.101.102.10")
	m["ExitNodeStatus"] = map[string]any{"ID": "nExampleGateway", "Online": true}
	raw, _ := json.Marshal(m)
	if _, e := ParseSelectedExit(raw); e == nil {
		t.Fatal("unlisted peer accepted")
	}
	m["Peer"] = map[string]any{"one": map[string]any{"ID": "nExampleGateway", "Online": true, "TailscaleIPs": []string{"100.101.102.1"}}}
	raw, _ = json.Marshal(m)
	if _, e := ParseSelectedExit(raw); e == nil {
		t.Fatal("selected peer no longer offers an exit")
	}
	m["Peer"] = map[string]any{"one": map[string]any{"ID": "nExampleGateway", "Online": true, "ExitNodeOption": true, "TailscaleIPs": []string{"100.101.102.1"}}}
	raw, _ = json.Marshal(m)
	exit, e := ParseSelectedExit(raw)
	if e != nil || exit.IPv4 != "100.101.102.1" || !exit.Online {
		t.Fatal(exit, e)
	}
}

func TestSessionManualTarget(t *testing.T) {
	m := makeStatus(1, "100.101.102.10")
	m["Peer"] = map[string]any{"one": map[string]any{"ID": "nExampleGateway", "Online": true, "ExitNodeOption": true, "TailscaleIPs": []string{"100.101.102.1"}}}
	raw, _ := json.Marshal(m)
	p := []byte(`{"WantRunning":true,"CorpDNS":true,"ExitNodeID":"nOther"}`)
	s, e := ParseSession(raw, p, "nExampleGateway", "100.101.102.1")
	if e != nil || s.SelectedID != "nOther" || !s.TargetOffered || !s.TargetOnline {
		t.Fatal(s, e)
	}
	p = []byte(`{"WantRunning":true,"CorpDNS":true,"ExitNodeIP":"100.101.102.99"}`)
	s, e = ParseSession(raw, p, "nExampleGateway", "100.101.102.1")
	if e != nil || s.SelectedID != "unknown-selection" {
		t.Fatal(s, e)
	}
}

func TestSessionRejectsConflictingSelectionAndAmbiguousTarget(t *testing.T) {
	const target, ip = "nExampleGateway", "100.101.102.1"
	m := makeStatus(1, "100.101.102.10")
	peer := func(id, address string, offered bool) any {
		return map[string]any{"ID": id, "TailscaleIPs": []string{address}, "Online": true, "ExitNodeOption": offered}
	}
	peers := map[string]any{"one": peer(target, ip, true)}
	m["Peer"] = peers
	check := func(prefs string) {
		t.Helper()
		raw, _ := json.Marshal(m)
		if _, e := ParseSession(raw, []byte(prefs), target, ip); e == nil {
			t.Error("ambiguous exit accepted")
		}
	}
	check(`{"WantRunning":true,"ExitNodeID":"nExampleGateway","ExitNodeIP":"100.101.102.25"}`)
	for _, other := range []any{peer("nOther", ip, true), peer(target, "100.101.102.25", true), peer(target, ip, false)} {
		peers["two"] = other
		check(`{"WantRunning":true,"CorpDNS":true}`)
	}
}

func TestSessionNeedsIndependentSelectionAndDualStackEvidence(t *testing.T) {
	const id, ip = "nExampleGateway", "100.101.102.1"
	m := makeStatus(1, "100.101.102.10")
	peer := map[string]any{"ID": id, "Online": true, "ExitNodeOption": true, "TailscaleIPs": []string{ip}, "AllowedIPs": []string{"0.0.0.0/0"}}
	m["Peer"] = map[string]any{"one": peer}
	read := func(exit string) (Session, error) {
		raw, _ := json.Marshal(m)
		prefs, _ := json.Marshal(map[string]any{"WantRunning": true, "ExitNodeID": exit})
		return ParseSession(raw, prefs, id, ip)
	}
	if s, e := read(id); e != nil || s.TargetConfirmed || s.TargetDualStack {
		t.Fatal(s, e)
	}
	peer["ExitNode"] = true
	if _, e := read(""); e == nil {
		t.Fatal("peer still marked selected during release")
	}
	m["ExitNodeStatus"] = map[string]any{"ID": id, "Online": true}
	if _, e := read(""); e == nil {
		t.Fatal("unconfirmed release")
	}
	if s, e := read(id); e != nil || !s.TargetConfirmed || s.TargetDualStack {
		t.Fatal(s, e)
	}
	peer["AllowedIPs"] = []string{"::/0", "0.0.0.0/0"}
	if s, e := read(id); e != nil || !s.TargetConfirmed || !s.TargetDualStack {
		t.Fatal(s, e)
	}
}

func TestReleaseOfflineExactSelectionOnly(t *testing.T) {
	const id, ip = "nExampleGateway", "100.101.102.1"
	m := makeStatus(1, "100.101.102.10")
	peer := map[string]any{"ID": id, "Online": false, "TailscaleIPs": []string{ip}}
	m["Peer"] = map[string]any{"one": peer}
	m["ExitNodeStatus"] = map[string]any{"ID": id, "Online": false}
	for _, tc := range []string{"offline", "policy", "other", "missing", "ambiguous"} {
		prefs := id
		switch tc {
		case "other":
			prefs = "nOther"
		case "missing":
			delete(m, "ExitNodeStatus")
		case "ambiguous":
			m["ExitNodeStatus"] = map[string]any{"ID": id}
			peer["TailscaleIPs"] = []string{ip, "100.101.102.3"}
		}
		raw, _ := json.Marshal(m)
		pr, _ := json.Marshal(map[string]any{"WantRunning": true, "ExitNodeID": prefs})
		if _, e := ParseSelectedExit(raw); e == nil {
			t.Fatal("offline route authority")
		}
		s, e := ParseSession(raw, pr, id, ip)
		calls := 0
		if e == nil {
			if s.TargetConfirmed {
				t.Fatal("offline selection usable")
			}
			set := func(arg string) error {
				calls++
				if arg != "--exit-node=" {
					t.Fatal(arg)
				}
				return nil
			}
			e = changeSessionExit(s, s.Observation, id, ip, id, false, func() bool { return tc != "policy" }, set)
		}
		if (e == nil) != (tc == "offline") || (calls == 1) != (tc == "offline") {
			t.Fatal(tc, calls, e)
		}
	}
}

func TestStableAuthorityRequiresControlPlane(t *testing.T) {
	m := makeStatus(1, "100.101.102.10")
	raw, _ := json.Marshal(m)
	o, _ := ParseStatus(raw)
	if o.BindingID(true) != "" {
		t.Fatal("unscoped identity accepted")
	}
	a := ScopeControl(o, []byte(`{"ControlURL":"https://control.example"}`))
	b := ScopeControl(o, []byte(`{"ControlURL":"https://other.example"}`))
	if a.BindingID(true) == "" || a.BindingID(true) == b.BindingID(true) {
		t.Fatal("authority crossed control planes")
	}
	delete(m["CurrentTailnet"].(map[string]any), "StableID")
	raw, _ = json.Marshal(m)
	o, _ = ParseStatus(raw)
	if ScopeControl(o, []byte(`{"ControlURL":"https://control.example"}`)).BindingID(true) != "" {
		t.Fatal("missing stable tailnet identity accepted")
	}
}
