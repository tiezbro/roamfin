package rulesource

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func activeFixture(t *testing.T, forward, reverse bool) []byte {
	t.Helper()
	// Generated disjoint /16s separated by a gap, to keep the coverage
	// and canonical prefix-count guard genuine rather than disabling it.
	var elems []string
	for a := 40; a < 70; a++ {
		for b := 0; b < 256; b += 2 {
			if a == 64 {
				continue
			}
			elems = append(elems, fmt.Sprintf("%d.%d.0.0/16", a, b))
		}
	}
	set := func(n string, x []string) any {
		return map[string]any{"set": map[string]any{"family": "inet", "table": "fw4", "name": n, "type": "ipv4_addr", "flags": []string{"interval"}, "elem": x}}
	}
	chain := func(n, h string) any {
		return map[string]any{"chain": map[string]any{"family": "inet", "table": "fw4", "name": n, "hook": h}}
	}
	rule := func(c string, expr []any) any {
		return map[string]any{"rule": map[string]any{"family": "inet", "table": "fw4", "chain": c, "expr": expr}}
	}
	match := func(op, right string) any {
		return map[string]any{"match": map[string]any{"op": op, "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "daddr"}}, "right": right}}
	}
	expr := []any{match("==", "@china_ip_route"), match("!=", "@china_ip_route_pass"), map[string]any{"return": nil}}
	if reverse {
		expr[0] = match("!=", "@china_ip_route")
	}
	hook := "output"
	if forward {
		hook = "prerouting"
	}
	list := []any{set("china_ip_route", elems), set("china_ip_route_pass", []string{"40.0.1.0/24"}), chain("base", hook), chain("openclash", ""), rule("base", []any{map[string]any{"jump": map[string]any{"target": "openclash"}}}), rule("openclash", expr)}
	raw, e := json.Marshal(map[string]any{"nftables": list})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestActiveOpenClashEvidence(t *testing.T) {
	now := time.Unix(1000000, 0)
	base := "00000000000000000000000000000001"
	s, e := ActiveOpenClash(base, 1, now, time.Hour, activeFixture(t, true, false))
	if e != nil {
		t.Fatal(e)
	}
	if s.Source != "openclash" || len(s.Direct) < 3000 || len(s.Exceptions) != 1 {
		t.Fatal("wrong source coverage")
	}
	for _, v := range []struct{ forward, reverse bool }{{false, false}, {true, true}} {
		if _, e := ActiveOpenClash(base, 1, now, time.Hour, activeFixture(t, v.forward, v.reverse)); e == nil {
			t.Fatal("unsafe rule mode accepted")
		}
	}
	raw := strings.ReplaceAll(string(activeFixture(t, true, false)), "@china_ip_route_pass", "@other")
	if _, e := ActiveOpenClash(base, 1, now, time.Hour, []byte(raw)); e == nil {
		t.Fatal("missing exception condition accepted")
	}
	raw = strings.ReplaceAll(string(activeFixture(t, true, false)), `{"return":null}`, `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"unrelated"}},{"return":null}`)
	if _, e := ActiveOpenClash(base, 1, now, time.Hour, []byte(raw)); e == nil {
		t.Fatal("unverified additional predicate accepted")
	}
}

func TestNoDirectEvidenceAfterTerminalVerdict(t *testing.T) {
	now := time.Unix(1000000, 0)
	raw := string(activeFixture(t, true, false))
	for _, chain := range []string{"base", "openclash"} {
		start := `{"rule":{"chain":"` + chain + `","expr":[`
		terminal := start + `{"counter":{}},{"return":null}],"family":"inet","table":"fw4"}},`
		input := strings.Replace(raw, start, terminal+start, 1)
		if input == raw {
			t.Fatal("fixture did not contain chain")
		}
		if _, err := ActiveOpenClash("00000000000000000000000000000001", 1, now, time.Hour, []byte(input)); err == nil {
			t.Errorf("accepted unreachable direct rule in %s", chain)
		}
	}
}
