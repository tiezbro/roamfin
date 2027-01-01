package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDetect(t *testing.T) {
	for _, c := range []struct {
		gw, mac string
		want    string
	}{
		{"192.168.50.2", "2:0:0:0:50:1", "office"},
		{"192.168.50.2", "02:00:00:00:50:01", "office"},
		{"192.168.50.2", "", "wait"},
		{"192.168.50.2", "00:11:22:33:44:55", "away"},
		{"10.135.216.17", "", "away"}, {"172.20.10.1", "", "away"},
		{"", "", "wait"}, {"127.0.0.1", "", "wait"}, {"169.254.0.1", "", "wait"}} {
		if classify(c.gw, c.mac) != c.want {
			t.Errorf("%v", c)
		}
	}
}
func TestPlans(t *testing.T) {
	for _, c := range []struct {
		mode, exit                     string
		offers, accept, healthy, owned bool
		want                           string
	}{
		{"office", "", false, true, false, false, "keep"},
		{"office", "", true, true, false, false, "office"},
		{"office", "office", true, true, false, true, "office"},
		{"office", "other", true, true, true, false, "respect"},
		{"away", "", true, false, false, false, "probe"},
		{"away", "", true, false, true, false, "away"},
		{"away", "office", true, true, false, true, "protect"},
		{"away", "office", true, true, false, false, "respect"},
		{"away", "office", true, false, true, false, "respect"},
		{"office", "office", true, true, true, false, "respect"},
		{"away", "office", true, true, true, true, "split"},
		{"away", "office", true, false, true, true, "away"},
		{"wait", "office", true, true, false, true, "wait"},
		{"away", "other", true, false, true, false, "respect"},
		{"paused", "office", true, true, true, true, "release"},
		{"paused", "office", true, true, true, false, "respect"},
	} {
		if got := decide(c.mode, c.exit, c.offers, c.accept, c.healthy, c.owned); got != c.want {
			t.Errorf("%v got %q", c, got)
		}
	}
}

// Synthetic input only. The public source tree has no deployed route list.
func syntheticFeed() string {
	var text strings.Builder
	text.WriteString("define china_ip_route = {\n1.1.8.0/24,\n")
	// 3,200 /16 blocks exceed the minimum feed size and coverage checks.
	for i := 0; i < 3200; i++ {
		fmt.Fprintf(&text, "%d.%d.0.0/16,\n", 175+i/256, i%256)
	}
	text.WriteString("}\n")
	return text.String()
}

func TestReadFeed(t *testing.T) {
	good := syntheticFeed()
	out, err := feed(good + "\nEXCEPTIONS\nset { elements = { 180.163.150.43 } }")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(out, "180.163.150.43/32") {
		t.Fatal("exception")
	}
	for _, p := range out {
		if netip.MustParsePrefix(p).Contains(netip.MustParseAddr("180.163.150.43")) {
			t.Fatal("missed exception")
		}
	}
	for _, bad := range []string{"", "define china_ip_route = {\n0.0.0.0/0\n}", strings.Replace(good, "{", "{\n0.0.0.0/0,", 1), strings.Replace(good, "{", "{\n10.0.0.0/8,", 1), strings.Replace(good, "{", "{\n198.18.0.0/16,", 1), strings.Replace(good, "{", "{\n1.2.3.4/12,", 1)} {
		if _, err = feed(bad + "\nEXCEPTIONS\nset {}"); err == nil {
			t.Fatal("accepted bad feed")
		}
	}
}

func TestIdentity(t *testing.T) {
	s := Status{BackendState: "Running", Self: Peer{TailscaleIPs: []string{self}}, Peer: map[string]Peer{"g": {ID: gatewayID, Online: true, ExitNodeOption: true, TailscaleIPs: []string{peerIP}, AllowedIPs: []string{officeLAN}}}}
	p := Prefs{WantRunning: true, CorpDNS: true, ExitNodeID: gatewayID, RouteAll: true}
	if v := parse(s, p); !v.Running || !v.Ready || !v.Offers || !v.Accept || v.Exit != "office" {
		t.Fatal(v)
	}
	g := s.Peer["g"]
	g.ID = "replaced"
	s.Peer["g"] = g
	if v := parse(s, p); v.Ready || v.Offers || v.Exit != "other" {
		t.Fatal(v)
	}
}
func TestSplitRange(t *testing.T) {
	for _, test := range []struct{ lo, hi uint64 }{{1, 12}, {1024, 2047}, {100, 100}, {100000, 180000}} {
		var ps []string
		splitRange(test.lo, test.hi, &ps)
		next := test.lo
		for _, s := range ps {
			v := block(netip.MustParsePrefix(s))
			if v.lo != next {
				t.Fatal(s)
			}
			next = v.hi + 1
		}
		if next != test.hi+1 {
			t.Fatal(test)
		}
	}
}
