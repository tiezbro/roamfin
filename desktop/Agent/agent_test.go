package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	c, err := decode([]byte(`{"mode":"direct","autoSync":false,"viaOffice":["1.1.8.0","223.5.5.5/32"]}`))
	if err != nil || c.Mode != "direct" || c.AutoSync || c.SyncHours != 6 || len(c.ViaOffice) != 2 || c.ViaOffice[0] != "1.1.8.0/32" {
		t.Fatal(c, err)
	}
	for _, s := range []string{`{"mode":"nope"}`, `{"mode":null}`, `{"Mode":"auto"}`, `{"officeGateway":"192.168.50.2;echo hi"}`, `{"officeMAC":"bad"}`, `{"officeCIDR":"0.0.0.0/0"}`, `{"officeGateway":"192.168.9.1"}`, `{"exitID":"n;kill"}`, `{"exitIP":"127.0.0.1"}`, `{"exitIP":"100.101.102.10"}`, `{"viaOffice":["192.168.50.0/24"]}`, `{"viaOffice":["0.0.0.0/0"]}`, `{"viaOffice":["1.1.8.10/24"]}`, `{"syncHours":0}`, `{"failures":0}`, `{"retrySeconds":0}`, `{"mode":"auto","mode":"direct"}`, `{}{}`, `null`} {
		if _, err = decode([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

// Keep the original validator active, including its minimum size and coverage.
// This generated list belongs only in the individual test's temporary directory.
func seedTestFeed(t *testing.T, dir string) string {
	t.Helper()
	var text strings.Builder
	for i := 0; i < 3200; i++ {
		fmt.Fprintf(&text, "%d.%d.0.0/16\n", 175+i/256, i%256)
	}
	if err := os.WriteFile(filepath.Join(dir, "cn4.txt"), []byte(text.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

func TestExceptionsRestore(t *testing.T) {
	dir := t.TempDir()
	raw := seedTestFeed(t, dir)
	s := defaults()
	s.ViaOffice = []string{"180.101.49.44/32"}
	if _, err := updateFeed(dir, s, nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "cn4.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ranges, err := valid(string(got))
	if err != nil {
		t.Fatal(err)
	}
	a := number(netip.MustParseAddr("180.101.49.44"))
	for _, s := range ranges {
		if s.lo <= a && s.hi >= a {
			t.Fatal("exception not excluded")
		}
	}
	if _, err = updateFeed(dir, defaults(), nil); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(filepath.Join(dir, "cn4.txt"))
	if raw != string(got) {
		t.Fatal("original list not restored")
	}
	if _, err = updateFeed(dir, s, []string{"10.0.0.0/8"}); err == nil {
		t.Fatal("accepted invalid source")
	}
	got, _ = os.ReadFile(filepath.Join(dir, "cn4.txt"))
	if raw != string(got) {
		t.Fatal("corrupted good feed")
	}
}

type fake struct {
	link    link
	view    view
	alive   bool
	clock   time.Time
	changes int
}

func (f *fake) network(settings) link            { return f.link }
func (f *fake) snapshot(settings) (view, error)  { return f.view, nil }
func (f *fake) healthy(settings, bool) bool      { return f.alive }
func (f *fake) still(id string) bool             { return f.view.ExitID == id && id != "" }
func (f *fake) routed() bool                     { return f.view.ExitID != "" }
func (f *fake) fetch(settings) ([]string, error) { return nil, errors.New("no live data in test") }
func (f *fake) set(s settings, exit, accept bool) error {
	f.changes++
	f.view.Accept = accept
	if exit {
		f.view.ExitID = s.ExitID
	} else {
		f.view.ExitID = ""
	}
	return nil
}
func TestHotReload(t *testing.T) {
	dir := t.TempDir()
	seedTestFeed(t, dir)
	f := &fake{link: link{"office", "en0", "192.168.50.2"}, view: view{Running: true, Offers: true, Ready: true}, alive: true, clock: time.Now()}
	a := agent{dir: dir, sys: f}
	c := defaults()
	c.AutoSync = false
	tick := func(times int) {
		t.Helper()
		for i := 0; i < times; i++ {
			f.clock = f.clock.Add(7 * time.Second)
			a.step(f.clock)
		}
	}
	write := func() {
		t.Helper()
		b, _ := json.Marshal(c)
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(exit, lease, subnet bool) {
		t.Helper()
		if f.routed() != exit || exists(filepath.Join(dir, "active")) != lease || f.view.Accept != subnet {
			t.Fatalf("exit %t lease %t accept %t; last action %s", f.routed(), exists(filepath.Join(dir, "active")), f.view.Accept, a.lastAction)
		}
	}
	write()
	tick(3)
	check(false, false, false)
	f.link = link{"away", "en0", "172.20.10.1"}
	tick(3)
	check(true, true, true)
	c.Mode = "full"
	write()
	tick(3)
	check(true, false, true)
	c.Mode = "direct"
	write()
	tick(3)
	check(false, false, true)
	c.Mode = "split"
	c.LANEnabled = false
	write()
	tick(3)
	check(true, true, false)
	c.Fallback = false
	write()
	f.alive = false
	tick(12)
	check(true, true, false)
	c.Fallback = true
	c.Failures = 2
	write()
	tick(5)
	check(true, true, false)
	f.alive = true
	tick(18)
	check(true, true, false)
	os.WriteFile(filepath.Join(dir, "pause"), nil, 0600)
	tick(2)
	check(false, false, false)
	os.Remove(filepath.Join(dir, "pause"))
	tick(3)
	check(true, true, false)
	c.Mode = "auto"
	c.LANEnabled = true
	write()
	f.link = link{"office", "en0", "192.168.50.2"}
	tick(3)
	check(false, false, false)
	c.Mode = "full"
	write()
	tick(3)
	check(true, false, true)
	f.view.ExitID = "manual-other"
	n := f.changes
	c.Mode = "auto"
	write()
	tick(3)
	if n != f.changes {
		t.Fatal("changed other exit")
	}
	f.view.ExitID = c.ExitID
	tick(2)
	if f.changes != n || a.owns() != "" {
		t.Fatal("reclaimed a previously relinquished manual exit")
	}
}
func TestWrongNetworkAndManualHandoff(t *testing.T) {
	d := defaults()
	for _, v := range []struct{ gw, mac, expected string }{
		{"192.168.50.2", "2:0:0:0:50:1", "office"},
		{"192.168.50.2", "00:11:22:33:44:55", "away"},
		{"192.168.50.2", "", "wait"},
		{"172.20.10.1", "", "away"},
		{"", "", "wait"}} {
		if got := d.classify(v.gw, v.mac); got != v.expected {
			t.Errorf("got %s", got)
		}
	}
	dir := t.TempDir()
	f := &fake{link: link{"away", "en0", "10.3.0.1"}, view: view{Running: true, Ready: true, Offers: true, ExitID: "another-node"}, alive: true}
	a := agent{dir: dir, sys: f, cfg: d, last: f.link}
	if a.change(true, true, "") {
		t.Error("overrode a manually selected node during probe")
	}
	if _, e := os.Stat(filepath.Join(dir, "managed")); !os.IsNotExist(e) {
		t.Fatal("stale ownership")
	}
	os.WriteFile(filepath.Join(dir, "testing"), []byte("verify-run"), 0600)
	os.WriteFile(filepath.Join(dir, "active"), []byte("test-lease"), 0600)
	a.step(time.Now())
	if v, _ := os.ReadFile(filepath.Join(dir, "active")); string(v) != "test-lease" {
		t.Fatal("removed test lease")
	}
}

type legacyConflict struct{ *fake }

func (f legacyConflict) network(c settings) link {
	if c.OfficeGateway == defaults().OfficeGateway {
		return link{"office", "en0", "192.168.50.2"}
	}
	return f.link
}
func TestPinnedEndpointAndOriginalOffice(t *testing.T) {
	dir := t.TempDir()
	s := defaults()
	s.OfficeGateway = "192.168.5.1"
	s.OfficeCIDR = "192.168.5.0/24"
	s.AutoSync = false
	data, _ := json.Marshal(s)
	os.WriteFile(filepath.Join(dir, "settings.json"), data, 0600)
	f := &fake{link: link{"away", "en0", "192.168.50.2"}, view: view{Running: true, Ready: true, Offers: true}, alive: true}
	a := agent{dir: dir, sys: legacyConflict{f}}
	for i := 0; i < 3; i++ {
		a.step(time.Now())
	}
	if f.routed() || exists(a.path("active")) {
		t.Fatal("would silently force full tunnel on original office network")
	}
	st := Status{BackendState: "Running", Self: Peer{TailscaleIPs: []string{self}}, Peer: map[string]Peer{"other": {ID: "nOther", TailscaleIPs: []string{s.ExitIP}, Online: true, ExitNodeOption: true}}}
	v := parseState(s, st, Prefs{WantRunning: true, CorpDNS: true})
	if v.Ready || !v.Mismatch {
		t.Fatal("accepted substituted peer")
	}
}

func TestLegacyProtectManualAndMismatchedExit(t *testing.T) {
	for _, mismatch := range []bool{true, false} {
		c := defaults()
		c.AutoSync = false
		dir := t.TempDir()
		data, _ := json.Marshal(c)
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		f := &fake{link: link{"office", "en0", c.OfficeGateway}, view: view{Running: true, ExitID: c.ExitID, Mismatch: mismatch}}
		a := agent{dir: dir, sys: f}
		if mismatch {
			if err := atomic(a.path("managed"), c.ExitID+"\n"); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			a.step(time.Now())
		}
		if f.changes != 0 {
			t.Fatal("unexpected exit change", mismatch)
		}
	}
}
