package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func TestPhysicalDefaultV1(t *testing.T) {
	fixture := "default 100.101.102.1 UG utun7\ndefault 192.168.50.2 UGSc en0\n"
	g, d, e := parsePhysicalDefaults(fixture)
	if e != nil || g != "192.168.50.2" || d != "en0" {
		t.Fatal(g, d, e)
	}
	if _, _, e = parsePhysicalDefaults(fixture + "default 192.168.51.2 UGSc en1\n"); e == nil {
		t.Fatal("ambiguous physical default accepted")
	}
	if _, _, e = parsePhysicalDefaults("default 100.101.102.1 UG utun7\n"); e == nil {
		t.Fatal("tunnel used as physical default")
	}
}

func workerNetworkFixture() workerNetwork {
	return workerNetwork{
		path:   physicalPath{Gateway: "10.0.0.1", Interface: "en0", MAC: "02:00:00:00:00:01", Source: "10.0.0.2", Prefix: "10.0.0.0/24"},
		local:  identity.Observation{DeviceID: "device", TailnetID: "tailnet", IPv4: netip.MustParseAddr("100.64.0.2"), Online: true},
		exit:   identity.ExitObservation{ID: "target", IPv4: "100.64.0.3", Online: true},
		tunnel: true,
	}
}

func TestWorkerV1SamplingGap(t *testing.T) {
	start := time.Unix(1000, 0)
	network := workerNetworkFixture()
	for _, tc := range []struct {
		name              string
		elapsed, duration time.Duration
		stable            bool
	}{
		{"normal poll", 5 * time.Second, time.Second, true},
		{"boundary", rt.EvidenceLifetime, 0, true},
		{"wake on same link", rt.EvidenceLifetime + time.Nanosecond, 0, false},
		{"sleep during observation", 5 * time.Second, time.Hour, false},
		{"wall clock reset", -time.Second, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := start.Add(tc.elapsed)
			if got := network.stableAfter(network, start, next, next.Add(tc.duration)); got != tc.stable {
				t.Fatalf("stable = %v, want %v", got, tc.stable)
			}
		})
	}
}

func TestWorkerV1RechecksNetwork(t *testing.T) {
	want := workerNetworkFixture()
	start := time.Unix(1000, 0)
	now := start.Add(5 * time.Second)
	c := rt.Candidate{Gateway: want.path.Gateway, Interface: want.path.Interface, Source: want.path.Source, AuthorizedAt: start, ExpiresAt: start.Add(rt.EvidenceLifetime)}
	if want.matchesCandidate(c, want, start.Add(-time.Second)) {
		t.Fatal("clock rollback during apply extended route authority")
	}
	if !want.matchesCandidate(c, want, now) || want.matchesCandidate(c, want, c.ExpiresAt) {
		t.Fatal("unchanged evidence must be accepted only before expiry")
	}
	for name, change := range map[string]func(*workerNetwork){
		"gateway MAC":   func(n *workerNetwork) { n.path.MAC = "02:00:00:00:00:02" },
		"prefix":        func(n *workerNetwork) { n.path.Prefix = "10.0.0.0/16" },
		"DHCP":          func(n *workerNetwork) { n.path.Source = "10.0.0.3" },
		"interface":     func(n *workerNetwork) { n.path.Interface = "en1" },
		"local address": func(n *workerNetwork) { n.local.IPv4 = netip.MustParseAddr("100.64.0.4") },
		"manual exit":   func(n *workerNetwork) { n.exit.ID = "other" },
		"VPN":           func(n *workerNetwork) { n.tunnel = false },
	} {
		t.Run(name, func(t *testing.T) {
			live := want
			change(&live)
			if live.stableAfter(want, start, now, now) || want.matchesCandidate(c, live, now) {
				t.Fatal("changed network still authorized")
			}
			if !live.stableAfter(live, now, now.Add(5*time.Second), now.Add(5*time.Second)) {
				t.Fatal("new network failed to settle")
			}
		})
	}
}

func TestRouteCoverageReport(t *testing.T) {
	for _, tc := range []struct {
		report string
		code   int
		ok     bool
	}{
		{"managed=1 covered=2 conflicts=0", 0, true},
		{"managed=0 covered=2 conflicts=0", 0, true},
		{"managed=2 covered=1 conflicts=1", 3, true},
		{"managed=0 covered=0 conflicts=2", 3, true},
		{"managed=1 covered=1 conflicts=1", 0, false},
		{"managed=1 covered=2 conflicts=0", 3, false},
		{"managed=1 covered=1 conflicts=0", 0, false},
		{"managed=1 covered=2 conflicts=0", 1, false},
		{"managed=1 kept=0 skipped=1", 0, false},
	} {
		coverage, err := parseCoverage("validated=2 gateway_available=yes interface_index=6\n"+tc.report, tc.code, 2)
		if (err == nil) != tc.ok {
			t.Error(tc, err)
		}
		if tc.ok {
			var status rt.WorkerStatus
			sink := v1Sink{coverage: coverage}
			sink.reportRoutes(&status, rt.Gate{Digest: "verified", Revision: 7})
			want := "route-active"
			if tc.code == 3 {
				want = "route-partial"
			}
			if status.State != want || status.Coverage == nil || *status.Coverage != coverage || status.ActiveDigest != "verified" || status.ActiveRevision != 7 || status.RoutesCleared {
				t.Error(tc, status)
			}
		}
	}
}
