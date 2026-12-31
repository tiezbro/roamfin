package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoutePathChangesOnDHCPRenewal(t *testing.T) {
	link := link{Mode: "away", Device: "en1", Gateway: "10.0.0.1"}
	path := func(ip string) routePath {
		t.Helper()
		return pathFor(link, []net.Addr{
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("10.0.1.2"), Mask: net.CIDRMask(24, 32)},
		})
	}
	before := path("10.0.0.2")
	if before == (routePath{}) || before != path("10.0.0.2") || before == path("10.0.0.3") {
		t.Fatal("worker must invalidate its cached path when only the local IP changes")
	}
	if path("10.0.0.1") != (routePath{}) || path("10.0.2.3") != (routePath{}) {
		t.Fatal("accepted an unusable source address")
	}
	link.Device = "en2"
	if before == path("10.0.0.2") {
		t.Fatal("worker ignored interface change")
	}
}

func TestLeaseChecks(t *testing.T) {
	uid := uint32(os.Getuid())
	read := func(path string, max int64, ttl time.Duration) (string, error) {
		return readOwned(path, max, ttl, uid)
	}
	path := filepath.Join(t.TempDir(), "heartbeat")
	if err := os.WriteFile(path, []byte("10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwned(path, 64, 35*time.Second, uid+1); err == nil {
		t.Fatal("accepted a file belonging to another user")
	}
	v, e := read(path, 64, 35*time.Second)
	if e != nil || v != "10.0.0.1" {
		t.Fatal(v, e)
	}
	if _, e := read(path, 3, 35*time.Second); e == nil {
		t.Fatal("oversized heartbeat accepted")
	}
	if err := os.Symlink(path, path+"-link"); err != nil {
		t.Fatal(err)
	}
	if _, e := read(path+"-link", 64, 35*time.Second); e == nil {
		t.Fatal("symlink accepted")
	}
	before := time.Now().Add(-time.Minute)
	if err := os.Chtimes(path, before, before); err != nil {
		t.Fatal(err)
	}
	if _, e := read(path, 64, 35*time.Second); e == nil {
		t.Fatal("stale lease accepted")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, e := read(path, 64, 0); e == nil {
		t.Fatal("non-private file accepted")
	}
}
func TestFeedCIDRAndAddressExceptions(t *testing.T) {
	input := syntheticFeed() + "\nEXCEPTIONS\nset china_ip_route_pass { elements = { 1.1.8.0/26, 1.1.8.60-1.1.8.198, 1.1.8.228 } }"
	out, e := feed(input)
	if e != nil {
		t.Fatal(e)
	}
	ip := netip.MustParseAddr("1.1.8.0")
	for i := 0; i < 256; i++ {
		good := i >= 199 && i != 228
		found := false
		for _, s := range out[:10] {
			if netip.MustParsePrefix(s).Contains(ip) {
				found = true
			}
		}
		if good != found {
			t.Fatal(i, good, found)
		}
		ip = ip.Next()
	}
}
