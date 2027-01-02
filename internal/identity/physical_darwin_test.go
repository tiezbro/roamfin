package identity

import (
	"net/netip"
	"testing"
)

func TestFullPublicRoutes(t *testing.T) {
	for _, test := range []struct {
		v6        bool
		good, bad string
	}{
		{false, "192.168.50 link#1 UCS en0\n100.64/10 link#7 UCS utun7\n127 localhost UCS lo0\n224.0.0/4 link#1 UmCS en0", "1.1.1/24"},
		{true, "fe80::%en0/64 link#1 UCI en0\n::1 ::1 UH lo0\nff00::/8 ::1 UmCI lo0\nfd00::/8 link#7 UCS utun7", "2606:4700::/32"},
	} {
		base := "default link#7 UCSg utun7\ndefault link#1 UGScIg en0\n" + test.good + "\n"
		if !publicRoutesTunneled(base, "utun7", test.v6, nil) || publicRoutesTunneled(test.good, "utun7", test.v6, nil) {
			t.Fatal("default or private routes", test)
		}
		for _, row := range []string{test.bad + " link#1 UGSc en0", test.bad + " link#2 UCS utun8", test.bad + " link#7 UR utun7", "default link#1 UGSc en0", "malformed link#1 UCS en0"} {
			if publicRoutesTunneled(base+row, "utun7", test.v6, nil) {
				t.Error("accepted", row)
			}
		}
	}
}

func TestPhysicalDefaultRejectsAmbiguity(t *testing.T) {
	for _, table := range []string{
		"default 192.168.50.1 UGR en0",
		"default 192.168.50.1 UGB en0",
		"default 192.168.50.1 U en0",
		"default 192.168.50.1 UG en-invalid",
		"default 192.168.50.1 UG en1\ndefault link#2 U en0",
	} {
		if _, _, err := ParsePhysicalDefaults(table); err == nil {
			t.Errorf("trusted invalid or ambiguous physical route: %s", table)
		}
	}
}

func TestPhysicalGatewayMAC(t *testing.T) {
	const row = "? (192.168.50.1) at 2:0:0:0:50:1 on en0 ifscope [ethernet]\n"
	const other = "? (192.168.50.1) at 02:00:00:00:50:02 on en1 ifscope [ethernet]\n"
	if got, err := physicalGatewayMAC(row+row+other, "192.168.50.1", "en0"); err != nil || got != "02:00:00:00:50:01" {
		t.Fatalf("physical MAC = %q, err = %v", got, err)
	}
	for _, text := range []string{
		other,
		row + "? (192.168.50.1) at 02:00:00:00:50:02 on en0",
		row + "? (192.168.50.1) at (incomplete) on en0",
		"? (192.168.50.1) at 01:00:00:00:00:00 on en0",
		"? (192.168.50.1) at 0:0:0:0:0:0 on en0",
	} {
		if _, err := physicalGatewayMAC(text, "192.168.50.1", "en0"); err == nil {
			t.Errorf("accepted ambiguous or invalid gateway MAC: %s", text)
		}
	}
}

func TestGatewayRouteRejectsStaleARPAndForwarding(t *testing.T) {
	p := PhysicalPath{Interface: "en0", MAC: "02:00:00:00:50:01"}
	const direct = "interface: en0\nflags: <UP,HOST,LLINFO>\n"
	for _, hop := range []string{"", "gateway: link#8", "gateway: 2:0:0:0:50:1"} {
		if !directGateway(direct+hop, p) {
			t.Fatal(hop)
		}
	}
	for _, bad := range []string{direct + "gateway: 192.168.50.9", direct + "gateway: 2:0:0:0:50:2", direct + "interface: en1", "interface: en0\nflags: <UP,GATEWAY>", "interface: en0", "interface: en1\nflags: <UP>"} {
		if directGateway(bad, p) {
			t.Fatal(bad)
		}
	}
}

func TestFullPublicRoutesDoesNotCountOwnIPv6LoopbackAsEgress(t *testing.T) {
	const base = "default link#7 UCSg utun7\n"
	const own = "2001:db8:1::8 ab:cd:ef:01:02:03 UHL lo0\n"
	local := map[netip.Addr]struct{}{netip.MustParseAddr("2001:db8:1::8"): {}}
	if !publicRoutesTunneled(base+own, "utun7", true, local) {
		t.Fatal("own IPv6 loopback host route is not public egress")
	}
	if publicRoutesTunneled(base+own, "utun7", true, nil) {
		t.Fatal("unverified local address accepted")
	}
	for _, row := range []string{
		"2001:db8:1::9 ab:cd:ef:01:02:03 UHL lo0",
		"2001:db8:1::8/64 ab:cd:ef:01:02:03 UHL lo0",
		"2001:db8:1::8 ab:cd:ef:01:02:03 UHL en0",
		"2001:db8:1::8 ab:cd:ef:01:02:03 UGHL lo0",
		"2001:db8:1::8 ab:cd:ef:01:02:03 UHLR lo0",
		"2001:db8:1::8 ab:cd:ef:01:02:03 UH lo0",
		"2606:4700::/32 link#1 UGSc en0",
	} {
		if publicRoutesTunneled(base+row+"\n", "utun7", true, local) {
			t.Error("accepted nonlocal or unverified route", row)
		}
	}
}
