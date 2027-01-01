package identity

import "testing"

func TestFullPublicRoutes(t *testing.T) {
	for _, test := range []struct {
		v6        bool
		good, bad string
	}{
		{false, "192.168.50 link#1 UCS en0\n100.64/10 link#7 UCS utun7\n127 localhost UCS lo0\n224.0.0/4 link#1 UmCS en0", "1.1.1/24"},
		{true, "fe80::%en0/64 link#1 UCI en0\n::1 ::1 UH lo0\nff00::/8 ::1 UmCI lo0\nfd00::/8 link#7 UCS utun7", "2606:4700::/32"},
	} {
		base := "default link#7 UCSg utun7\ndefault link#1 UGScIg en0\n" + test.good + "\n"
		if !publicRoutesTunneled(base, "utun7", test.v6) || publicRoutesTunneled(test.good, "utun7", test.v6) {
			t.Fatal("default or private routes", test)
		}
		for _, row := range []string{test.bad + " link#1 UGSc en0", test.bad + " link#2 UCS utun8", test.bad + " link#7 UR utun7", "default link#1 UGSc en0", "malformed link#1 UCS en0"} {
			if publicRoutesTunneled(base+row, "utun7", test.v6) {
				t.Error("accepted", row)
			}
		}
	}
}
