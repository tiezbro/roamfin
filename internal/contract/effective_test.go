package contract

import (
	"net/netip"
	"testing"
	"time"
)

func TestEffectiveDirect(t *testing.T) {
	s := makeRules(time.Unix(1000000, 0))
	routes, e := s.EffectiveDirect()
	if e != nil {
		t.Fatal(e)
	}
	var count uint64
	for _, r := range routes {
		p := netip.MustParsePrefix(r)
		if p.Contains(netip.MustParseAddr("1.1.1.1")) {
			t.Fatal("exception leaked")
		}
		count += uint64(1) << (32 - p.Bits())
	}
	if count != 511 {
		t.Fatal("wrong coverage", count)
	}
	s.Exceptions = []string{"1.1.1.0/24", "8.8.8.0/24"}
	if _, e := s.EffectiveDirect(); e == nil {
		t.Fatal("empty result accepted")
	}
	s.Exceptions = []string{"8.8.8.0/24"}
	got, e := s.EffectiveDirect()
	if e != nil || len(got) != 1 || got[0] != "1.1.1.0/24" {
		t.Fatal(got, e)
	}
}
