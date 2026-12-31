package rulesource

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestCustomCIDRAndExclusions(t *testing.T) {
	data := []byte("1.1.1.0/24 # demo\n10.1.0.0/16\n8.8.8.0/24\n1.1.1.0/25\n")
	p, e := CIDR(data)
	if e != nil {
		t.Fatal(e)
	}
	except, e := CIDR([]byte("1.1.1.1"))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1000000, 0)
	s, e := Snapshot("00000000000000000000000000000001", "cidr-file", 1, now, time.Hour, p, except)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.Direct) != 2 || s.Direct[0] != "1.1.1.0/24" || s.Direct[1] != "8.8.8.0/24" {
		t.Fatal(s.Direct)
	}
	effective, e := s.EffectiveDirect()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range effective {
		if netip.MustParsePrefix(v).Contains(netip.MustParseAddr("1.1.1.1")) {
			t.Fatal("exception leaked")
		}
	}
	if _, e = CIDR([]byte("0.0.0.0/0")); e == nil {
		t.Fatal("default route accepted")
	}
	if _, e = Snapshot(s.BaseID, "openclash", 1, now, time.Hour, p, except); e == nil {
		t.Fatal("small source mislabelled openclash")
	}
}
func nft(t *testing.T, elements []any) []byte {
	t.Helper()
	raw, e := json.Marshal(map[string]any{"nftables": []any{map[string]any{"metainfo": map[string]any{}}, map[string]any{"set": map[string]any{"family": "inet", "table": "fw4", "name": "china_ip_route", "type": "ipv4_addr", "elem": elements}}}})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestSelectedNFTSet(t *testing.T) {
	raw := nft(t, []any{map[string]any{"prefix": map[string]any{"addr": "1.1.1.0", "len": 25}}, map[string]any{"range": []string{"1.1.1.128", "1.1.1.255"}}, "8.8.8.8"})
	got, e := NFTSet(raw, "inet", "fw4", "china_ip_route")
	if e != nil {
		t.Fatal(e)
	}
	p, e := canonical(got)
	if e != nil || len(p) != 2 || p[0] != "1.1.1.0/24" || p[1] != "8.8.8.8/32" {
		t.Fatal(p, e)
	}
	if _, e = NFTSet(raw, "inet", "fw4", "wrong"); e == nil {
		t.Fatal("wrong set accepted")
	}
	if _, e = NFTSet(nft(t, []any{map[string]any{"elem": map[string]any{"val": "1.1.1.1", "timeout": 1}}}), "inet", "fw4", "china_ip_route"); e == nil {
		t.Fatal("unsupported dynamic entry accepted")
	}
}
