package main

import "testing"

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
