package config

import "testing"

func TestLegacyPreviewNoImplicitActivation(t *testing.T) {
	raw := []byte(`{"mode":"split","officeGateway":"192.168.50.2","officeMAC":"02:00:00:00:50:01","officeCIDR":"192.168.50.0/24","exitIP":"100.101.102.1","exitID":"nExampleGateway","fallback":true}`)
	p, e := PreviewLegacy(raw)
	if e != nil || p.Status != "preview-only" || p.PreviousMode != "split" || p.SuggestedMode != "direct" {
		t.Fatal(p, e)
	}
	duplicate := append([]byte(`{"mode":"full",`), raw[1:]...)
	if _, e := PreviewLegacy(duplicate); e == nil {
		t.Fatal("duplicate accepted")
	}
	unknown := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"password":"untrusted"}`)...)
	if _, e := PreviewLegacy(unknown); e == nil {
		t.Fatal("unknown field accepted")
	}
}
