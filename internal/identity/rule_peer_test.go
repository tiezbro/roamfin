package identity

import (
	"strings"
	"testing"
)

func TestRulePeerRequiresActualNodeNotJustCGNATAddress(t *testing.T) {
	raw := `{"BackendState":"Running","Self":{"ID":"nLocal","UserID":1,"Online":true,"TailscaleIPs":["100.101.102.5"]},"CurrentTailnet":{"Name":"test","MagicDNSSuffix":"test.ts.net"},"Peer":{"p":{"ID":"nGateway","Online":true,"TailscaleIPs":["100.101.102.1"]}}}`
	o, e := ParseStatus([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	if e = ParseRulePeer([]byte(raw), nil, o, "nGateway", "100.101.102.1"); e != nil {
		t.Fatal(e)
	}
	for _, mutated := range []string{
		strings.Replace(raw, `"nGateway"`, `"nOther"`, 1),
		strings.Replace(raw, `"100.101.102.1"`, `"100.101.102.6"`, 1),
		strings.Replace(raw, `"ID":"nGateway","Online":true`, `"ID":"nGateway","Online":false`, 1),
		strings.Replace(raw, `"ID":"nGateway","Online":true`, `"ID":"nGateway","Online":true,"Expired":true`, 1),
		strings.Replace(raw, `"Name":"test"`, `"Name":"other"`, 1),
	} {
		if ParseRulePeer([]byte(mutated), nil, o, "nGateway", "100.101.102.1") == nil {
			t.Fatal("unverified peer accepted")
		}
	}
}
