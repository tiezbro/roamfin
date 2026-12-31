package gateway

import (
	"encoding/base64"
	"strings"
	"testing"
)

func sample() ([]byte, []byte) {
	raw := []byte("platform=openwrt\narchitecture=arm64\nroot=yes\ntailscale=yes\ntailscaled=yes\nnft=yes\nopenclash=yes\nengine-running=yes\nfw4=yes\nservice-manager=procd\nforwarding=yes\npublisher=no\ndefault-gateway=192.168.50.2\nfree-kib=12345\n")
	debug := []byte("debug1: Server host key: ssh-ed25519 SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)) + "\n")
	return raw, debug
}
func TestProbeParsing(t *testing.T) {
	raw, debug := sample()
	r, e := ParseReport(raw, debug)
	if e != nil || r.Platform != "openwrt" || !r.Root || !r.FW4Observed || len(r.Fingerprint) != 64 {
		t.Fatal(r, e)
	}
	if _, e = ParseReport(append(raw, []byte("root=no\n")...), debug); e == nil {
		t.Fatal("duplicate field accepted")
	}
	if _, e = ParseReport(raw, []byte("authenticated?")); e == nil {
		t.Fatal("missing identity proof accepted")
	}
}
func TestSSHArguments(t *testing.T) {
	args, e := Arguments("studio-router")
	if e != nil {
		t.Fatal(e)
	}
	for _, must := range []string{"-oStrictHostKeyChecking=yes", "-oForwardAgent=no", "-oClearAllForwardings=yes", "--", "studio-router", "sh -s"} {
		if !strings.Contains(strings.Join(args, " "), must) {
			t.Fatal("missing", must)
		}
	}
	for _, alias := range []string{"-oProxyCommand=bad", "router;echo", "root@router", "a b", ""} {
		if _, e := Arguments(alias); e == nil {
			t.Fatal("unsafe alias accepted", alias)
		}
	}
}
