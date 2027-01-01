package gateway

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

func sample() ([]byte, []byte) {
	raw := []byte("platform=openwrt\narchitecture=arm64\nroot=yes\ntailscale=yes\ntailscaled=yes\nnft=yes\nopenclash=yes\nengine-running=yes\nfw4=yes\nservice-manager=procd\nforwarding=yes\npublisher=no\ndefault-gateway=192.168.50.2\nipv4-addresses=192.168.50.1,100.101.102.1\nfree-kib=12345\n")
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

func TestSeparateRouterCandidate(t *testing.T) {
	router := Report{Fingerprint: "router", OpenClashInstalled: true, EngineRunning: true, FW4Observed: true, IPv4Addresses: []string{"192.168.50.1", "100.101.102.1"}}
	exit := Report{Fingerprint: "exit", TailscaleInstalled: true, TailscaledRunning: true, Forwarding: true, DefaultGateway: "192.168.50.1"}
	if !SeparateForwardingCandidate(router, exit) {
		t.Fatal("matching distinct forwarding path")
	}
	exit.DefaultGateway = "192.168.50.2"
	if SeparateForwardingCandidate(router, exit) {
		t.Fatal("different upstream")
	}
	exit.DefaultGateway = "100.101.102.1"
	if SeparateForwardingCandidate(router, exit) {
		t.Fatal("Tailnet as physical upstream")
	}
}

func TestProbeDoesNotChooseBetweenDefaultRoutes(t *testing.T) {
	// Run just the filtering pipeline from the SSH probe on fixture rows.
	for _, tc := range []struct{ routes, want string }{
		{"default via 192.168.50.1 dev eth0\n", "192.168.50.1"},
		{"default via 192.168.50.1 dev eth0\ndefault dev tun0\n", ""},
		{"default via 192.168.50.1 dev eth0\ndefault via 192.168.50.2 dev eth1\n", ""},
	} {
		cmd := exec.Command("/usr/bin/awk", defaultGatewayFilter)
		cmd.Stdin = strings.NewReader(tc.routes)
		got, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(got)) != tc.want {
			t.Errorf("ambiguous gateway output %q, want %q, %v", got, tc.want, err)
		}
	}
}
