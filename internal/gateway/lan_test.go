package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Exercise the actual embedded extraction pipeline. Every command reading
// host or network state is replaced, including the platform/file guards.
const syntheticRouter = `
uname() { echo Linux; }
ifstatus() { echo "$1"; }
pidof() { return 0; }
jsonfilter() {
    read -r name
    case "$2:$name" in
      @.up:*) echo true;;
      @.l3_device:lan) echo br-lan;;
      @.l3_device:guest) echo br-lan.20;;
      *) return 1;;
    esac
}
uci() {
    for key in "$@"; do :; done
    case "$key" in
        network.*.proto) echo static;;
        "dhcp.@dhcp[0]"|"dhcp.@dhcp[1]") echo dhcp;;
        "dhcp.@dhcp[0].interface") echo lan;;
        "dhcp.@dhcp[1].interface") echo guest;;
        "dhcp.@dhcp[0].dhcp_option") echo "6,192.168.50.9|3,192.168.50.2";;
        "dhcp.@dhcp[1].dhcp_option") echo "option:router,192.168.60.7";;
        *) return 1;;
    esac
}
ip() {
    case "$*" in
        "-4 route show default") echo "default via 192.168.50.1 dev br-lan";;
        "-4 route show scope link") printf '%s\n' \
            "192.168.50.0/24 dev br-lan proto kernel scope link src 192.168.50.2" \
            "192.168.60.0/24 dev br-lan.20 proto kernel src 192.168.60.7" \
            "192.168.70.0/24 dev wan scope link src 192.168.70.3" \
            "100.101.102.0/24 dev tailscale0 scope link src 100.101.102.3" \
            "192.168.80.0/24 dev eth0 scope link src 192.168.80.2";;
        "-4 addr show dev br-lan scope global") echo '    inet 192.168.50.2/24 scope global br-lan';;
        "-4 addr show dev br-lan.20 scope global") echo '    inet 192.168.60.7/24 scope global br-lan.20';;
        "link show dev br-lan") printf '1: br-lan: <BROADCAST,UP,LOWER_UP>\n    link/ether 02:00:00:aa:10:01\n';;
        "link show dev br-lan.20") printf '3: br-lan.20@br-lan: <UP,MULTICAST>\n    link/ether 02:00:00:aa:20:01\n';;
        *) exit 98;;
    esac
}
`

func fixtureLAN(t *testing.T, platform, fixture string, scope ...string) (LANReport, error) {
	t.Helper()
	return probeLAN(context.Background(), "router", scope, func(_ context.Context, args []string, script string) ([]byte, []byte, error) {
		if script != "set -- "+strings.Join(scope, " ")+"\n"+lanScript || args[len(args)-1] != "sh -s" || !slices.Contains(args, "-oStrictHostKeyChecking=yes") {
			t.Fatal("unexpected probe")
		}
		cmd := exec.Command("/bin/sh", "-s")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"LC_ALL=C"}
		dhcpFile := "true"
		if platform == "no-dhcp-file" {
			platform = "openwrt"
			dhcpFile = "false"
		}
		platformGuard := "false"
		if platform == "openwrt" {
			platformGuard = "true"
		}
		script = strings.NewReplacer("[ -r /etc/openwrt_release ]", platformGuard,
			"[ -r /etc/config/dhcp ]", dhcpFile, "[ -r /etc/config/network ]", "true",
			"/sys/class/net/", "./fake-sys/", "/proc/net/vlan/", "./fake-vlan/").Replace(script)
		cmd.Stdin = strings.NewReader(fixture + "\n" + script)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("fixture script failed: %v, %s", err, raw)
		}
		_, debug := sample()
		return raw, debug, err
	})
}

func TestLANScriptOpenWrtVLANAndLinux(t *testing.T) {
	const first = "192.168.50.0/24"
	const second = "192.168.60.0/24"
	scope := []string{first, second, "192.168.70.0/24", "192.168.80.0/24"}
	r, e := fixtureLAN(t, "openwrt", syntheticRouter, scope...)
	if e != nil || len(r.Samples) != 2 || r.Samples[0].Gateway != "192.168.50.2" || r.Samples[0].MAC != "02:00:00:aa:10:01" ||
		r.Samples[1].Source != "dhcp" || r.Samples[1].CIDR != second || r.Samples[1].MAC != "02:00:00:aa:20:01" || !slices.Equal(r.Missing, scope[2:]) {
		t.Fatal(r, e)
	}
	r, e = fixtureLAN(t, "openwrt", syntheticRouter)
	if e != nil || len(r.Samples) != 1 || r.Samples[0].CIDR != first {
		t.Fatal("unscoped preview must be limited to primary LAN", r, e)
	}
	r, e = fixtureLAN(t, "linux", syntheticRouter, scope...)
	if e != nil || len(r.Samples) != 1 || r.Samples[0].Source != "interface" || r.Samples[0].CIDR != second || !slices.Equal(r.Missing, scope) {
		t.Fatal(r, e)
	}
	r, e = fixtureLAN(t, "linux", syntheticRouter)
	if e != nil || len(r.Samples) != 0 {
		t.Fatal(r, e)
	}
}

func TestLANScriptInsufficientOrConflictingDHCP(t *testing.T) {
	const scope = "192.168.50.0/24"
	for _, tc := range []struct {
		option string
		want   int
		fail   bool
	}{
		{"6,192.168.50.9", 1, false},
		{"3,192.168.50.1", 0, false},
		{"3,192.168.50.2|3,192.168.50.1", 0, true},
		{"3,192.168.50.1,192.168.50.2", 0, true},
	} {
		r, e := fixtureLAN(t, "openwrt", strings.Replace(syntheticRouter, "6,192.168.50.9|3,192.168.50.2", tc.option, 1), scope)
		if (e != nil) != tc.fail || len(r.Samples) != tc.want || e == nil && !slices.Equal(r.Missing, []string{scope}) || tc.want == 1 && r.Samples[0].Source != "interface" {
			t.Fatal(tc, r, e)
		}
	}
}

func TestLANRejectsBadEvidence(t *testing.T) {
	const scope = "192.168.50.0/24"
	const row = "lan br-lan 192.168.50.0/24 192.168.50.2 02:00:00:00:50:02 192.168.50.2\n"
	_, debug := sample()
	for _, bad := range []string{row + row, strings.Replace(row, "br-lan", "wan", 1), strings.Replace(row, "02:", "03:", 1), strings.Replace(row, ".2 ", ".255 ", 1),
		strings.ReplaceAll(row, "192.168.50.", "100.101.102."), strings.ReplaceAll(row, "192.168.50.", "192.168.51."), strings.Repeat("x", 16384)} {
		_, e := probeLAN(context.Background(), "router", []string{scope}, func(context.Context, []string, string) ([]byte, []byte, error) {
			return []byte("lan-v1 openwrt\n" + bad + "done\n"), debug, nil
		})
		if e == nil {
			t.Fatal("malformed or ambiguous LAN accepted")
		}
	}
	for _, invalid := range [][]string{{scope, scope}, {"192.168.0.0/16", scope}, {"10.0.0.0/7"}, {"192.168.50.1/32"}, {"fd00::/64"}, {scope + "; echo invalid"}} {
		if _, e := probeLAN(context.Background(), "router", invalid, nil); e == nil {
			t.Fatal(invalid)
		}
	}
}

func TestProbeExitAndSSHLimits(t *testing.T) {
	_, debug := sample()
	for _, bad := range [][]byte{nil, append([]byte("spoof: "), debug...), append([]byte("debug1: Server host certificate: fake\n"), debug...), bytes.Repeat(debug, 2), append(bytes.Repeat([]byte{'\n'}, 65537), debug...)} {
		if _, e := HostFingerprint(bad); e == nil {
			t.Fatal("accepted ambiguous host evidence")
		}
	}
	got, err := probeHost(context.Background(), "exit", func(_ context.Context, args []string, script string) ([]byte, []byte, error) {
		if script != "exit 0\n" || args[len(args)-2] != "exit" {
			t.Fatal(args, script)
		}
		return nil, debug, nil
	})
	if err != nil || got != strings.Repeat("0", 64) {
		t.Fatal(got, err)
	}
	_, err = probeLAN(context.Background(), "router", nil, func(context.Context, []string, string) ([]byte, []byte, error) {
		return nil, debug, errors.New("SSH unavailable")
	})
	if err == nil {
		t.Fatal("transport failure accepted")
	}
	var out limited
	if _, err = io.Copy(&out, io.LimitReader(strings.NewReader(strings.Repeat("x", 65537)), 65537)); err == nil || len(out.Bytes()) > 65536 {
		t.Fatal("unbounded SSH output")
	}
}

func TestPinnedLANWithholdsScopeUntilSameConnectionVerified(t *testing.T) {
	_, debug := sample()
	matching := strings.Repeat("0", 64)
	const sent = "debug1: Sending command: sh -s\r\n"
	const script = "set -- 192.168.50.0/24\n"
	for _, tc := range []struct {
		name, expected, diagnostic string
		accept                     bool
	}{
		{"initial-known-host", "", string(debug) + sent, true},
		{"pinned", matching, string(debug) + sent, true},
		{"different-known-host", strings.Repeat("1", 64), string(debug) + sent, false},
		{"missing-key", matching, sent, false},
		{"ambiguous-key", matching, string(debug) + string(debug) + sent, false},
		{"banner", matching, "banner: " + string(debug) + sent, false},
		{"no-command", matching, string(debug), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			// Local process stands in for ssh. Record exactly what would cross
			// the wire, including any bytes sent even on a failed command.
			dir := t.TempDir()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1" >&2
if [ "$2" = no-command ]; then exit 0; fi
/bin/cat > received`, "fixture", tc.diagnostic, tc.name)
			cmd.Dir = dir
			_, _, err := runPinnedLAN(cmd, script, tc.expected)
			if (err == nil) != tc.accept || ctx.Err() != nil {
				t.Fatal("unexpected gate outcome", err, ctx.Err())
			}
			got, err := os.ReadFile(dir + "/received")
			if tc.name == "no-command" && os.IsNotExist(err) {
				return
			}
			if err != nil || tc.accept && string(got) != script || !tc.accept && len(got) != 0 {
				t.Fatalf("unexpected LAN payload %q: %v", got, err)
			}
		})
	}
}

func TestDHCPExtractionReasons(t *testing.T) {
	const scope = "192.168.50.0/24"
	for _, tc := range []struct {
		name, from, to, reason string
		fail                   bool
	}{
		{"confirmed", "", "", "", false},
		{"no-option", "6,192.168.50.9|3,192.168.50.2", "6,192.168.50.9", "option-missing", false},
		{"disabled", "network.*.proto)", `"dhcp.@dhcp[0].ignore") echo 1;; network.*.proto)`, "disabled", false},
		{"no-section", `"dhcp.@dhcp[0]"|`, "", "section-missing", false},
		{"redirect", "3,192.168.50.2", "3,192.168.50.1", "other-router", false},
		{"conflict", "3,192.168.50.2", "3,192.168.50.2|3,192.168.50.1", "", true},
		{"no-dhcp-file", "", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform := "openwrt"
			if tc.name == "no-dhcp-file" {
				platform = tc.name
			}
			r, e := fixtureLAN(t, platform, strings.Replace(syntheticRouter, tc.from, tc.to, 1), scope)
			if (e != nil) != tc.fail || r.Issues[scope] != tc.reason {
				t.Fatal(r, e)
			}
			if tc.fail {
				return
			}
			if tc.reason == "other-router" {
				if len(r.Samples) != 0 || r.OtherRouters[scope] != "192.168.50.1" {
					t.Fatal(r)
				}
				return
			}
			if len(r.Samples) != 1 || (r.Samples[0].Source == "dhcp") != (tc.reason == "") {
				t.Fatal(r)
			}
		})
	}
}

func TestPinnedSSHProbePortOnlyOnExactLANInterface(t *testing.T) {
	// Exercise extraction itself in addition to parsing. Only the server endpoint
	// of the authenticated session can nominate a TCP capability.
	fixture := syntheticRouter + "\nSSH_CONNECTION='192.0.2.10 54321 192.168.50.2 2222'; export SSH_CONNECTION\n"
	actual, err := fixtureLAN(t, "openwrt", fixture, "192.168.50.0/24", "192.168.60.0/24")
	if err != nil || len(actual.Samples) != 2 || actual.Samples[0].TCPProbePort != 2222 || actual.Samples[1].TCPProbePort != 0 {
		t.Fatal("wrong SSH session capability", actual, err)
	}

	pin := strings.Repeat("a", 64)
	scope := []string{"192.168.50.0/24", "192.168.60.0/24"}
	prefix := "lan-v1 openwrt\nlan br-lan 192.168.50.0/24 192.168.50.2 02:00:00:aa:10:01 192.168.50.2\nlan br-lan.20 192.168.60.0/24 192.168.60.7 02:00:00:aa:20:01 disabled\n"
	for _, tc := range []struct {
		row  string
		port uint16
		bad  bool
	}{
		{"ssh-endpoint 192.168.50.2 2222\n", 2222, false},
		{"ssh-endpoint 100.101.102.2 22\n", 0, false},
		{"", 0, false},
		{"ssh-endpoint 192.168.50.2 0\n", 0, true},
		{"ssh-endpoint 192.168.50.2 65536\n", 0, true},
		{"ssh-endpoint 192.168.50.2 22\nssh-endpoint 192.168.50.2 22\n", 0, true},
	} {
		r, e := parseLAN([]byte(prefix+tc.row+"done\n"), pin, scope)
		if tc.bad {
			if e == nil {
				t.Fatal("accepted malformed endpoint", tc.row)
			}
			continue
		}
		if e != nil || len(r.Samples) != 2 || r.Samples[0].TCPProbePort != tc.port || r.Samples[1].TCPProbePort != 0 {
			t.Fatal(tc.row, r, e)
		}
	}
}
