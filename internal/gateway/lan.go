package gateway

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

//go:embed lan.sh
var lanScript string

// LANReport contains candidates only. An interface address without a matching
// DHCP router option needs explicit administrator confirmation. Missing includes
// every requested LAN lacking DHCP evidence, even if it has a candidate.
type LANReport struct {
	Fingerprint  string
	Samples      []contract.NetworkSample
	Missing      []string
	Issues       map[string]string
	OtherRouters map[string]string
}

type sshReader func(context.Context, []string, string) ([]byte, []byte, error)

// ProbeHost checks an independent exit's SSH key without querying its LAN.
func ProbeHost(ctx context.Context, alias string) (string, error) {
	return probeHost(ctx, alias, readSSH)
}
func probeHost(ctx context.Context, alias string, run sshReader) (string, error) {
	args, err := Arguments(alias)
	if err != nil {
		return "", err
	}
	raw, debug, err := run(ctx, args, "exit 0\n")
	if err != nil {
		return "", err
	}
	if len(raw) != 0 {
		return "", errors.New("unexpected exit host output")
	}
	return HostFingerprint(debug)
}

// ProbePinnedLAN runs at setup or explicit refresh only. An empty expected
// pin uses the existing strict known-hosts policy for initial review.
func ProbePinnedLAN(ctx context.Context, alias string, authorized []string, expected string) (LANReport, error) {
	if expected != "" && !lowerSHA.MatchString(expected) {
		return LANReport{}, errors.New("invalid router SSH pin")
	}
	return probeLAN(ctx, alias, authorized, func(ctx context.Context, args []string, script string) ([]byte, []byte, error) {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return runPinnedLAN(sshCommand(c, args), script, expected)
	})
}

// The alias can resolve to a different but known host. Wait for the local
// OpenSSH client's command diagnostic on this very connection before releasing
// any LAN data. Unknown SSH diagnostic formats fail closed.
var sendingShell = regexp.MustCompile(`(?m)^debug1: Sending command: sh -s\r?\n`)

type lanGate struct {
	debug            limited
	input            io.WriteCloser
	script, expected string
	err              error
}

func (g *lanGate) Write(p []byte) (int, error) {
	n, err := g.debug.Write(p)
	if err != nil || g.input == nil || !sendingShell.Match(g.debug) {
		return n, err
	}
	pin, e := HostFingerprint(g.debug)
	if e != nil || g.expected != "" && pin != g.expected {
		g.err = errors.New("router SSH pin changed or unavailable")
	} else {
		_, g.err = io.WriteString(g.input, g.script)
	}
	g.input.Close()
	g.input = nil
	return n, g.err
}

func runPinnedLAN(cmd *exec.Cmd, script, expected string) ([]byte, []byte, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	var out limited
	gate := lanGate{input: in, script: script, expected: expected}
	cmd.Stdout, cmd.Stderr = &out, &gate
	err = cmd.Run()
	if gate.err != nil {
		return nil, nil, gate.err
	}
	if err != nil || gate.input != nil {
		return nil, nil, errors.New("SSH host check or read-only LAN probe failed")
	}
	return out.Bytes(), gate.debug.Bytes(), nil
}

func privateLAN(raw string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(raw)
	return p, e == nil && contract.PrivatePrefix(p) && p.String() == raw
}

func probeLAN(ctx context.Context, alias string, authorized []string, run sshReader) (LANReport, error) {
	args, err := Arguments(alias)
	if err != nil {
		return LANReport{}, err
	}
	scope, script, err := lanRequest(authorized)
	if err != nil {
		return LANReport{}, err
	}
	raw, debug, err := run(ctx, args, script)
	if err != nil {
		return LANReport{}, err
	}
	pin, err := HostFingerprint(debug)
	if err != nil {
		return LANReport{}, err
	}
	return parseLAN(raw, pin, scope)
}

// ProbeDirectLAN uses the same filtered stdin as an alias on a previously
// reviewed deployment target. OpenPinnedTransport verifies the public key
// before the first command and disables ambient SSH configuration.
func ProbeDirectLAN(ctx context.Context, host PinnedHost, identity string, authorized []string) (LANReport, error) {
	scope, script, err := lanRequest(authorized)
	if err != nil {
		return LANReport{}, err
	}
	run, close, err := OpenPinnedTransport(ctx, host, identity)
	if err != nil {
		return LANReport{}, err
	}
	defer close()
	raw, err := run(ctx, "sh -s", []byte(script), 15*time.Second)
	if err != nil {
		return LANReport{}, err
	}
	return parseLAN(raw, host.Fingerprint, scope)
}

func lanRequest(authorized []string) ([]string, string, error) {
	if len(authorized) > 64 {
		return nil, "", errors.New("too many LAN ranges")
	}
	var scope []string
	for i, raw := range authorized {
		p, valid := privateLAN(raw)
		if !valid || slices.Contains(authorized[:i], raw) {
			return nil, "", errors.New("invalid or duplicate LAN scope")
		}
		if p.Bits() <= 30 {
			for _, prior := range scope {
				if p.Overlaps(netip.MustParsePrefix(prior)) {
					return nil, "", errors.New("ambiguous LAN scope")
				}
			}
			scope = append(scope, raw)
		}
	}
	if len(authorized) > 0 && len(scope) == 0 {
		return nil, "", errors.New("host routes do not establish LAN scope")
	}
	// Only canonical IPv4 prefixes (digits, dots and slash) reach the shell.
	// Neither the remote command line nor the SSH process arguments carry them.
	script := "set -- " + strings.Join(scope, " ") + "\n" + lanScript
	return scope, script, nil
}

var lanDevice = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)

var excludedDevice = regexp.MustCompile(`(?i)^(wan|lo$|tun|tap|wg|tailscale|docker|veth)`)

func parseLAN(raw []byte, pin string, scope []string) (LANReport, error) {
	invalid := errors.New("incomplete or ambiguous LAN evidence")
	if len(raw) > 16384 || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return LANReport{}, invalid
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) < 2 || len(lines) > 67 || lines[len(lines)-1] != "done" ||
		(lines[0] != "lan-v1 openwrt" && lines[0] != "lan-v1 linux") {
		return LANReport{}, invalid
	}
	r := LANReport{Fingerprint: pin, Issues: map[string]string{}}
	seen := map[string]bool{}
	var endpoint string
	var port uint16
	for _, line := range lines[1 : len(lines)-1] {
		if strings.HasPrefix(line, "ssh-endpoint ") {
			f := strings.Split(line, " ")
			if len(f) != 3 || endpoint != "" {
				return LANReport{}, invalid
			}
			ip, e := netip.ParseAddr(f[1])
			n, pe := strconv.ParseUint(f[2], 10, 16)
			if e != nil || !ip.Is4() || pe != nil || n == 0 {
				return LANReport{}, invalid
			}
			endpoint, port = ip.String(), uint16(n)
			continue
		}
		fields := strings.Split(line, " ")
		if len(fields) != 6 || fields[0] != "lan" || !lanDevice.MatchString(fields[1]) || excludedDevice.MatchString(fields[1]) {
			return LANReport{}, invalid
		}
		cidr, host, address, router := fields[2], fields[3], fields[4], fields[5]
		p, ok := privateLAN(cidr)
		ip, e := netip.ParseAddr(host)
		mac, me := net.ParseMAC(address)
		if !ok || p.Bits() > 30 || e != nil || !p.Contains(ip) || p.Addr() == ip || !p.Contains(ip.Next()) ||
			me != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" ||
			seen[cidr] || len(scope) > 0 && !slices.Contains(scope, cidr) ||
			lines[0] == "lan-v1 linux" && (len(scope) == 0 || router != "-") {
			return LANReport{}, invalid
		}
		seen[cidr] = true
		source := "interface"
		switch router {
		case "-":
			r.Issues[cidr] = "interface-only"
		case "option-missing", "section-missing", "disabled":
			r.Issues[cidr] = router
		default:
			// An option pointing elsewhere precludes using our own MAC. Do
			// not turn a remote default or a neighbor-cache entry into proof.
			gw, e := netip.ParseAddr(router)
			if e != nil || !p.Contains(gw) || p.Addr() == gw || !p.Contains(gw.Next()) {
				return LANReport{}, invalid
			}
			if gw != ip {
				r.Issues[cidr] = "other-router"
				if r.OtherRouters == nil {
					r.OtherRouters = map[string]string{}
				}
				r.OtherRouters[cidr] = router
				continue
			}
			source = "dhcp"
		}
		if len(r.Samples) >= 16 {
			return LANReport{}, errors.New("too many LAN entrances")
		}
		r.Samples = append(r.Samples, contract.NetworkSample{Gateway: host, MAC: mac.String(), CIDR: cidr, Role: "lan", Source: source})
	}
	// Only the exact interface that accepted the trusted SSH connection
	// can advertise its TCP fallback port; other LAN entrances do not.
	for i := range r.Samples {
		if r.Samples[i].Gateway == endpoint {
			r.Samples[i].TCPProbePort = port
		}
	}
	slices.SortFunc(r.Samples, func(a, b contract.NetworkSample) int { return strings.Compare(a.Gateway, b.Gateway) })
	for _, cidr := range scope {
		if !slices.ContainsFunc(r.Samples, func(s contract.NetworkSample) bool { return s.CIDR == cidr && s.Source == "dhcp" }) {
			if !seen[cidr] {
				r.Issues[cidr] = "unobserved"
			}
			r.Missing = append(r.Missing, cidr)
		}
	}
	return r, nil
}
