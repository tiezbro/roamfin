// Package gateway implements bounded, read-only discovery of administrator
// targets. SSH trust comes from the operator's existing known-hosts policy;
// credentials and arbitrary remote output are never embedded in a plan.
package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var aliasPattern = regexp.MustCompile(`^[A-Za-z0-9_][-A-Za-z0-9_.]{0,252}$`)
var keyPattern = regexp.MustCompile(`(?m)^debug1: Server host key: [^ \r\n]+ SHA256:([A-Za-z0-9+/]{43})=?\r?$`)

// A device-only default also makes the physical upstream ambiguous.
const defaultGatewayFilter = `$1=="default" {count++; if ($2=="via") gw=$3} END {if(count==1 && gw!="") print gw}`

const probeScript = `set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
case "$(uname -s)" in Linux) platform=linux;; *) platform=unsupported;; esac
if [ -r /etc/openwrt_release ]; then platform=openwrt; fi
case "$(uname -m)" in aarch64|arm64) architecture=arm64;; x86_64) architecture=amd64;; *) architecture=unsupported;; esac
has(){ if command -v "$1" >/dev/null 2>&1; then printf yes; else printf no; fi; }
running(){ if command -v pidof >/dev/null 2>&1 && pidof "$1" >/dev/null 2>&1; then printf yes; else printf no; fi; }
printf 'platform=%s\narchitecture=%s\n' "$platform" "$architecture"
if [ "$(id -u)" = 0 ]; then printf 'root=yes\n'; else printf 'root=no\n'; fi
printf 'tailscale=%s\ntailscaled=%s\nnft=%s\n' "$(has tailscale)" "$(running tailscaled)" "$(has nft)"
if [ -f /etc/init.d/openclash ]; then printf 'openclash=yes\n'; else printf 'openclash=no\n'; fi
if [ "$(running clash)" = yes ] || [ "$(running mihomo)" = yes ]; then printf 'engine-running=yes\n'; else printf 'engine-running=no\n'; fi
if command -v nft >/dev/null 2>&1 && nft -j list table inet fw4 >/dev/null 2>&1; then printf 'fw4=yes\n'; else printf 'fw4=no\n'; fi
if [ -x /sbin/procd ]; then printf 'service-manager=procd\n'; elif command -v systemctl >/dev/null 2>&1; then printf 'service-manager=systemd\n'; else printf 'service-manager=unknown\n'; fi
if [ -r /proc/sys/net/ipv4/ip_forward ] && [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]; then printf 'forwarding=yes\n'; else printf 'forwarding=no\n'; fi
if [ -x /usr/lib/roamfin-gateway/roamfin-rules ]; then printf 'publisher=yes\n'; else printf 'publisher=no\n'; fi
if command -v ip >/dev/null 2>&1; then
  gateway=$(ip -4 route show default | awk '` + defaultGatewayFilter + `' || true)
  printf 'default-gateway=%s\n' "$gateway"
else printf 'default-gateway=\n'; fi
addresses=$(ip -4 addr show scope global 2>/dev/null | awk '$1=="inet" {split($2,a,"/"); if(n++)printf ","; printf "%s",a[1]}' || true)
printf 'ipv4-addresses=%s\n' "$addresses"
space=$(df -Pk / 2>/dev/null | awk 'NR==2 && $4 ~ /^[0-9]+$/ {print $4}')
printf 'free-kib=%s\n' "$space"
`

type Report struct {
	Fingerprint        string   `json:"fingerprint"`
	Platform           string   `json:"platform"`
	Architecture       string   `json:"architecture"`
	Root               bool     `json:"root"`
	TailscaleInstalled bool     `json:"tailscaleInstalled"`
	TailscaledRunning  bool     `json:"tailscaledRunning"`
	NFT                bool     `json:"nft"`
	OpenClashInstalled bool     `json:"openClashInstalled"`
	EngineRunning      bool     `json:"engineRunning"`
	FW4Observed        bool     `json:"fw4Observed"`
	ServiceManager     string   `json:"serviceManager"`
	Forwarding         bool     `json:"forwarding"`
	PublisherPresent   bool     `json:"publisherPresent"`
	DefaultGateway     string   `json:"defaultGateway,omitempty"`
	IPv4Addresses      []string `json:"ipv4Addresses,omitempty"`
	FreeKiB            uint64   `json:"freeKiB"`
}

func HostFingerprint(debug []byte) (string, error) {
	if len(debug) > 65536 {
		return "", errors.New("SSH diagnostics too large")
	}
	// Reject duplicate diagnostics, even identical ones. A host certificate
	// is a different trust mechanism and cannot stand in for a public key pin.
	if bytes.Count(debug, []byte("Server host key:")) != 1 || bytes.Contains(debug, []byte("Server host certificate:")) {
		return "", errors.New("SSH host key missing or ambiguous")
	}
	match := keyPattern.FindSubmatch(debug)
	if match == nil {
		return "", errors.New("SSH host key not observed")
	}
	raw, e := base64.RawStdEncoding.Strict().DecodeString(string(match[1]))
	if e != nil || len(raw) != 32 {
		return "", errors.New("invalid SSH host key evidence")
	}
	return hex.EncodeToString(raw), nil
}
func ParseReport(raw, debug []byte) (Report, error) {
	var out Report
	fp, e := HostFingerprint(debug)
	if e != nil {
		return out, e
	}
	out.Fingerprint = fp
	if len(raw) == 0 || len(raw) > 16384 {
		return Report{}, errors.New("invalid gateway observation")
	}
	values := map[string]string{}
	allowed := map[string]bool{"platform": true, "architecture": true, "root": true, "tailscale": true, "tailscaled": true, "nft": true, "openclash": true, "engine-running": true, "fw4": true, "service-manager": true, "forwarding": true, "publisher": true, "default-gateway": true, "ipv4-addresses": true, "free-kib": true}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] || strings.ContainsAny(value, "\r\n\x00") {
			return Report{}, errors.New("unexpected SSH output")
		}
		if _, exists := values[key]; exists {
			return Report{}, errors.New("duplicate gateway observation")
		}
		values[key] = value
	}
	if len(values) != len(allowed) {
		return Report{}, errors.New("incomplete gateway observation")
	}
	out.Platform = values["platform"]
	out.Architecture = values["architecture"]
	out.ServiceManager = values["service-manager"]
	if out.Platform != "openwrt" && out.Platform != "linux" && out.Platform != "unsupported" {
		return Report{}, errors.New("unknown gateway platform")
	}
	if out.Architecture != "amd64" && out.Architecture != "arm64" && out.Architecture != "unsupported" {
		return Report{}, errors.New("unknown gateway architecture")
	}
	if out.ServiceManager != "procd" && out.ServiceManager != "systemd" && out.ServiceManager != "unknown" {
		return Report{}, errors.New("unknown service manager")
	}
	for key, dst := range map[string]*bool{"root": &out.Root, "tailscale": &out.TailscaleInstalled, "tailscaled": &out.TailscaledRunning, "nft": &out.NFT, "openclash": &out.OpenClashInstalled, "engine-running": &out.EngineRunning, "fw4": &out.FW4Observed, "forwarding": &out.Forwarding, "publisher": &out.PublisherPresent} {
		v := values[key]
		if v != "yes" && v != "no" {
			return Report{}, errors.New("invalid capability result")
		}
		*dst = v == "yes"
	}
	if v := values["default-gateway"]; v != "" {
		addr, e := netip.ParseAddr(v)
		if e != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
			return Report{}, errors.New("invalid gateway observation")
		}
		out.DefaultGateway = addr.String()
	}
	if v := values["ipv4-addresses"]; v != "" {
		seen := map[string]bool{}
		for _, text := range strings.Split(v, ",") {
			ip, e := netip.ParseAddr(text)
			if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || seen[ip.String()] || len(out.IPv4Addresses) >= 64 {
				return Report{}, errors.New("invalid gateway interface addresses")
			}
			seen[ip.String()] = true
			out.IPv4Addresses = append(out.IPv4Addresses, ip.String())
		}
	}
	if v := values["free-kib"]; v != "" {
		out.FreeKiB, e = strconv.ParseUint(v, 10, 64)
		if e != nil {
			return Report{}, errors.New("invalid free space observation")
		}
	}
	return out, nil
}
func Arguments(alias string) ([]string, error) {
	if !aliasPattern.MatchString(alias) {
		return nil, errors.New("invalid local SSH alias")
	}
	return []string{"-T", "-v", "-oBatchMode=yes", "-oFingerprintHash=sha256", "-oVerifyHostKeyDNS=no", "-oForwardX11=no", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no", "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oPermitLocalCommand=no", "-oControlMaster=no", "-oControlPath=none", "-oConnectTimeout=5", "-oConnectionAttempts=1", "--", alias, "sh -s"}, nil
}

// Keep the io.Writer limit on every copy path (including io.ReaderFrom).
type limited []byte

func (b *limited) Bytes() []byte { return *b }

func (b *limited) Write(p []byte) (int, error) {
	if len(p) > 65536-len(*b) {
		return 0, fmt.Errorf("gateway observation too large")
	}
	*b = append(*b, p...)
	return len(p), nil
}
func Probe(ctx context.Context, alias string) (Report, error) {
	return ProbePinned(ctx, alias, "")
}
func ProbePinned(ctx context.Context, alias, expected string) (Report, error) {
	args, e := Arguments(alias)
	if e != nil {
		return Report{}, e
	}
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, debug, e := runPinnedLAN(sshCommand(c, args), probeScript, expected)
	if e != nil {
		return Report{}, e
	}
	return ParseReport(raw, debug)
}

func sshCommand(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "HOME=" + os.Getenv("HOME"), "SSH_AUTH_SOCK=" + os.Getenv("SSH_AUTH_SOCK")}
	cmd.WaitDelay = time.Second
	return cmd
}

func readSSH(ctx context.Context, args []string, script string) ([]byte, []byte, error) {
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := sshCommand(c, args)
	cmd.Stdin = strings.NewReader(script)
	var out, debug limited
	cmd.Stdout = &out
	cmd.Stderr = &debug
	if e := cmd.Run(); e != nil {
		return nil, nil, errors.New("SSH connection or read-only gateway probe failed")
	}
	return out.Bytes(), debug.Bytes(), nil
}

// SeparateForwardingCandidate checks only the independently observed Linux
// default gateway against a private interface address on the OpenClash host.
// Packet flow, exit permission and Tailscale transport exclusions are separate.
func SeparateForwardingCandidate(router, exit Report) bool {
	if router.Fingerprint == "" || exit.Fingerprint == "" || router.Fingerprint == exit.Fingerprint || !router.OpenClashInstalled || !router.EngineRunning || !router.FW4Observed || !exit.Forwarding || !exit.TailscaleInstalled || !exit.TailscaledRunning {
		return false
	}
	gw, e := netip.ParseAddr(exit.DefaultGateway)
	if e != nil || !gw.Is4() || !gw.IsPrivate() {
		return false
	}
	for _, addr := range router.IPv4Addresses {
		if addr == gw.String() {
			return true
		}
	}
	return false
}
