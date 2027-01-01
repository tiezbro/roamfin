package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

type PinnedHost struct {
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Fingerprint string `json:"hostKeySHA256"`
}

var lowerSHA = regexp.MustCompile("^[0-9a-f]{64}$")
var stageID = regexp.MustCompile("^[0-9a-f]{32}$")

func (h PinnedHost) Validate() error {
	ip, e := netip.ParseAddr(h.Address)
	if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || h.Port < 1 || h.Port > 65535 || !lowerSHA.MatchString(h.Fingerprint) {
		return errors.New("direct IPv4, SSH port and independently verified host key required")
	}
	return nil
}

// PinnedKnownHost accepts only a scanned public key matching the previously
// verified SHA-256 fingerprint. Keyscan itself establishes no trust.
func PinnedKnownHost(raw []byte, h PinnedHost) ([]byte, error) {
	if e := h.Validate(); e != nil {
		return nil, e
	}
	if len(raw) > 65536 {
		return nil, errors.New("host key output limit")
	}
	allowed := map[string]bool{"ssh-ed25519": true, "ssh-rsa": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || strings.HasPrefix(line, "#") || !allowed[fields[1]] {
			continue
		}
		b, e := base64.StdEncoding.DecodeString(fields[2])
		if e != nil || len(b) > 16384 {
			continue
		}
		d := sha256.Sum256(b)
		if hex.EncodeToString(d[:]) == h.Fingerprint {
			return []byte("roamfin-gateway " + fields[1] + " " + fields[2] + "\n"), nil
		}
	}
	return nil, errors.New("SSH key differs from independently verified host")
}

type RemoteCommand func(context.Context, string, []byte, time.Duration) ([]byte, error)

func OpenPinnedTransport(ctx context.Context, h PinnedHost, identity string) (RemoteCommand, func(), error) {
	if e := h.Validate(); e != nil {
		return nil, nil, e
	}
	if identity != "" && !filepath.IsAbs(identity) {
		return nil, nil, errors.New("SSH key path must be absolute")
	}
	ctxScan, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scan := exec.CommandContext(ctxScan, "/usr/bin/ssh-keyscan", "-T", "5", "-p", strconv.Itoa(h.Port), "-t", "ed25519,ecdsa,rsa", h.Address)
	var out limited
	scan.Stdout = &out
	scan.Stderr = io.Discard
	if e := scan.Run(); e != nil {
		return nil, nil, errors.New("SSH key scan failed")
	}
	known, e := PinnedKnownHost(out.Bytes(), h)
	if e != nil {
		return nil, nil, e
	}
	dir, e := os.MkdirTemp("", "roamfin-pinned-ssh-")
	if e != nil {
		return nil, nil, e
	}
	cleanup := func() { os.RemoveAll(dir) }
	name := filepath.Join(dir, "known_hosts")
	if e = os.WriteFile(name, known, 0600); e != nil {
		cleanup()
		return nil, nil, e
	}
	args := []string{"-F", "/dev/null", "-p", strconv.Itoa(h.Port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + name, "-o", "HostKeyAlias=roamfin-gateway", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no", "-o", "VerifyHostKeyDNS=no", "-o", "PermitLocalCommand=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2", "-T"}
	if identity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", identity)
	}
	args = append(args, "--", "root@"+h.Address)
	run := func(ctx context.Context, script string, in []byte, timeout time.Duration) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/ssh", append(append([]string{}, args...), script)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "HOME=" + os.Getenv("HOME"), "SSH_AUTH_SOCK=" + os.Getenv("SSH_AUTH_SOCK")}
		cmd.Stdin = bytes.NewReader(in)
		var out, diagnostic limited
		cmd.Stdout = &out
		cmd.Stderr = &diagnostic
		cmd.WaitDelay = time.Second
		if e := cmd.Run(); e != nil {
			return nil, errors.New("pinned gateway operation failed or interrupted; inspect exact transaction before retry")
		}
		return out.Bytes(), nil
	}
	return run, cleanup, nil
}

type RemoteProposal struct {
	Schema int            `json:"schema"`
	Host   PinnedHost     `json:"host"`
	Stage  string         `json:"stageId"`
	Plan   gs.InstallPlan `json:"plan"`
}

func (p RemoteProposal) Validate() error {
	if p.Schema != 1 || !stageID.MatchString(p.Stage) {
		return errors.New("invalid remote stage")
	}
	if e := p.Host.Validate(); e != nil {
		return e
	}
	return p.Plan.Validate()
}
func (p RemoteProposal) Digest() (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:]), nil
}
func DecodeRemoteProposal(raw []byte) (RemoteProposal, error) {
	var p RemoteProposal
	if len(raw) > 65536 || json.Unmarshal(raw, &p) != nil {
		return p, errors.New("remote proposal invalid")
	}
	b, e := json.Marshal(p)
	if e != nil || !bytes.Equal(b, raw) {
		return p, errors.New("remote proposal must be canonical")
	}
	return p, p.Validate()
}
func digestOf(b []byte) string   { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func stagePath(id string) string { return "/tmp/roamfin-stage-" + id }
func stageGuard(dir string) string {
	return "set -eu; umask 077; [ \"$(id -u)\" = 0 ]; [ -d " + dir + " ]; [ ! -L " + dir + " ]; [ \"$(stat -c %u:%a " + dir + ")\" = 0:700 ]; "
}
func shaGuard(path, digest string) string {
	return "[ ! -L " + path + " ]; [ \"$(sha256sum " + path + " | cut -d ' ' -f 1)\" = " + digest + " ]; "
}
func PrepareRemote(ctx context.Context, h PinnedHost, artifact []byte, expectedSHA string, c gs.Config, run RemoteCommand) (RemoteProposal, error) {
	var empty RemoteProposal
	if h.Validate() != nil || c.Validate() != nil || run == nil || !lowerSHA.MatchString(expectedSHA) || len(artifact) < 64 || len(artifact) > 32<<20 || digestOf(artifact) != expectedSHA {
		return empty, errors.New("invalid remote preparation inputs")
	}
	id, e := contract.NewID()
	if e != nil {
		return empty, e
	}
	dir := stagePath(id)
	if _, e = run(ctx, "set -eu; umask 077; [ \"$(id -u)\" = 0 ]; mkdir -m 700 "+dir, nil, 10*time.Second); e != nil {
		return empty, e
	}
	if _, e = run(ctx, stageGuard(dir)+"set -C; cat >"+dir+"/roamfin-rules; chmod 700 "+dir+"/roamfin-rules; "+shaGuard(dir+"/roamfin-rules", expectedSHA), artifact, 90*time.Second); e != nil {
		return empty, e
	}
	config, _ := json.Marshal(c)
	if _, e = run(ctx, stageGuard(dir)+"set -C; cat >"+dir+"/config.json; "+shaGuard(dir+"/config.json", digestOf(config)), config, 10*time.Second); e != nil {
		return empty, e
	}
	raw, e := run(ctx, stageGuard(dir)+shaGuard(dir+"/roamfin-rules", expectedSHA)+shaGuard(dir+"/config.json", digestOf(config))+dir+"/roamfin-rules gateway-plan --config "+dir+"/config.json", nil, 25*time.Second)
	if e != nil {
		return empty, e
	}
	p, e := gs.DecodePlan(raw)
	if e != nil || p.Artifact != expectedSHA || p.Config != c {
		return empty, errors.New("gateway plan differs from staged inputs")
	}
	if _, e = run(ctx, stageGuard(dir)+"set -C; cat >"+dir+"/plan.json; "+shaGuard(dir+"/plan.json", digestOf(raw)), raw, 10*time.Second); e != nil {
		return empty, e
	}
	return RemoteProposal{1, h, id, p}, nil
}
func ApplyRemote(ctx context.Context, p RemoteProposal, approved string, now time.Time, run RemoteCommand) ([]byte, error) {
	d, e := p.Digest()
	if e != nil || d != approved || now.Unix() < p.Plan.Issued || now.Unix() >= p.Plan.Expires || run == nil {
		return nil, errors.New("exact approved remote proposal required")
	}
	planDigest, e := p.Plan.Digest()
	if e != nil {
		return nil, e
	}
	dir := stagePath(p.Stage)
	raw, e := run(ctx, stageGuard(dir)+shaGuard(dir+"/roamfin-rules", p.Plan.Artifact)+shaGuard(dir+"/plan.json", planDigest)+dir+"/roamfin-rules gateway-apply --plan "+dir+"/plan.json --digest "+planDigest, nil, 4*time.Minute)
	if e != nil {
		return nil, e
	}
	if !validHealthReceipt(raw, p.Plan.Config.Source) {
		return nil, errors.New("gateway apply returned no verified health receipt")
	}
	return raw, nil
}

func validHealthReceipt(raw []byte, source string) bool {
	var health struct {
		Revision  uint64 `json:"revision"`
		Source    string `json:"source"`
		Publisher string `json:"publisherPublicKey"`
	}
	return json.Unmarshal(raw, &health) == nil && health.Revision > 0 && health.Source == source && lowerSHA.MatchString(health.Publisher)
}

func RemoteStatus(ctx context.Context, p RemoteProposal, approved string, run RemoteCommand) ([]byte, error) {
	d, e := p.Digest()
	if e != nil || d != approved || run == nil {
		return nil, errors.New("exact saved remote proposal required")
	}
	planDigest, e := p.Plan.Digest()
	if e != nil {
		return nil, e
	}
	guard := "/etc/roamfin-gateway-transaction/guard"
	raw, e := run(ctx, "set -eu; [ \"$(id -u)\" = 0 ]; "+shaGuard(guard, p.Plan.Artifact)+guard+" gateway-status --digest "+planDigest, nil, 20*time.Second)
	if e != nil {
		return nil, e
	}
	var v struct {
		Status string          `json:"status"`
		Task   string          `json:"taskId"`
		Health json.RawMessage `json:"health"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Task != p.Plan.Task {
		return nil, errors.New("unexpected transaction status")
	}
	switch v.Status {
	case "committed":
		if !validHealthReceipt(v.Health, p.Plan.Config.Source) {
			return nil, errors.New("invalid committed gateway health receipt")
		}
		return raw, nil
	case "guard-not-acknowledged", "pending-recovery-or-install", "rolled-back":
		if v.Health != nil {
			return nil, errors.New("unexpected health receipt for uncommitted gateway")
		}
		return raw, nil
	}
	return nil, errors.New("unknown gateway transaction status")
}

// RemoteAdmin uses only the committed plan digest and constrained wire
// actions. The caller must verify the signed response with the already
// pinned publisher before exporting it.
func RemoteAdmin(ctx context.Context, p RemoteProposal, approved string, r gs.AdminRequest, now time.Time, run RemoteCommand) ([]byte, error) {
	d, e := p.Digest()
	if e != nil || d != approved || run == nil {
		return nil, errors.New("exact saved remote proposal required")
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	if _, e = gs.DecodeAdmin(raw, p.Plan.Config, now); e != nil {
		return nil, e
	}
	planDigest, e := p.Plan.Digest()
	if e != nil {
		return nil, e
	}
	binary := gs.Binary
	return run(ctx, "set -eu; [ \"$(id -u)\" = 0 ]; "+shaGuard(binary, p.Plan.Artifact)+binary+" gateway-admin --digest "+planDigest, raw, 35*time.Second)
}

// ProvisionRemoteAccount is a separate explicit operation. It creates only
// the non-login service user/group using the chosen verified artifact, not
// a network service or an account login.
func ProvisionRemoteAccount(ctx context.Context, h PinnedHost, artifact []byte, expectedSHA string, confirmed bool, run RemoteCommand) ([]byte, error) {
	if !confirmed || h.Validate() != nil || run == nil || !lowerSHA.MatchString(expectedSHA) || len(artifact) < 64 || len(artifact) > 32<<20 || digestOf(artifact) != expectedSHA {
		return nil, errors.New("exact account provisioning approval required")
	}
	id, e := contract.NewID()
	if e != nil {
		return nil, e
	}
	dir := stagePath(id)
	if _, e = run(ctx, "set -eu; umask 077; [ \"$(id -u)\" = 0 ]; mkdir -m 700 "+dir, nil, 10*time.Second); e != nil {
		return nil, e
	}
	if _, e = run(ctx, stageGuard(dir)+"set -C; cat >"+dir+"/roamfin-rules; chmod 700 "+dir+"/roamfin-rules; "+shaGuard(dir+"/roamfin-rules", expectedSHA), artifact, 90*time.Second); e != nil {
		return nil, e
	}
	result, e := run(ctx, stageGuard(dir)+shaGuard(dir+"/roamfin-rules", expectedSHA)+dir+"/roamfin-rules gateway-account --create-roamfin", nil, 35*time.Second)
	if e != nil {
		return nil, e
	}
	var v map[string]string
	if json.Unmarshal(result, &v) != nil || v["status"] != "dedicated-account-verified" {
		return nil, errors.New("account prerequisite not verified")
	}
	// Only the private temporary copy just staged by this operation.
	_, _ = run(ctx, stageGuard(dir)+shaGuard(dir+"/roamfin-rules", expectedSHA)+"rm -- "+dir+"/roamfin-rules; rmdir "+dir, nil, 10*time.Second)
	return result, nil
}
