package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func localArtifact(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("artifact path must be absolute")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		return nil, errors.New("artifact invalid")
	}
	b, e := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if e != nil || len(b) > 32<<20 {
		return nil, errors.New("artifact exceeds limit")
	}
	return b, nil
}
func writeProposal(path string, raw []byte) error {
	if !filepath.IsAbs(path) {
		return errors.New("proposal output must be absolute")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	return f.Close()
}

// A legacy bound administrator may prepare exactly the rules-only
// transport replacement against the already pinned management host.
// Remote plan validation still requires a committed predecessor.
func gatewayTransportScope(b contract.BaseNetwork, c gs.Config) bool {
	if b.ID == "" || b.Validate() != nil || b.Identity == nil || b.Identity.RouterPin == "" || b.UsesTeamTransport() || c.Base != b.ID || c.ProfileEndpoint != "" || !c.TeamTransport() {
		return false
	}
	_, e := contract.TeamRuleAddress(c.Endpoint, b.ExitIPv4)
	return e == nil && strings.Replace(b.RuleEndpoint, "https://", "http://", 1) == c.Endpoint
}

func (ops modeObservations) remoteCommand(command string, args []string, out io.Writer, now time.Time, bound contract.BaseNetwork) error {
	var routerPin string
	if bound.Identity != nil {
		routerPin = bound.Identity.RouterPin
	}
	inScope := func(c gs.Config) bool {
		return bound.ID == "" || c.Base == bound.ID && c.Endpoint == bound.RuleEndpoint && c.ProfileEndpoint == bound.ProfileEndpoint || gatewayTransportScope(bound, c)
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	host := f.String("host", "", "direct management IPv4")
	port := f.Int("port", 22, "SSH port")
	pin := f.String("host-key", "", "independently verified SSH key SHA-256 hex")
	identity := f.String("identity", "", "optional absolute SSH identity path")
	artifact := f.String("artifact", "", "Linux rule binary")
	sha := f.String("artifact-sha256", "", "trusted artifact SHA-256")
	config := f.String("config", "", "canonical gateway config")
	base := f.String("base", "", "Base Network ID")
	endpoint := f.String("endpoint", "", "rule endpoint")
	profileEndpoint := f.String("profile-endpoint", "", "team-only profile endpoint")
	source := f.String("source", "", "source for inline configuration")
	proposal := f.String("proposal", "", "local private proposal path")
	digest := f.String("digest", "", "confirmed proposal SHA-256")
	create := f.Bool("confirm-create-roamfin", false, "explicit dedicated service account creation")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || (*proposal == "" && command != "gateway-account") {
		return errors.New("invalid gateway deployment arguments")
	}
	if routerPin != "" && (command == "gateway-prepare" || command == "gateway-account") && routerPin != *pin {
		return errors.New("management SSH pin changed")
	}
	ctx := context.Background()
	switch command {
	case "gateway-account":
		if *host == "" || *pin == "" || *artifact == "" || *sha == "" || !*create || *proposal != "" || *digest != "" || *base != "" || *endpoint != "" || *profileEndpoint != "" || *source != "" || *config != "" {
			return errors.New("explicit account confirmation, host and artifact pins required")
		}
		image, e := localArtifact(*artifact)
		if e != nil {
			return e
		}
		h := gateway.PinnedHost{Address: *host, Port: *port, Fingerprint: *pin}
		run, close, e := ops.transport(ctx, h, *identity)
		if e != nil {
			return e
		}
		defer close()
		result, e := gateway.ProvisionRemoteAccount(ctx, h, image, *sha, *create, run)
		if e != nil {
			return e
		}
		_, e = out.Write(result)
		return e
	case "gateway-prepare":
		if *host == "" || *pin == "" || *artifact == "" || *sha == "" || *digest != "" || *create {
			return errors.New("gateway-prepare requires host pin, artifact hash, config and new proposal path")
		}
		if _, e := os.Lstat(*proposal); !os.IsNotExist(e) {
			return errors.New("proposal already exists")
		}
		var c gs.Config
		var raw []byte
		var e error
		if *config != "" {
			if *base != "" || *endpoint != "" || *profileEndpoint != "" || *source != "" {
				return errors.New("choose either canonical file or inline OpenClash config")
			}
			raw, e = safeRead(*config)
			if e != nil {
				return e
			}
			c, e = gs.Decode(raw)
			if e != nil {
				return e
			}
		} else {
			if *source != "openclash" {
				return errors.New("inline config supports OpenClash only")
			}
			c = gs.Config{Schema: 1, Base: *base, Endpoint: *endpoint, ProfileEndpoint: *profileEndpoint, Source: *source, TTLSeconds: 3600, IntervalSeconds: 60}
			if e = c.Validate(); e != nil {
				return e
			}
		}
		if !inScope(c) {
			return errors.New("gateway outside authorized Base")
		}
		image, e := localArtifact(*artifact)
		if e != nil {
			return e
		}
		h := gateway.PinnedHost{Address: *host, Port: *port, Fingerprint: *pin}
		run, close, e := ops.transport(ctx, h, *identity)
		if e != nil {
			return e
		}
		defer close()
		p, e := gateway.PrepareRemote(ctx, h, image, *sha, c, run)
		if e != nil {
			return e
		}
		if gatewayTransportScope(bound, c) && p.Plan.Previous == nil {
			return errors.New("transport migration requires committed predecessor")
		}
		raw, e = json.Marshal(p)
		if e != nil {
			return e
		}
		if e = writeProposal(*proposal, raw); e != nil {
			return e
		}
		d, e := p.Digest()
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "proposal-only", "digest": d, "taskId": p.Plan.Task, "expires": p.Plan.Expires})
	case "gateway-apply", "gateway-status":
		if *create || *host != "" || *pin != "" || *artifact != "" || *sha != "" || *config != "" || *base != "" || *endpoint != "" || *profileEndpoint != "" || *source != "" || *digest == "" {
			return errors.New("gateway-apply requires saved proposal and confirmed digest")
		}
		raw, e := safeRead(*proposal)
		if e != nil {
			return e
		}
		p, e := gateway.DecodeRemoteProposal(raw)
		if e != nil {
			return e
		}
		d, e := p.Digest()
		if e != nil || d != *digest {
			return errors.New("proposal digest changed")
		}
		if !inScope(p.Plan.Config) || gatewayTransportScope(bound, p.Plan.Config) && p.Plan.Previous == nil {
			return errors.New("gateway outside authorized Base")
		}
		if routerPin != "" && routerPin != p.Host.Fingerprint {
			return errors.New("management SSH pin changed")
		}
		if command == "gateway-apply" && (now.Unix() < p.Plan.Issued || now.Unix() >= p.Plan.Expires) {
			return errors.New("proposal expired")
		}
		run, close, e := ops.transport(ctx, p.Host, *identity)
		if e != nil {
			return e
		}
		defer close()
		var result []byte
		if command == "gateway-status" {
			result, e = gateway.RemoteStatus(ctx, p, *digest, run)
		} else {
			result, e = gateway.ApplyRemote(ctx, p, *digest, now, run)
		}
		if e != nil {
			return e
		}
		_, e = out.Write(result)
		return e
	default:
		return errors.New("unknown gateway deployment command")
	}
}
