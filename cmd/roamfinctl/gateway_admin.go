package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func (ops modeObservations) remoteAdminCommand(command string, args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	plan := f.String("proposal", "", "saved committed gateway proposal")
	digest := f.String("digest", "", "exact confirmed proposal digest")
	identity := f.String("identity", "", "optional absolute SSH identity file")
	role := f.String("role", "", "team-member, shared-exit, administrator (certificate only)")
	output := f.String("output", "", "new signed output file")
	csr := f.String("csr", "", "device CSR")
	csrDigest := f.String("csr-digest", "", "exact confirmed CSR SHA-256")
	device := f.String("device-key", "", "device public key SHA-256")
	ttl := f.Duration("ttl", 24*time.Hour, "document lifetime")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *plan == "" || *digest == "" {
		return errors.New("exact gateway proposal required")
	}
	p, e := ops.gatewayAuthority(probe, now, false)
	if e != nil {
		return e
	}
	raw, e := safeRead(*plan)
	if e != nil {
		return e
	}
	remote, e := gateway.DecodeRemoteProposal(raw)
	if e != nil {
		return e
	}
	d, e := remote.Digest()
	if e != nil || d != *digest || remote.Plan.Config.Base != p.Base.ID || remote.Plan.Config.Endpoint != p.Base.RuleEndpoint || remote.Plan.Config.ProfileEndpoint != p.Base.ProfileEndpoint {
		return errors.New("gateway proposal does not belong to verified profile")
	}
	if id := p.Base.Identity; id != nil && id.RouterPin != "" && remote.Host.Fingerprint != id.RouterPin {
		return errors.New("gateway differs from pinned Base router")
	}
	req := gs.AdminRequest{Base: p.Base.ID}
	if command != "gateway-revoke" {
		if *output == "" {
			return errors.New("new signed output required")
		}
		if _, e = os.Lstat(*output); !os.IsNotExist(e) {
			return errors.New("signed output already exists")
		}
	}
	switch command {
	case "gateway-share":
		if *csr != "" || *csrDigest != "" || *device != "" {
			return errors.New("unexpected team arguments")
		}
		if *role == string(contract.TeamMember) && len(p.Base.Samples) == 0 {
			return errors.New("team profile requires a confirmed LAN entrance")
		}
		team, e := p.Base.TeamTemplate(contract.Role(*role))
		if e != nil {
			return e
		}
		req.Action = "team"
		req.Team = &team
		req.TTLSeconds = int(*ttl / time.Second)
	case "gateway-grant":
		if *csr == "" || *csrDigest == "" || *device != "" {
			return errors.New("CSR file required")
		}
		b, e := safeRead(*csr)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != *csrDigest {
			return errors.New("CSR changed since confirmation")
		}
		req.Action = "grant"
		req.CSR = b
		req.Role = contract.Role(*role)
		req.TTLSeconds = int(*ttl / time.Second)
	case "gateway-revoke":
		if *device == "" || *role != "" || *csr != "" || *csrDigest != "" || *output != "" {
			return errors.New("device fingerprint required")
		}
		req.Action = "revoke"
		req.DeviceKey = *device
	default:
		return errors.New("unsupported gateway administrator action")
	}
	// The complete request is validated locally before connecting.
	wire, e := json.Marshal(req)
	if e != nil {
		return e
	}
	if _, e = gs.DecodeAdmin(wire, remote.Plan.Config, now); e != nil {
		return e
	}
	run, close, e := ops.transport(context.Background(), remote.Host, *identity)
	if e != nil {
		return e
	}
	defer close()
	response, e := gateway.RemoteAdmin(context.Background(), remote, *digest, req, now, run)
	if e != nil {
		return e
	}
	pub := ed25519.PublicKey(p.Binding.PublisherKey)
	checkedAt := time.Now()
	switch req.Action {
	case "team":
		got, e := contract.VerifyTeam(response, pub, p.Base.ID, 0, checkedAt)
		if e != nil {
			return e
		}
		expected := *req.Team
		expected.Revision, expected.Issued, expected.Expires = got.Revision, got.Issued, got.Expires
		if !reflect.DeepEqual(got, expected) || got.Expires-got.Issued != int64(req.TTLSeconds) {
			return errors.New("signed team profile differs from locally authorized scope")
		}
	case "grant":
		key, e := gs.CSRKey(req.CSR)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(key)
		got, e := contract.VerifyEnrollment(response, pub, p.Base.ID, hex.EncodeToString(sum[:]), p.Base.RuleEndpoint, req.Role, checkedAt)
		if e != nil || got.Expires-got.Issued != int64(req.TTLSeconds) {
			return errors.New("signed enrollment mismatch")
		}
	case "revoke":
		var v map[string]string
		if json.Unmarshal(response, &v) != nil || v["status"] != "revoked" || v["deviceKey"] != req.DeviceKey {
			return errors.New("revocation receipt mismatch")
		}
		_, e = out.Write(response)
		return e
	}
	if e = writeProposal(*output, response); e != nil {
		return e
	}
	h := sha256.Sum256(response)
	result := map[string]string{"status": "signed-verified", "documentDigest": hex.EncodeToString(h[:])}
	if req.Action == "grant" {
		key, _ := gs.CSRKey(req.CSR)
		sum := sha256.Sum256(key)
		result["deviceKey"] = hex.EncodeToString(sum[:])
	}
	return json.NewEncoder(out).Encode(result)
}
