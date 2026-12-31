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

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

func remoteAdminCommand(command string, args []string, out io.Writer, probe identityProbe, now time.Time) error {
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
	u, o, e := probe()
	if e != nil || !o.Online || u.UID < 501 {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil || p.Binding.Role != contract.Administrator {
		return errors.New("verified administrator profile required")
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
	if e != nil || d != *digest || remote.Plan.Config.Base != p.Base.ID || remote.Plan.Config.Endpoint != p.Base.RuleEndpoint {
		return errors.New("gateway proposal does not belong to verified profile")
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
		r := contract.Role(*role)
		if r != contract.TeamMember && r != contract.SharedExit {
			return errors.New("team-member or shared-exit required")
		}
		team := contract.TeamProfile{Schema: 1, BaseID: p.Base.ID, Name: p.Base.Name, Role: r, ExitID: p.Base.ExitID, ExitIPv4: p.Base.ExitIPv4, RuleEndpoint: p.Base.RuleEndpoint, LAN: []string{}}
		if r == contract.TeamMember {
			team.LAN = append(team.LAN, p.Base.LAN...)
			team.Samples = append([]contract.NetworkSample(nil), p.Base.Samples...)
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
	run, close, e := gateway.OpenPinnedTransport(context.Background(), remote.Host, *identity)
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
		if got.Role != expected.Role || got.Name != expected.Name || got.ExitID != expected.ExitID || got.ExitIPv4 != expected.ExitIPv4 || got.RuleEndpoint != expected.RuleEndpoint || !reflect.DeepEqual(got.LAN, expected.LAN) || !reflect.DeepEqual(got.Samples, expected.Samples) || got.Expires-got.Issued != int64(req.TTLSeconds) {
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
