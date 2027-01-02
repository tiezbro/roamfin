package gatewayservice

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

type AdminRequest struct {
	Action     string                `json:"action"`
	Base       string                `json:"baseId"`
	Role       contract.Role         `json:"role,omitempty"`
	TTLSeconds int                   `json:"ttlSeconds,omitempty"`
	Team       *contract.TeamProfile `json:"team,omitempty"`
	CSR        []byte                `json:"csr,omitempty"`
	DeviceKey  string                `json:"deviceKey,omitempty"`
}

func DecodeAdmin(raw []byte, c Config, now time.Time) (AdminRequest, error) {
	var r AdminRequest
	if len(raw) == 0 || len(raw) > 128*1024 || json.Unmarshal(raw, &r) != nil {
		return r, errors.New("invalid administrator request")
	}
	encoded, e := json.Marshal(r)
	if e != nil || !bytes.Equal(encoded, raw) {
		return r, errors.New("noncanonical administrator request")
	}
	if r.Base != c.Base {
		return r, errors.New("administrator request base mismatch")
	}
	switch r.Action {
	case "team":
		if r.Team == nil || r.Role != "" || r.TTLSeconds < 3600 || r.TTLSeconds > int(contract.MaxProfileAge/time.Second) || len(r.CSR) != 0 || r.DeviceKey != "" {
			return r, errors.New("invalid team request")
		}
		p := *r.Team
		if c.TeamTransport() {
			if c.ProfileEndpoint == "" {
				return r, errors.New("team metadata publication is not enabled")
			}
			expected := c.ProfileEndpoint
			if p.Role == contract.SharedExit {
				u, _ := url.Parse(c.Endpoint)
				address, _ := contract.TeamRuleAddress(c.Endpoint, u.Hostname())
				expected = "http://" + address + "/v1/profile"
			}
			if p.ProfileEndpoint != expected {
				return r, errors.New("team profile role endpoint differs from configured access boundary")
			}
		}

		if p.Role == contract.TeamMember && len(p.Samples) == 0 || p.BaseID != c.Base || p.RuleEndpoint != c.Endpoint || p.Revision != 0 || p.Issued != 0 || p.Expires != 0 {
			return r, errors.New("invalid team template")
		}
		p.Revision = 1
		p.Issued = now.Unix()
		p.Expires = now.Add(time.Duration(r.TTLSeconds) * time.Second).Unix()
		if p.Validate(now) != nil {
			return r, errors.New("team template rejected")
		}
	case "grant":
		if c.TeamTransport() {
			return r, errors.New("team access is managed by Tailscale")
		}
		if r.Team != nil || r.DeviceKey != "" || r.TTLSeconds < 60 || r.TTLSeconds > int(contract.MaxProfileAge/time.Second) || (r.Role != contract.Administrator && r.Role != contract.TeamMember && r.Role != contract.SharedExit) {
			return r, errors.New("invalid grant")
		}
		if _, e = CSRKey(r.CSR); e != nil {
			return r, e
		}
	case "revoke":
		if c.TeamTransport() {
			return r, errors.New("team access is managed by Tailscale")
		}
		b, e := hex.DecodeString(r.DeviceKey)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != r.DeviceKey || r.Team != nil || r.Role != "" || r.TTLSeconds != 0 || len(r.CSR) != 0 {
			return r, errors.New("invalid revoke request")
		}
	default:
		return r, errors.New("unsupported administrator action")
	}
	return r, nil
}
func CSRKey(csr []byte) ([]byte, error) {
	if len(csr) == 0 || len(csr) > 64*1024 {
		return nil, errors.New("invalid CSR size")
	}
	b, rest := pem.Decode(csr)
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		return nil, errors.New("invalid CSR")
	}
	r, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || r.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature")
	}
	return r.RawSubjectPublicKeyInfo, nil
}
