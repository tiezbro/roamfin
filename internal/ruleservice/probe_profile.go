package ruleservice

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

type ProbeResult struct {
	Protocol   int    `json:"protocol"`
	TCP        string `json:"tcp"`
	Enrollment string `json:"enrollment"`
	Rules      string `json:"rules"`
	Revision   uint64 `json:"revision,omitempty"`
	Expires    int64  `json:"expires,omitempty"`
}

// probeEndpoint checks only the saved validated endpoint and a pinned,
// authenticated signed response. It never writes the cache or changes firewall.
func probeEndpoint(ctx context.Context, endpoint string, dial func(context.Context, string, string) (net.Conn, error), client *Client, pub ed25519.PublicKey, base, enrollment string, now time.Time) ProbeResult {
	r := ProbeResult{Protocol: 1, TCP: "unreachable", Enrollment: enrollment, Rules: "not-tested"}
	if contract.ValidateRuleEndpoint(endpoint) != nil {
		r.TCP = "invalid-endpoint"
		return r
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		r.TCP = "invalid-endpoint"
		return r
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return r
	}
	conn.Close()
	r.TCP = "reachable"
	if client == nil {
		return r
	}
	raw, err := client.fetch(ctx)
	if err != nil {
		r.Rules = "unavailable-or-untrusted"
		return r
	}
	v, err := contract.VerifyRules(raw, pub, base, 0, now)
	if err != nil {
		r.Rules = "invalid-signature-or-expiry"
		return r
	}
	r.Rules = "verified"
	r.Revision = v.Revision
	r.Expires = v.Expires
	return r
}

func ProbeLocalProfile(ctx context.Context, u identity.User, o identity.Observation, now time.Time) (ProbeResult, error) {
	if !o.Online || u.UID < 501 {
		return ProbeResult{}, errors.New("local identity unavailable")
	}
	st, err := config.UserStore(u.Home, uint32(u.UID), false)
	if err != nil {
		return ProbeResult{}, errors.New("profile not configured")
	}
	p, err := st.Load(uint32(u.UID), o, now)
	if err != nil {
		return ProbeResult{}, errors.New("profile or account not verified")
	}
	pub := ed25519.PublicKey(p.Binding.PublisherKey)
	if p.Base.UsesTeamTransport() {
		r := ProbeResult{Protocol: 1, TCP: "unreachable", Enrollment: "tailnet-managed", Rules: "unavailable-or-untrusted"}
		c, err := NewTeamClient(u, o, p.Base)
		if err != nil {
			return r, nil
		}
		defer c.http.CloseIdleConnections()
		raw, err := c.fetch(ctx)
		if err != nil {
			return r, nil
		}
		r.TCP = "reachable"
		v, err := contract.VerifyRules(raw, pub, p.Base.ID, 0, now)
		if err != nil {
			r.Rules = "invalid-signature-or-expiry"
			return r, nil
		}
		r.Rules = "verified"
		r.Revision = v.Revision
		r.Expires = v.Expires
		return r, nil
	}

	status, _ := LocalEnrollmentStatus(st.Dir, pub, p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
	c, err := EnrolledClient(st.Dir, pub, p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
	if err == nil {
		defer c.http.CloseIdleConnections()
	}
	dialer := net.Dialer{Timeout: 4 * time.Second}
	return probeEndpoint(ctx, p.Base.RuleEndpoint, dialer.DialContext, c, pub, p.Base.ID, status, now), nil
}
