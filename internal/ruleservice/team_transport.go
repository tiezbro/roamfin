package ruleservice

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

// Team transport is deliberately distinct from the legacy certificate protocol.
// The server listener is bound to the kernel Tailscale TUN and exact local IP.
// The gateway deployment must verify its effective network policy before
// enabling this protocol. The rule artifact is independently signed.
// A Tailscale address is not permission by itself. The kernel-bound
// listener enforces ingress through Tailscale, whose team ACL is the authority.
// This additional check rejects unexpected/non-Tailnet socket sources.
func teamSource(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	ip, e := netip.ParseAddr(host)
	return err == nil && e == nil && ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && ip.String() != "100.100.100.100"
}
func (p *Publisher) TeamHandler(clock func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !teamSource(r) {
			http.Error(w, "private Tailnet connection required", http.StatusForbidden)
			return
		}
		p.serveRules(w, r, clock, nil)
	})
}

// The dial callback must bind the actual Tailscale interface and validate the
// expected peer with live local Tailscale state. Kept private so a generic
// HTTP dialer cannot accidentally enable the new protocol.
func newTeamClient(endpoint, exitIP string, dial func(context.Context, string, string) (net.Conn, error)) (*Client, error) {
	address, err := contract.TeamRuleAddress(endpoint, exitIP)
	if err != nil {
		return nil, err
	}
	return newTeamArtifactClient(endpoint, address, dial)
}
func newTeamArtifactClient(endpoint, address string, dial func(context.Context, string, string) (net.Conn, error)) (*Client, error) {
	if dial == nil {
		return nil, errors.New("verified team transport required")
	}
	tr := &http.Transport{
		Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, host string) (net.Conn, error) {
			if network != "tcp" || host != address {
				return nil, errors.New("unexpected rule destination")
			}
			return dial(ctx, network, host)
		},
	}
	return &Client{endpoint: endpoint, http: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("rule endpoint redirect refused") }}}, nil
}

// NewTeamClient is the only non-test constructor. The bound Base peer is
// checked by the authenticated local Tailscale daemon and each socket is
// bound to its actual interface. There is deliberately no enrollment file.
func NewTeamClient(u identity.User, o identity.Observation, b contract.BaseNetwork) (*Client, error) {
	if b.Validate() != nil || !b.UsesTeamTransport() {
		return nil, errors.New("invalid team transport Base")
	}
	return newTeamClient(b.RuleEndpoint, b.ExitIPv4, func(ctx context.Context, _, host string) (net.Conn, error) {
		return identity.TeamRuleDial(ctx, u, o, b.ExitID, b.ExitIPv4, host)
	})
}

// The profile endpoint is part of the signed role-specific Base. It is
// intentionally distinct from the rule path and cannot redirect or select a role.
func NewTeamProfileClient(u identity.User, o identity.Observation, b contract.BaseNetwork) (*Client, error) {
	if b.Validate() != nil || !b.UsesTeamTransport() {
		return nil, errors.New("invalid team profile Base")
	}
	address, e := contract.TeamProfileAddress(b.ProfileEndpoint, b.ExitIPv4)
	if e != nil {
		return nil, e
	}
	return newTeamArtifactClient(b.ProfileEndpoint, address, func(ctx context.Context, _, host string) (net.Conn, error) {
		return identity.TeamRuleDial(ctx, u, o, b.ExitID, b.ExitIPv4, host)
	})
}

// VerifyTeamRules proves the candidate channel carries fresh rules from the
// already pinned publisher before staging an existing profile replacement.
func VerifyTeamRules(ctx context.Context, u identity.User, o identity.Observation, b contract.BaseNetwork, pub ed25519.PublicKey, now time.Time) error {
	c, e := NewTeamClient(u, o, b)
	if e != nil {
		return e
	}
	defer c.http.CloseIdleConnections()
	raw, e := c.fetch(ctx)
	if e != nil {
		return e
	}
	_, e = contract.VerifyRules(raw, pub, b.ID, 0, now)
	return e
}
