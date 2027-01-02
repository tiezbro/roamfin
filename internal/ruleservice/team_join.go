package ruleservice

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	"net"
	"strconv"
	"time"
)

// TeamJoin takes one user-chosen Tailscale peer. It never scans devices,
// changes Tailscale permissions, creates a local administrator or replaces
// an existing unrelated profile. Trust on first join comes from the explicit
// peer's authenticated Tailscale channel; the publisher is then pinned.
func TeamJoin(ctx context.Context, u identity.User, o identity.Observation, exitID, exitIP string, rulePort uint16, now time.Time) (config.Profile, error) {
	if !o.Online || u.UID < 501 || rulePort < 1024 {
		return config.Profile{}, errors.New("invalid local account or team rule port")
	}
	memberPort := rulePort + 1
	if rulePort == 65535 {
		memberPort = rulePort - 1
	}
	dial := func(ctx context.Context, _, host string) (net.Conn, error) {
		return identity.TeamRuleDial(ctx, u, o, exitID, exitIP, host)
	}
	var last error
	for _, candidate := range []struct {
		role contract.Role
		port uint16
	}{{contract.TeamMember, memberPort}, {contract.SharedExit, rulePort}} {
		endpoint := "http://" + net.JoinHostPort(exitIP, strconv.Itoa(int(candidate.port))) + "/v1/profile"
		address, e := contract.TeamProfileAddress(endpoint, exitIP)
		if e != nil {
			return config.Profile{}, e
		}
		c, e := newTeamArtifactClient(endpoint, address, dial)
		if e != nil {
			return config.Profile{}, e
		}
		raw, e := c.fetch(ctx)
		c.http.CloseIdleConnections()
		if e != nil {
			last = e
			continue
		}
		d, p, e := verifyJoinDelivery(raw, candidate.role, exitID, exitIP, rulePort, endpoint, now)
		if e != nil {
			return config.Profile{}, e
		}
		st, e := config.UserStore(u.Home, uint32(u.UID), true)
		if e != nil {
			return config.Profile{}, e
		}
		return st.AcceptTeam(d.Document, ed25519.PublicKey(d.Publisher), p.BaseID, uint32(u.UID), o, now)
	}
	return config.Profile{}, errors.Join(errors.New("no authorized team profile available"), last)
}
func verifyJoinDelivery(raw []byte, role contract.Role, id, ip string, port uint16, endpoint string, now time.Time) (contract.TeamDelivery, contract.TeamProfile, error) {
	d, p, e := contract.DecodeTeamDelivery(raw, nil, "", now)
	if e != nil {
		return d, p, e
	}
	expected := "http://" + net.JoinHostPort(ip, strconv.Itoa(int(port))) + "/v1/rules"
	if p.Role != role || p.ExitID != id || p.ExitIPv4 != ip || p.RuleEndpoint != expected || p.ProfileEndpoint != endpoint || !p.MemberBase().UsesTeamTransport() {
		return contract.TeamDelivery{}, contract.TeamProfile{}, errors.New("team profile not bound to selected peer or role")
	}
	return d, p, nil
}
