//go:build darwin || linux

package ruleservice

import (
	"crypto/ed25519"
	"errors"
	"github.com/tiezbro/roamfin/internal/contract"
	"net/http"
	"time"
)

func teamProfileFilename(role contract.Role) string {
	switch role {
	case contract.TeamMember:
		return "team-profile-member.json"
	case contract.SharedExit:
		return "team-profile-shared.json"
	default:
		return ""
	}
}

// The publisher renews the already-reviewed signed configuration only.
// It grants no device membership and cannot add LAN, role or publisher scope.
func PublishedTeamProfile(dir, base string, role contract.Role, pub ed25519.PublicKey, now time.Time) ([]byte, error) {
	name := teamProfileFilename(role)
	if name == "" {
		return nil, errors.New("invalid team profile role")
	}
	raw, e := readPrivate(dir, name, contract.MaxWire)
	if e != nil {
		return nil, e
	}
	p, e := contract.HistoricalTeam(raw, pub, base, now)
	if e != nil || p.Role != role || !p.MemberBase().UsesTeamTransport() {
		return nil, errors.New("invalid published team profile")
	}
	if p.Expires > now.Add(24*time.Hour).Unix() {
		return raw, nil
	}
	p.Issued = now.Unix()
	p.Expires = now.Add(contract.MaxProfileAge).Unix()
	return signTeamDocument(dir, p, now, raw)
}

// Each device-bound port has a fixed role. Never derive role from a request header,
// URL parameter or client-controlled value. Member metadata is on its own
// Tailscale grant-protected listener. Shared users can receive only their
// public configuration and signed CIDR rules on the rules port.
func (p *Publisher) TeamProfileHandler(dir string, role contract.Role, clock func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !teamSource(r) {
			http.Error(w, "private Tailnet connection required", http.StatusForbidden)
			return
		}

		if role == contract.SharedExit && r.URL.Path == "/v1/rules" {
			p.serveRules(w, r, clock, nil)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/v1/profile" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", 405)
			return
		}
		if clock == nil {
			http.Error(w, "clock unavailable", 503)
			return
		}
		raw, e := PublishedTeamProfile(dir, p.base, role, p.key, clock())
		if e != nil {
			http.Error(w, "team configuration unavailable", 503)
			return
		}
		delivery, e := contract.EncodeTeamDelivery(p.key, raw, p.base, clock())
		if e != nil {
			http.Error(w, "team configuration unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(delivery)
	})
}
