package ruleservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

type SyncResult struct {
	Protocol int    `json:"protocol"`
	Status   string `json:"status"`
	Revision uint64 `json:"revision"`
	Expires  int64  `json:"expires"`
}

func SyncLocalProfile(ctx context.Context, u identity.User, o identity.Observation, now time.Time) (SyncResult, error) {
	if !o.Online || u.UID < 501 {
		return SyncResult{}, errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return SyncResult{}, errors.New("profile not configured")
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil {
		// Expired legacy certificates/grants cannot become active through this
		// path. Only a new team transport's already verified historical configuration
		// can locate its role-specific renewal endpoint.
		p, e = st.RenewalSource(uint32(u.UID), o, now)
		if e != nil || !p.Base.UsesTeamTransport() || p.Binding.Role == contract.Administrator {
			return SyncResult{}, errors.New("profile or account not verified")
		}
	}
	if p.Base.UsesTeamTransport() && p.Binding.Role != contract.Administrator {
		c, err := NewTeamProfileClient(u, o, p.Base)
		if err == nil {
			var raw []byte
			raw, err = c.fetch(ctx)
			c.http.CloseIdleConnections()
			if err == nil {
				var delivery contract.TeamDelivery
				delivery, _, err = contract.DecodeTeamDelivery(raw, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, now)
				if err == nil {
					p, err = acceptPublishedProfile(st, delivery.Document, uint32(u.UID), o, p, now)
				}
			}
		}
		if err != nil {
			return SyncResult{}, errors.New("team configuration unavailable or changed; existing valid scope is retained")
		}
	}
	var client *Client
	if p.Base.UsesTeamTransport() {
		client, e = NewTeamClient(u, o, p.Base)
	} else {
		client, e = EnrolledClient(st.Dir, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
	}
	if e != nil {
		return SyncResult{}, errors.New("rule transport unavailable")
	}

	defer client.http.CloseIdleConnections()
	cache := contract.Cache{Dir: st.Dir, BaseID: p.Base.ID, Publisher: ed25519.PublicKey(p.Binding.PublisherKey)}
	v, changed, e := client.Sync(ctx, cache, now)
	if e != nil {
		return SyncResult{}, e
	}
	state := "unchanged"
	if changed {
		state = "updated"
	}
	return SyncResult{Protocol: 1, Status: state, Revision: v.Revision, Expires: v.Expires}, nil
}

// The existing atomic store enforces same Base, role, pinned publisher and
// local account, and preserves user mode preferences. No reauthorization is
// needed for a newer signed document with precisely the same Base.
func acceptPublishedProfile(st config.Store, raw []byte, uid uint32, o identity.Observation, p config.Profile, now time.Time) (config.Profile, error) {
	pub := ed25519.PublicKey(p.Binding.PublisherKey)
	next, e := contract.VerifyTeam(raw, pub, p.Base.ID, 0, now)
	if e != nil {
		return p, e
	}
	if next.Role != p.Binding.Role {
		return p, errors.New("team role changed")
	}
	if next.Revision == p.TeamRevision {
		if !bytes.Equal(raw, p.TeamDocument) || p.Validate(uid, o, now) != nil {
			return p, errors.New("team configuration replay or invalid")
		}
		return p, nil
	}
	return st.AcceptTeam(raw, pub, p.Base.ID, uid, o, now)
}
