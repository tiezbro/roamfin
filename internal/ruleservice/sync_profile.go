package ruleservice

import (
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
		return SyncResult{}, errors.New("profile or account not verified")
	}
	client, e := EnrolledClient(st.Dir, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
	if e != nil {
		return SyncResult{}, errors.New("rule TLS enrollment incomplete")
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
