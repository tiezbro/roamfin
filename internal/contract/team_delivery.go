package contract

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

// Public publisher key is supplied on the authenticated, peer-bound Tailnet
// channel during first join. Subsequent refreshes require the saved key.
// This envelope contains only a signed role-specific configuration.
type TeamDelivery struct {
	Publisher []byte          `json:"publisherPublicKey"`
	Document  json.RawMessage `json:"document"`
}

func EncodeTeamDelivery(pub ed25519.PublicKey, raw []byte, base string, now time.Time) ([]byte, error) {
	if _, e := VerifyTeam(raw, pub, base, 0, now); e != nil {
		return nil, e
	}
	out, e := json.Marshal(TeamDelivery{Publisher: pub, Document: raw})
	if e != nil || len(out) > MaxWire {
		return nil, errors.New("invalid team delivery")
	}
	return out, nil
}

func DecodeTeamDelivery(raw []byte, pinned ed25519.PublicKey, base string, now time.Time) (TeamDelivery, TeamProfile, error) {
	var d TeamDelivery
	if e := decodeCanonical(raw, &d); e != nil || len(d.Publisher) != ed25519.PublicKeySize {
		return TeamDelivery{}, TeamProfile{}, errors.New("invalid team delivery")
	}
	pub := ed25519.PublicKey(d.Publisher)
	if len(pinned) != 0 && !pinned.Equal(pub) {
		return TeamDelivery{}, TeamProfile{}, errors.New("team publisher changed")
	}
	p, e := VerifyTeam(d.Document, pub, base, 0, now)
	if e != nil {
		return TeamDelivery{}, TeamProfile{}, e
	}
	return d, p, nil
}
