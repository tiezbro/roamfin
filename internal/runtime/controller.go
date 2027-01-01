package runtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

// Sink is exclusively owned by the privileged worker. Clear removes only
// its ledger-owned routes; it must never flush unrelated routes.
type Sink interface {
	Apply(Candidate) error
	Clear() error
}
type FloorWriter func(Gate) error
type Controller struct {
	Floor       Gate
	Sink        Sink
	Persist     FloorWriter
	lastLease   string
	activeRules []byte
	applied     Candidate
	lastApply   time.Time
}

// Recheck foreign coverage within the worker status freshness window.
const ReconcilePeriod = 15 * time.Second

func (c *Controller) reject(reason error) error {
	c.lastLease = ""
	c.activeRules = nil
	c.applied = Candidate{}
	if c.Sink == nil {
		return reason
	}
	if err := c.Sink.Clear(); err != nil {
		return errors.Join(reason, err)
	}
	return reason
}
func (c *Controller) Stop() error {
	c.lastLease = ""
	c.activeRules = nil
	c.applied = Candidate{}
	if c.Sink == nil {
		return nil
	}
	return c.Sink.Clear()
}
func sameRoute(a, b Candidate) bool {
	return a.Gateway == b.Gateway && a.Interface == b.Interface && a.Source == b.Source && reflect.DeepEqual(a.Prefixes, b.Prefixes)
}

// Tick checks current independent evidence on every invocation, including
// repeated observation of the exact same still-live lease. A worker restart
// forgets its lastLease and therefore must see a newer sequence.
func (c *Controller) Tick(a Attestation, b contract.BaseNetwork, binding contract.LocalBinding, o identity.Observation, link LinkEvidence, rawLease, signedRules []byte, now time.Time) error {
	if c.Sink == nil || c.Persist == nil {
		return c.reject(errors.New("controller not configured"))
	}
	l, e := DecodeLease(rawLease)
	if e != nil {
		return c.reject(e)
	}
	if l.Sequence == 0 {
		return c.reject(errors.New("invalid lease sequence"))
	}
	h := sha256.Sum256(rawLease)
	leaseDigest := hex.EncodeToString(h[:])
	next := c.Floor
	repeat := l.Sequence == c.Floor.Sequence && c.lastLease != "" && c.lastLease == leaseDigest
	if repeat {
		next.Sequence--
	}
	// A sync can replace the cache after lease N+1 was published but
	// before we consumed it. Match the active snapshot by revision, not
	// by lease sequence. Never take predecessor bytes from user storage.
	var renewalExpiry time.Time
	if c.lastLease != "" && l.RulesRevision == c.Floor.Revision && !bytes.Equal(signedRules, c.activeRules) {
		renewal, err := contract.VerifyRules(signedRules, ed25519.PublicKey(a.PublisherKey), b.ID, c.Floor.Revision, now)
		if err != nil || renewal.Digest != c.Floor.Digest {
			return c.reject(errors.New("rule renewal changed or invalid"))
		}
		renewalExpiry = time.Unix(renewal.Expires, 0).UTC()
		signedRules = c.activeRules
	}
	// Authorize still verifies the original wire digest, signature, lease
	// sequence, identity, path and deadlines. Only exact repeats skip persist.
	candidate, e := next.Authorize(a, b, binding, o, link, l, signedRules, now)
	if e != nil {
		return c.reject(e)
	}
	if !renewalExpiry.IsZero() && renewalExpiry.Before(candidate.ExpiresAt) {
		candidate.ExpiresAt = renewalExpiry
	}
	if !repeat {
		if e = c.Persist(next); e != nil {
			return c.reject(errors.New("cannot persist route replay floor"))
		}
		c.Floor = next
	}
	if !sameRoute(c.applied, candidate) || now.Sub(c.lastApply) >= ReconcilePeriod {
		if e = c.Sink.Apply(candidate); e != nil {
			return c.reject(e)
		}
		c.lastApply = now
	}
	if !bytes.Equal(c.activeRules, signedRules) {
		c.activeRules = bytes.Clone(signedRules)
	}
	c.applied = candidate
	c.lastLease = leaseDigest
	return nil
}

// ActiveUntil bounds status by the lease, signed snapshot and physical evidence.
func (c *Controller) ActiveUntil() int64 { return c.applied.ExpiresAt.Unix() }
