// Package runtime is the policy boundary for a future user-agent / privileged
// route-worker protocol. It is pure: it never installs or changes routes.
package runtime

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
)

const Protocol = 1
const LeaseDuration = 35 * time.Second
const EvidenceLifetime = 15 * time.Second

// PreserveExitMode is an explicitly approved public-IPv4-only split policy.
// It never selects/releases an exit or identifies a conflicting LAN as trusted.
const PreserveExitMode = "preserve-exit"

// Attestation must be obtained from the root-owned store, never decoded
// from a user-provided configuration and treated as proof of authorization.
type Attestation struct {
	Protocol           int           `json:"protocol"`
	PolicyEpoch        uint64        `json:"policyEpoch"`
	UID                uint32        `json:"uid"`
	BaseID             string        `json:"baseId"`
	DeviceID           string        `json:"deviceId"`
	TailnetID          string        `json:"tailnetId"`
	Role               contract.Role `json:"role"`
	PublisherKey       []byte        `json:"publisherKey"`
	BaseDigest         string        `json:"baseDigest"`
	AllowPreservedExit bool          `json:"allowPreservedExit,omitempty"`
}

func BaseDigest(base contract.BaseNetwork) (string, error) {
	if e := base.Validate(); e != nil {
		return "", e
	}
	b, e := json.Marshal(base)
	if e != nil {
		return "", e
	}
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:]), nil
}

func BindingFingerprint(a Attestation) string {
	b, _ := json.Marshal([]any{a.UID, a.BaseID, a.DeviceID, a.TailnetID, a.Role, a.PublisherKey, a.BaseDigest})
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}
func ProfileFingerprint(base contract.BaseNetwork, b contract.LocalBinding) (string, error) {
	d, e := BaseDigest(base)
	if e != nil {
		return "", e
	}
	return BindingFingerprint(Attestation{UID: b.UID, BaseID: b.BaseID, DeviceID: b.DeviceID, TailnetID: b.TailnetID, Role: b.Role, PublisherKey: b.PublisherKey, BaseDigest: d}), nil
}

type LinkEvidence struct {
	Gateway   string
	MAC       string
	Interface string
	Source    string
	Prefix    string
	// Collected by the worker from its own local observations. Never trust a
	// passed-in interface name or lease as evidence of the actual default route.
	Generation       uint64
	ObservedAt       time.Time
	Stable           bool
	DefaultTailscale bool
	ExitID           string
	ExitIPv4         string
	ExitOnline       bool
}

// FreshPair requires distinct observation starts in the same short wall-time
// window, including time spent asleep or blocked during either observation.
func FreshPair(previous, started, now time.Time) bool {
	previous, started, now = previous.UTC(), started.UTC(), now.UTC()
	return !previous.IsZero() && started.After(previous) && !now.Before(started) && now.Sub(previous) <= EvidenceLifetime
}

// NetworkKey excludes both DHCP addresses. The domain separator makes
// legacy gateway+MAC hashes expire on the next stable observation.
// Only call after two fresh, matching physical observations.
func NetworkKey(prefix, mac string) string {
	h := sha256.Sum256([]byte("physical-v2|" + prefix + "|" + mac))
	return hex.EncodeToString(h[:])
}

type Location string

const (
	Waiting  Location = "waiting"
	AtBase   Location = "base"
	Away     Location = "away"
	Conflict Location = "conflict"
)

var namePattern = regexp.MustCompile(`^en[0-9]{1,3}$`)

// Match the route helper's gateway exclusions. A subnet identifier or
// broadcast address cannot establish a physical host or a trusted entrance.
func physicalHost(ip netip.Addr, p netip.Prefix) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || !p.Contains(ip) || ip == p.Addr() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("198.18.0.0/15").Contains(ip) {
		return false
	}
	first := ip.As4()[0]
	return first > 0 && first < 224 && p.Contains(ip.Next())
}

func (l LinkEvidence) ValidPhysical(now time.Time) bool {
	gw, e := netip.ParseAddr(l.Gateway)
	source, se := netip.ParseAddr(l.Source)
	p, pe := netip.ParsePrefix(l.Prefix)
	mac, me := net.ParseMAC(l.MAC)
	age := now.Sub(l.ObservedAt)
	return l.Stable && l.Generation > 0 && age >= 0 && age <= EvidenceLifetime && namePattern.MatchString(l.Interface) &&
		e == nil && se == nil && pe == nil && p.Bits() >= 1 && p.Bits() <= 30 && p == p.Masked() && physicalHost(source, p) && physicalHost(gw, p) && gw != source &&
		me == nil && len(mac) == 6 && mac[0]&1 == 0 && mac.String() != "00:00:00:00:00:00"
}

// LocationResult describes physical location only. Callers separately check
// authority, selected exit, route health, and the publisher's signed rules.
type LocationResult struct {
	Location Location `json:"location"`
	Reason   string   `json:"reason"`
}

// ResolveLocation consumes an authenticated Base and the caller's own two
// physical observations. It deliberately ignores tunnel and exit liveness.
func ResolveLocation(base contract.BaseNetwork, role contract.Role, l LinkEvidence, now time.Time) LocationResult {
	if !l.Stable {
		return LocationResult{Waiting, "physical-settling"}
	}
	if !l.ValidPhysical(now) {
		return LocationResult{Waiting, "physical-unavailable"}
	}
	if base.Validate() != nil || base.Identity != nil && base.Identity.ObservedAt > now.Unix() {
		return LocationResult{Waiting, "identity-invalid"}
	}
	switch role {
	case contract.SharedExit:
		if base.Identity != nil || len(base.LAN) != 0 || len(base.Samples) != 0 {
			return LocationResult{Waiting, "identity-invalid"}
		}
		// Shared exit has no private scope, even when used at the same site.
		return LocationResult{Away, "shared-exit"}
	case contract.Administrator, contract.TeamMember:
	default:
		return LocationResult{Waiting, "identity-invalid"}
	}

	mac, _ := net.ParseMAC(l.MAC)
	physical := netip.MustParsePrefix(l.Prefix)
	gateway := netip.MustParseAddr(l.Gateway)
	// Resolve all rows before diagnosing a conflict. Legacy pairs have no
	// independently bound prefix and retain their exact-address semantics.
	matched, applicable, reused, changedPrefix := false, false, false, false
	for _, s := range base.Samples {
		sameMAC := s.MAC == mac.String()
		reused = reused || s.Gateway == l.Gateway
		if base.Identity == nil {
			matched = matched || sameMAC && s.Gateway == l.Gateway
		} else if sameMAC {
			if s.CIDR == l.Prefix {
				if matched {
					return LocationResult{Waiting, "entrance-ambiguous"}
				}
				matched = true
			}
			changedPrefix = changedPrefix || physical.Overlaps(netip.MustParsePrefix(s.CIDR))
		}
		applicable = applicable || physical.Contains(netip.MustParseAddr(s.Gateway)) || s.CIDR == l.Prefix
	}
	overlap, hasLAN := false, false
	for _, raw := range base.LAN {
		lan := netip.MustParsePrefix(raw)
		overlap = overlap || physical.Overlaps(lan)
		hasLAN = hasLAN || lan.Bits() <= 30
		if matched && base.Identity == nil && lan.Bits() <= 30 && lan.Contains(gateway) && physical.Bits() != lan.Bits() {
			return LocationResult{Conflict, "prefix-mismatch"}
		}
	}
	// Legacy registrations are independently attested pairs. Their LAN
	// grants can be a subset of the manually registered entrances.
	if matched {
		return LocationResult{AtBase, "entrance-match"}
	}
	if changedPrefix {
		return LocationResult{Conflict, "prefix-mismatch"}
	}
	if reused {
		return LocationResult{Conflict, "gateway-mismatch"}
	}
	if overlap || applicable {
		if !applicable {
			return LocationResult{Waiting, "entrance-missing"}
		}
		return LocationResult{Conflict, "lan-overlap"}
	}
	// Pre-identity profiles already had an attested or signed LAN scope.
	// A v1 identity must explicitly confirm completeness before exclusion.
	if !hasLAN || base.Identity != nil && !base.Identity.Complete {
		return LocationResult{Waiting, "lan-incomplete"}
	}
	return LocationResult{Away, "disjoint-lan"}
}

// Compatibility for callers that need only the policy class.
func MatchLocation(base contract.BaseNetwork, l LinkEvidence, now time.Time) Location {
	return ResolveLocation(base, contract.Administrator, l, now).Location
}

func MatchProfileLocation(base contract.BaseNetwork, role contract.Role, l LinkEvidence, now time.Time) Location {
	return ResolveLocation(base, role, l, now).Location
}

// Lease tells the worker which policy generation and observations the agent
// intends to use. It is not a grant of privileges, a gateway, or a route list.
type Lease struct {
	Protocol      int
	PolicyEpoch   uint64
	Sequence      uint64
	Generation    uint64
	BaseID        string
	DeviceID      string
	ExitID        string
	RulesRevision uint64
	RulesDigest   string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	PreserveExit  bool `json:",omitempty"`
	PublicOverlap bool `json:",omitempty"`

	PreferenceRevision uint64 `json:",omitempty"`
}
type Candidate struct {
	Gateway, Interface, Source string
	Prefixes                   []string
	AuthorizedAt, ExpiresAt    time.Time
}

// ValidAt uses wall time on both sides of a potentially blocking route
// operation. A clock rollback cannot extend the validated interval.
func (c Candidate) ValidAt(now time.Time) bool {
	return !c.AuthorizedAt.IsZero() && !now.Before(c.AuthorizedAt) && now.Before(c.ExpiresAt)
}

// Gate is owned by one worker/controller. Sequence is monotonic for the
// whole attested epoch, including disconnects. Callers must retain the
// persisted floor across worker restarts (no sequence reset on a stale lease).
type Gate struct {
	Epoch      uint64
	Sequence   uint64
	Revision   uint64
	Digest     string
	WireDigest string
}

func (g *Gate) Authorize(a Attestation, base contract.BaseNetwork, b contract.LocalBinding, observed identity.Observation, link LinkEvidence, lease Lease, signedRules []byte, now time.Time) (Candidate, error) {
	var out Candidate
	if a.Protocol != Protocol || a.PolicyEpoch == 0 || g.Epoch != a.PolicyEpoch || a.UID != b.UID || a.BaseID != b.BaseID || a.BaseID != base.ID || a.DeviceID != b.DeviceID || a.TailnetID != b.TailnetID || a.Role != b.Role ||
		len(a.PublisherKey) != ed25519.PublicKeySize || !ed25519.PublicKey(a.PublisherKey).Equal(ed25519.PublicKey(b.PublisherKey)) {
		return out, errors.New("unattested binding")
	}
	if !observed.Online || b.Validate(a.UID, observed.DeviceID, observed.BindingID(base.UsesTeamTransport())) != nil || !observed.IPv4.IsValid() || observed.DeviceID == base.ExitID || observed.IPv4.String() == base.ExitIPv4 {
		return out, errors.New("local identity changed")
	}
	d, e := BaseDigest(base)
	if e != nil || d != a.BaseDigest {
		return out, errors.New("policy changed")
	}
	if b.Role == contract.SharedExit && (base.Identity != nil || len(base.LAN) > 0 || len(base.Samples) > 0) {
		return out, errors.New("shared exit cannot authorize LAN or trusted entrances")
	}
	location := ResolveLocation(base, b.Role, link, now).Location
	eligibleLocation := location == Away
	// Conflict means a stable, different gateway pair with a reused IP
	// or overlapping LAN. It grants no LAN access. Old leases remain denied.
	if lease.PublicOverlap {
		if lease.PreserveExit || location != Conflict {
			return out, errors.New("overlap evidence changed")
		}
		eligibleLocation = true
	}
	if lease.PreserveExit {
		// A root-approved separate mode deliberately does not infer location
		// from overlapping private LANs. It still requires a stable observed
		// physical path; signed rules forbid all private/reserved prefixes.
		eligibleLocation = a.AllowPreservedExit && link.ValidPhysical(now)
	}
	if !eligibleLocation || !link.DefaultTailscale || !link.ExitOnline || link.ExitID != base.ExitID || link.ExitIPv4 != base.ExitIPv4 {
		return out, errors.New("current route evidence not eligible")
	}
	if lease.Protocol != Protocol || lease.PolicyEpoch != a.PolicyEpoch || lease.Sequence <= g.Sequence || lease.Generation != link.Generation || lease.BaseID != base.ID || lease.DeviceID != b.DeviceID || lease.ExitID != base.ExitID ||
		lease.IssuedAt.After(now) || !lease.ExpiresAt.After(now) || lease.ExpiresAt.Sub(lease.IssuedAt) > LeaseDuration || lease.IssuedAt.Before(link.ObservedAt.Add(-EvidenceLifetime)) {
		return out, errors.New("invalid or stale lease")
	}
	// An identical, still-valid snapshot may be reused across lease heartbeats.
	// An older revision or changed bytes with a reused revision may never pass.
	s, e := contract.VerifyRules(signedRules, ed25519.PublicKey(a.PublisherKey), base.ID, 0, now)
	wireHash := sha256.Sum256(signedRules)
	wireDigest := hex.EncodeToString(wireHash[:])
	if e != nil || s.Revision < g.Revision || (s.Revision == g.Revision && (s.Digest != g.Digest || wireDigest != g.WireDigest)) || s.Revision != lease.RulesRevision || s.Digest != lease.RulesDigest {
		return out, errors.New("rule snapshot not authorized")
	}
	prefixes, e := s.EffectiveDirect()
	if e != nil {
		return out, e
	}
	// Keep the actual physical subnet and all declared local/private resources
	// out of the rule set even if the physical subnet uses a public address.
	physical, _ := netip.ParsePrefix(link.Prefix)
	for _, raw := range prefixes {
		p := netip.MustParsePrefix(raw)
		if p.Overlaps(physical) {
			return out, errors.New("direct prefix conflicts with local network")
		}
	}
	expiry := lease.ExpiresAt
	if limit := time.Unix(s.Expires, 0); limit.Before(expiry) {
		expiry = limit
	}
	sort.Strings(prefixes)
	if limit := link.ObservedAt.Add(EvidenceLifetime); limit.Before(expiry) {
		expiry = limit
	}
	if !expiry.After(now) {
		return out, errors.New("expired route candidate")
	}
	g.Sequence, g.Revision, g.Digest, g.WireDigest = lease.Sequence, s.Revision, s.Digest, wireDigest
	return Candidate{link.Gateway, link.Interface, link.Source, prefixes, now.UTC(), expiry.UTC()}, nil
}

// SameBindingAuthority is deliberately narrower than an observable profile
// hash. An upgrade may authorize a newly verified BaseDigest, but it may not
// change login, account, Base ID, role or publisher under an old approval.
func SameBindingAuthority(a, b Attestation) bool {
	return SameBindingCore(a, b) && a.TailnetID == b.TailnetID
}

// SameBindingCore is not authorization. Only a verified transport migration
// or its already pinned commit receipt may use it without SameBindingAuthority.
func SameBindingCore(a, b Attestation) bool {
	return a.Protocol == Protocol && b.Protocol == Protocol && a.UID == b.UID && a.BaseID == b.BaseID && a.DeviceID == b.DeviceID && a.Role == b.Role && len(a.PublisherKey) == ed25519.PublicKeySize && len(b.PublisherKey) == ed25519.PublicKeySize && string(a.PublisherKey) == string(b.PublisherKey)
}

// SameObservedBindingAuthority permits the one-time legacy fingerprint
// replacement only with BOTH identities independently observed on this login.
func SameObservedBindingAuthority(a, b Attestation, o identity.Observation) bool {
	if SameBindingAuthority(a, b) {
		return true
	}
	stable := o.BindingID(true)
	return o.Online && stable != "" && stable != o.TailnetID && a.DeviceID == o.DeviceID && SameBindingCore(a, b) &&
		(a.TailnetID == o.TailnetID && b.TailnetID == stable || a.TailnetID == stable && b.TailnetID == o.TailnetID)
}
