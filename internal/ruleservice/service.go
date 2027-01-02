// Package ruleservice provides the authenticated signed rule data path.
// Neither a Tailscale IP nor a signed profile is a permission grant.
// Deployers must configure private binding, independent TLS credentials
// and device authorization. There is no public listener or management API.
package ruleservice

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

type Grant struct {
	BaseID  string
	Expires time.Time
	Revoked bool
}
type ACL struct {
	mu     sync.RWMutex
	grants map[string]Grant
}

func NewACL() *ACL { return &ACL{grants: map[string]Grant{}} }
func (a *ACL) Set(fingerprint string, g Grant) error {
	raw, e := hex.DecodeString(fingerprint)
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != fingerprint || g.BaseID == "" || g.Expires.IsZero() {
		return errors.New("invalid device grant")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.grants[fingerprint] = g
	return nil
}
func (a *ACL) Revoke(fingerprint string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if g, ok := a.grants[fingerprint]; ok {
		g.Revoked = true
		a.grants[fingerprint] = g
	}
}
func (a *ACL) Allowed(fingerprint, base string, now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	g, ok := a.grants[fingerprint]
	return ok && !g.Revoked && g.BaseID == base && g.Expires.After(now)
}
func KeyFingerprint(spki []byte) string { d := sha256.Sum256(spki); return hex.EncodeToString(d[:]) }

// Publisher retains immutable, independently verified signed bytes. Expired
// last-known rules cannot be served as fresh. Revisions never go backward.
type Publisher struct {
	mu       sync.RWMutex
	base     string
	key      ed25519.PublicKey
	revision uint64
	current  []byte
}

func NewPublisher(base string, key ed25519.PublicKey) (*Publisher, error) {
	if base == "" || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid publisher binding")
	}
	return &Publisher{base: base, key: append(ed25519.PublicKey(nil), key...)}, nil
}
func (p *Publisher) Publish(raw []byte, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, e := contract.VerifyRules(raw, p.key, p.base, p.revision, now)
	if e != nil {
		return e
	}
	p.current = append([]byte(nil), raw...)
	p.revision = s.Revision
	return nil
}
func (p *Publisher) currentAt(now time.Time) ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if _, e := contract.VerifyRules(p.current, p.key, p.base, 0, now); e != nil {
		return nil, e
	}
	return append([]byte(nil), p.current...), nil
}

type Authorizer interface {
	Allowed(fingerprint, base string, now time.Time) bool
}

func (p *Publisher) Handler(acl Authorizer, clock func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.serveRules(w, r, clock, func(now time.Time) int {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || len(r.TLS.PeerCertificates) == 0 || acl == nil {
				return http.StatusUnauthorized
			}
			leaf := r.TLS.VerifiedChains[0][0]
			if !leaf.Equal(r.TLS.PeerCertificates[0]) {
				return http.StatusUnauthorized
			}
			if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || !acl.Allowed(KeyFingerprint(leaf.RawSubjectPublicKeyInfo), p.base, now) {
				return http.StatusForbidden
			}
			return 0
		})
	})
}

// One read-only response path for both transports. Legacy mTLS still calls
// its original per-device authorizer; the team transport uses a private proxy.
func (p *Publisher) serveRules(w http.ResponseWriter, r *http.Request, clock func() time.Time, authorize func(time.Time) int) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/rules" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if clock == nil {
		http.Error(w, "clock unavailable", http.StatusServiceUnavailable)
		return
	}
	now := clock()
	if authorize != nil {
		if code := authorize(now); code != 0 {
			http.Error(w, "device not authorized", code)
			return
		}
	}
	raw, e := p.currentAt(now)
	if e != nil {
		http.Error(w, "no valid rules", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

func ValidateBind(address string) error {
	host, port, e := net.SplitHostPort(address)
	n, ne := strconv.Atoi(port)
	if e != nil || ne != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return errors.New("explicit private interface and port required")
	}
	ip, e := netip.ParseAddr(host)
	if e != nil || !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || ip.String() == "100.100.100.100" {
		return errors.New("listener must bind a Tailscale interface")
	}
	return nil
}
