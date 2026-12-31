package ruleservice

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

type Client struct {
	endpoint string
	http     *http.Client
}

// NewClient requires standard certificate verification AND the independently
// pinned server SPKI hash. The client identity is separate from the publisher
// signing key and is not included in the profile file.
func NewClient(endpoint, serverPin string, roots *x509.CertPool, cert tls.Certificate) (*Client, error) {
	if e := contract.ValidateRuleEndpoint(endpoint); e != nil {
		return nil, e
	}
	decoded, e := hex.DecodeString(serverPin)
	if e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != serverPin || roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("TLS trust and device identity required")
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableCompression:    true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || KeyFingerprint(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverPin {
					return errors.New("rule TLS identity mismatch")
				}
				return nil
			},
		},
	}
	return &Client{endpoint: endpoint, http: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("rule endpoint redirect refused") }}}, nil
}
func (c *Client) fetch(ctx context.Context) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Accept", "application/json")
	r, e := c.http.Do(req)
	if e != nil {
		return nil, errors.New("rule endpoint unavailable or untrusted")
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "application/json" || r.ContentLength > contract.MaxWire {
		return nil, errors.New("rule response unavailable or invalid")
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, contract.MaxWire+1))
	if e != nil || len(raw) == 0 || len(raw) > contract.MaxWire {
		return nil, errors.New("invalid rule response size")
	}
	return raw, nil
}

// Sync verifies source binding, expiry and signature before atomic cache update.
// An identical fresh response is a no-op; any altered or older revision is
// rejected, leaving the previous valid cache untouched.
func (c *Client) Sync(ctx context.Context, cache contract.Cache, now time.Time) (contract.RuleSnapshot, bool, error) {
	raw, e := c.fetch(ctx)
	if e != nil {
		return contract.RuleSnapshot{}, false, e
	}
	value, e := contract.VerifyRules(raw, ed25519.PublicKey(cache.Publisher), cache.BaseID, 0, now)
	if e != nil {
		return contract.RuleSnapshot{}, false, e
	}
	current, e := cache.Current(now)
	if e == nil && reflect.DeepEqual(current, value) {
		return current, false, nil
	}
	newValue, e := cache.Accept(raw, now)
	return newValue, e == nil, e
}
