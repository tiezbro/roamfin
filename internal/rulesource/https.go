package rulesource

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

// HTTPSFetcher accepts an independently pinned leaf public key in addition
// to ordinary certificate verification. It never follows redirects, uses
// environment proxies, forwards credentials or accepts unbounded data.
type HTTPSFetcher struct {
	endpoint  string
	client    *http.Client
	transport *http.Transport
}

func NewHTTPSFetcher(endpoint, pin string) (*HTTPSFetcher, error) {
	return newHTTPSFetcher(endpoint, pin, nil)
}
func newHTTPSFetcher(endpoint, pin string, roots *x509.CertPool) (*HTTPSFetcher, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Path == "" || u.Opaque != "" || len(endpoint) > 2048 || strings.ContainsAny(endpoint, "\r\n\t") {
		return nil, errors.New("invalid HTTPS rule source")
	}
	p, e := hex.DecodeString(pin)
	if e != nil || len(p) != sha256.Size || hex.EncodeToString(p) != pin {
		return nil, errors.New("independent HTTPS source SPKI pin required")
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: 16384, MaxConnsPerHost: 1, DisableCompression: true, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return errors.New("unverified HTTPS source")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], p) != 1 {
				return errors.New("HTTPS source pin mismatch")
			}
			return nil
		}},
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &HTTPSFetcher{endpoint, client, transport}, nil
}
func (f *HTTPSFetcher) Close() { f.transport.CloseIdleConnections() }
func (f *HTTPSFetcher) Fetch(ctx context.Context) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, f.endpoint, nil)
	if e != nil {
		return nil, errors.New("invalid HTTPS source request")
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("Cache-Control", "no-cache")
	r, e := f.client.Do(req)
	if e != nil {
		return nil, errors.New("HTTPS rule source unavailable or untrusted")
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK || r.ContentLength > MaxInput || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
		return nil, errors.New("HTTPS source refused or invalid")
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, MaxInput+1))
	if e != nil || len(b) == 0 || len(b) > MaxInput {
		return nil, errors.New("HTTPS source exceeds size boundary")
	}
	return b, nil
}

func FromHTTPS(base string, rev uint64, now time.Time, ttl time.Duration, direct, except []byte) (contract.RuleSnapshot, error) {
	s, e := FromCIDR(base, rev, now, ttl, direct, except)
	if e != nil {
		return contract.RuleSnapshot{}, e
	}
	s.Source = "cidr-https"
	return s, s.Validate(now)
}
