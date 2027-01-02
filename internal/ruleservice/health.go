//go:build darwin || linux

package ruleservice

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

type Health struct {
	Revision  uint64 `json:"revision"`
	Source    string `json:"source"`
	Publisher string `json:"publisherPublicKey"`
}

// ProbePublished verifies an actual authenticated request to the configured
// listener. A disposable certificate has no LAN/exit rights and its ACL is
// removed afterwards. This proves the local service, not cross-device access.
func ProbePublished(ctx context.Context, dir, base, endpoint string, now time.Time) (result Health, err error) {
	pub, e := PublisherPublicKey(dir)
	if e != nil {
		return result, e
	}
	raw, e := readPrivate(dir, "current.json", contract.MaxWire)
	if e != nil {
		return result, e
	}
	expected, e := contract.VerifyRules(raw, pub, base, 0, now)
	if e != nil {
		return result, e
	}
	tmp, e := os.MkdirTemp(dir, ".health-device-")
	if e != nil {
		return result, e
	}
	defer os.RemoveAll(tmp)
	csr, e := CreateDeviceCSR(tmp)
	if e != nil {
		return result, e
	}
	b, _ := pem.Decode(csr)
	if b == nil {
		return result, errors.New("health CSR failed")
	}
	req, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil {
		return result, e
	}
	fp := KeyFingerprint(req.RawSubjectPublicKeyInfo)
	wire, e := IssueEnrollment(dir, base, endpoint, contract.SharedExit, csr, now, 2*time.Minute)
	if e != nil {
		return result, e
	}
	defer func() {
		e := editACL(dir, func(d *diskACL) error {
			for i, g := range d.Grants {
				if g.Fingerprint == fp && g.BaseID == base {
					d.Grants = append(d.Grants[:i], d.Grants[i+1:]...)
					return nil
				}
			}
			return errors.New("health grant missing")
		})
		if e != nil {
			err = errors.New("health grant cleanup failed")
		}
	}()
	if e = StoreEnrollment(tmp, wire, pub, base, endpoint, contract.SharedExit, now); e != nil {
		return result, e
	}
	client, e := EnrolledClient(tmp, pub, base, endpoint, contract.SharedExit, now)
	if e != nil {
		return result, e
	}
	defer client.http.CloseIdleConnections()
	response, e := client.fetch(ctx)
	if e != nil {
		return result, e
	}
	v, e := contract.VerifyRules(response, pub, base, 0, now)
	if e != nil || v.Revision < expected.Revision {
		return result, errors.New("unexpected running publisher response")
	}
	return Health{v.Revision, v.Source, hex.EncodeToString(pub)}, nil
}

// ProbeTeamPublished verifies the running local Tailnet listener and signed
// artifact without provisioning a test credential. It is never proof of an
// external peer's team access; that needs the separate real-client matrix.
func ProbeTeamPublished(ctx context.Context, dir, base, endpoint string, now time.Time) (Health, error) {
	pub, e := PublisherPublicKey(dir)
	if e != nil {
		return Health{}, e
	}
	u, e := url.Parse(endpoint)
	if e != nil {
		return Health{}, e
	}
	raw, e := readPrivate(dir, "current.json", contract.MaxWire)
	if e != nil {
		return Health{}, e
	}
	expected, e := contract.VerifyRules(raw, pub, base, 0, now)
	if e != nil {
		return Health{}, e
	}
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(u.Hostname())}}
	c, e := newTeamClient(endpoint, u.Hostname(), d.DialContext)
	if e != nil {
		return Health{}, e
	}
	defer c.http.CloseIdleConnections()
	raw, e = c.fetch(ctx)
	if e != nil {
		return Health{}, e
	}
	got, e := contract.VerifyRules(raw, pub, base, 0, now)
	if e != nil || got.Revision < expected.Revision {
		return Health{}, errors.New("unexpected running publisher response")
	}
	return Health{got.Revision, got.Source, hex.EncodeToString(pub)}, nil
}
