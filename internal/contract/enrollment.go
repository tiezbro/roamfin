package contract

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"
)

type Enrollment struct {
	Schema            int    `json:"schema"`
	BaseID            string `json:"baseId"`
	Role              Role   `json:"role"`
	DeviceKey         string `json:"deviceKey"`
	Issued            int64  `json:"issued"`
	Expires           int64  `json:"expires"`
	RuleEndpoint      string `json:"ruleEndpoint"`
	ServerPin         string `json:"serverPin"`
	CA                []byte `json:"ca"`
	ClientCertificate []byte `json:"clientCertificate"`
}

func spkiHash(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func parseOneCertificate(data []byte) (*x509.Certificate, error) {
	if len(data) == 0 || len(data) > 64*1024 {
		return nil, errors.New("invalid certificate size")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("invalid certificate encoding")
	}
	return x509.ParseCertificate(block.Bytes)
}
func (e Enrollment) Validate(now time.Time) error {
	if e.Schema != Schema || !idPattern.MatchString(e.BaseID) || !validRole(e.Role) || !validTimes(e.Issued, e.Expires, now, MaxProfileAge) {
		return errors.New("invalid enrollment")
	}
	for _, pin := range []string{e.DeviceKey, e.ServerPin} {
		raw, err := hex.DecodeString(pin)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != pin {
			return errors.New("invalid enrollment key pin")
		}
	}
	if err := ValidateRuleEndpoint(e.RuleEndpoint); err != nil {
		return err
	}
	ca, err := parseOneCertificate(e.CA)
	if err != nil || !ca.IsCA {
		return errors.New("invalid enrollment CA")
	}
	client, err := parseOneCertificate(e.ClientCertificate)
	if err != nil || spkiHash(client.RawSubjectPublicKeyInfo) != e.DeviceKey || client.IsCA || client.NotAfter.Unix() < e.Expires || client.NotBefore.Unix() > e.Issued {
		return errors.New("client key or validity mismatch")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err = client.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return errors.New("invalid device certificate")
	}
	return nil
}
func SignEnrollment(e Enrollment, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if err := e.Validate(now); err != nil {
		return nil, err
	}
	return sign("enrollment", e, key)
}
func VerifyEnrollment(raw []byte, pinned ed25519.PublicKey, baseID, deviceKey, endpoint string, role Role, now time.Time) (Enrollment, error) {
	var v Enrollment
	if err := verify(raw, "enrollment", pinned, &v); err != nil {
		return Enrollment{}, err
	}
	if err := v.Validate(now); err != nil {
		return Enrollment{}, err
	}
	if v.BaseID != baseID || v.DeviceKey != deviceKey || v.Role != role || v.RuleEndpoint != endpoint {
		return Enrollment{}, errors.New("enrollment binding mismatch")
	}
	return v, nil
}

// HistoricalEnrollment verifies the saved signed identity at issuance time. Its
// timestamp remains a floor after certificate expiry; expiry does not erase history.
func HistoricalEnrollment(raw []byte, pinned ed25519.PublicKey, baseID, deviceKey, endpoint string, role Role) (Enrollment, error) {
	var v Enrollment
	if err := verify(raw, "enrollment", pinned, &v); err != nil {
		return Enrollment{}, err
	}
	if v.BaseID != baseID || v.DeviceKey != deviceKey || v.Role != role || v.RuleEndpoint != endpoint {
		return Enrollment{}, errors.New("saved enrollment binding mismatch")
	}
	if err := v.Validate(time.Unix(v.Issued, 0)); err != nil {
		return Enrollment{}, err
	}
	return v, nil
}

// EnrollmentFloor retains the authenticated issuance timestamp even after expiry.
func EnrollmentFloor(raw []byte, pinned ed25519.PublicKey, baseID, deviceKey, endpoint string, role Role) (int64, error) {
	v, err := HistoricalEnrollment(raw, pinned, baseID, deviceKey, endpoint, role)
	return v.Issued, err
}
