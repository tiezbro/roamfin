//go:build darwin || linux

package ruleservice

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

func serial() (*big.Int, error) {
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}
func privatePEM(key ed25519.PrivateKey) ([]byte, error) {
	b, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}
func parsePrivate(raw []byte) (ed25519.PrivateKey, error) {
	p, rest := pem.Decode(raw)
	if p == nil || p.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("invalid private key encoding")
	}
	value, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return nil, e
	}
	k, ok := value.(ed25519.PrivateKey)
	if !ok || len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid device key")
	}
	return k, nil
}
func parseCert(raw []byte) (*x509.Certificate, error) {
	p, rest := pem.Decode(raw)
	if p == nil || p.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("invalid certificate encoding")
	}
	return x509.ParseCertificate(p.Bytes)
}
func writePrivateNew(path string, raw []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}

// InitTLSAuthority creates an atomic private TLS authority directory only
// when absent. No existing certificate or key is overwritten.
func InitTLSAuthority(dir, endpoint string, now time.Time) error {
	if e := privateDir(dir); e != nil {
		return e
	}
	if e := contract.ValidateRuleEndpoint(endpoint); e != nil {
		return e
	}
	target := filepath.Join(dir, "tls-v1")
	if _, e := os.Lstat(target); !os.IsNotExist(e) {
		return errors.New("TLS authority already exists; rotation requires explicit procedure")
	}
	u, _ := url.Parse(endpoint)
	host := net.ParseIP(u.Hostname())
	if host == nil {
		return errors.New("invalid server address")
	}
	_, caKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	_, serverKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	caSerial, e := serial()
	if e != nil {
		return e
	}
	serverSerial, e := serial()
	if e != nil {
		return e
	}
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "Roamfin rules authority"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		return e
	}
	leaf := &x509.Certificate{SerialNumber: serverSerial, Subject: pkix.Name{CommonName: "Roamfin rules"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(180 * 24 * time.Hour), IPAddresses: []net.IP{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, serverKey.Public(), caKey)
	if e != nil {
		return e
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	serverPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	caPriv, e := privatePEM(caKey)
	if e != nil {
		return e
	}
	serverPriv, e := privatePEM(serverKey)
	if e != nil {
		return e
	}
	stage, e := os.MkdirTemp(dir, ".tls-pending-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	for n, b := range map[string][]byte{"ca-cert.pem": caPEM, "ca-key.pem": caPriv, "server-cert.pem": serverPEM, "server-key.pem": serverPriv} {
		if e = writePrivateNew(filepath.Join(stage, n), b); e != nil {
			return e
		}
	}
	// No concurrent key generation can replace a nonempty existing directory.
	if e = os.Rename(stage, target); e != nil {
		return errors.New("cannot create TLS authority")
	}
	return nil
}
func loadTLSAuthority(dir string) (*x509.Certificate, ed25519.PrivateKey, []byte, *x509.Certificate, error) {
	td := filepath.Join(dir, "tls-v1")
	caRaw, e := readPrivate(td, "ca-cert.pem", 64*1024)
	if e != nil {
		return nil, nil, nil, nil, e
	}
	ca, e := parseCert(caRaw)
	if e != nil || !ca.IsCA {
		return nil, nil, nil, nil, errors.New("invalid CA")
	}
	raw, e := readPrivate(td, "ca-key.pem", 64*1024)
	if e != nil {
		return nil, nil, nil, nil, e
	}
	key, e := parsePrivate(raw)
	if e != nil {
		return nil, nil, nil, nil, e
	}
	if !key.Public().(ed25519.PublicKey).Equal(ca.PublicKey) {
		return nil, nil, nil, nil, errors.New("CA key mismatch")
	}
	serverRaw, e := readPrivate(td, "server-cert.pem", 64*1024)
	if e != nil {
		return nil, nil, nil, nil, e
	}
	server, e := parseCert(serverRaw)
	if e != nil {
		return nil, nil, nil, nil, e
	}
	return ca, key, caRaw, server, nil
}

// CreateDeviceCSR retains the device private key locally and returns only
// a signed public certificate request. Repeated requests reuse the key.
func CreateDeviceCSR(dir string) ([]byte, error) {
	if e := privateDir(dir); e != nil {
		return nil, e
	}
	keyRaw, e := readPrivate(dir, "rule-client-key.pem", 64*1024)
	var key ed25519.PrivateKey
	if os.IsNotExist(e) {
		_, key, e = ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		keyRaw, e = privatePEM(key)
		if e != nil {
			return nil, e
		}
		if e = writePrivateNew(filepath.Join(dir, "rule-client-key.pem"), keyRaw); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	} else {
		key, e = parsePrivate(keyRaw)
		if e != nil {
			return nil, e
		}
	}
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil {
		return nil, e
	}
	req := &x509.CertificateRequest{Subject: pkix.Name{CommonName: KeyFingerprint(spki)}}
	der, e := x509.CreateCertificateRequest(rand.Reader, req, key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
func IssueEnrollment(dir, base, endpoint string, role contract.Role, csr []byte, now time.Time, ttl time.Duration) ([]byte, error) {
	if ttl < time.Minute || ttl > contract.MaxProfileAge || len(csr) > 64*1024 || contract.ValidateRuleEndpoint(endpoint) != nil {
		return nil, errors.New("invalid enrollment lifetime or request")
	}
	block, rest := pem.Decode(csr)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		return nil, errors.New("invalid CSR")
	}
	request, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || request.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature")
	}
	if _, ok := request.PublicKey.(ed25519.PublicKey); !ok {
		return nil, errors.New("unsupported device key")
	}
	fp := KeyFingerprint(request.RawSubjectPublicKeyInfo)
	ca, key, caPEM, server, e := loadTLSAuthority(dir)
	if e != nil {
		return nil, e
	}
	u, e := url.Parse(endpoint)
	if e != nil {
		return nil, e
	}
	if e = server.VerifyHostname(u.Hostname()); e != nil {
		return nil, errors.New("server certificate endpoint mismatch")
	}
	expiry := now.Add(ttl)
	if expiry.After(ca.NotAfter) || expiry.After(server.NotAfter) {
		return nil, errors.New("authority expires before enrollment")
	}
	n, e := serial()
	if e != nil {
		return nil, e
	}
	leaf := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: fp}, NotBefore: now.Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, request.PublicKey, key)
	if e != nil {
		return nil, e
	}
	p := contract.Enrollment{Schema: 1, BaseID: base, Role: role, DeviceKey: fp, Issued: now.Unix(), Expires: expiry.Unix(), RuleEndpoint: endpoint, ServerPin: KeyFingerprint(server.RawSubjectPublicKeyInfo), CA: caPEM, ClientCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	publisher, e := publisherKey(dir)
	if e != nil {
		return nil, e
	}
	wire, e := contract.SignEnrollment(p, publisher, now)
	if e != nil {
		return nil, e
	}
	// A signed bundle carries the TLS identity, but the ACL separately
	// authorizes this exact SPKI and expires/revokes it server-side.
	if e = updateDiskACL(dir, diskGrant{Fingerprint: fp, BaseID: base, Expires: expiry.Unix()}); e != nil {
		return nil, e
	}
	return wire, nil
}
func enrollmentKey(dir string) (ed25519.PrivateKey, []byte, string, error) {
	raw, e := readPrivate(dir, "rule-client-key.pem", 64*1024)
	if e != nil {
		return nil, nil, "", e
	}
	k, e := parsePrivate(raw)
	if e != nil {
		return nil, nil, "", e
	}
	spki, e := x509.MarshalPKIXPublicKey(k.Public())
	if e != nil {
		return nil, nil, "", e
	}
	return k, raw, KeyFingerprint(spki), nil
}
func readEnrollment(dir string, pinned ed25519.PublicKey, base, endpoint string, role contract.Role, now time.Time) (contract.Enrollment, tls.Certificate, error) {
	_, key, fp, e := enrollmentKey(dir)
	if e != nil {
		return contract.Enrollment{}, tls.Certificate{}, e
	}
	raw, e := readPrivate(dir, "enrollment-v1.json", contract.MaxWire)
	if e != nil {
		return contract.Enrollment{}, tls.Certificate{}, e
	}
	v, e := contract.VerifyEnrollment(raw, pinned, base, fp, endpoint, role, now)
	if e != nil {
		return contract.Enrollment{}, tls.Certificate{}, e
	}
	pair, e := tls.X509KeyPair(v.ClientCertificate, key)
	return v, pair, e
}
func StoreEnrollment(dir string, raw []byte, pinned ed25519.PublicKey, base, endpoint string, role contract.Role, now time.Time) error {
	_, _, fp, e := enrollmentKey(dir)
	if e != nil {
		return e
	}
	v, e := contract.VerifyEnrollment(raw, pinned, base, fp, endpoint, role, now)
	if e != nil {
		return e
	}
	lock, e := os.OpenFile(filepath.Join(dir, "enrollment.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	fi, e := lock.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("untrusted enrollment lock")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("enrollment busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	// Preserve the enrollment issuance floor even after expiry.
	if old, e := readPrivate(dir, "enrollment-v1.json", contract.MaxWire); e == nil {
		floor, err := contract.EnrollmentFloor(old, pinned, base, fp, endpoint, role)
		if err != nil {
			return errors.New("saved enrollment invalid; explicit rebind required")
		}
		if v.Issued <= floor {
			return errors.New("enrollment is not newer")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return atomicPrivate(dir, "enrollment-v1.json", raw)
}
func EnrolledClient(dir string, pinned ed25519.PublicKey, base, endpoint string, role contract.Role, now time.Time) (*Client, error) {
	v, pair, e := readEnrollment(dir, pinned, base, endpoint, role, now)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(v.CA) {
		return nil, errors.New("invalid rule CA")
	}
	return NewClient(endpoint, v.ServerPin, pool, pair)
}
func validFingerprint(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 32 && strings.ToLower(v) == v
}

// HasEnrollment validates only the local signed enrollment and actual key.
// It deliberately does not contact the server or prove server-side access.
func HasEnrollment(dir string, pinned ed25519.PublicKey, base, endpoint string, role contract.Role, now time.Time) bool {
	_, _, e := readEnrollment(dir, pinned, base, endpoint, role, now)
	return e == nil
}

// LocalEnrollmentStatus reports only authenticated local metadata. It never
// grants access or treats expired material as a usable TLS credential.
func LocalEnrollmentStatus(dir string, pinned ed25519.PublicKey, base, endpoint string, role contract.Role, now time.Time) (string, int64) {
	raw, err := readPrivate(dir, "enrollment-v1.json", contract.MaxWire)
	if os.IsNotExist(err) {
		return "not-enrolled", 0
	}
	if err != nil {
		return "invalid", 0
	}
	_, _, fp, err := enrollmentKey(dir)
	if err != nil {
		return "invalid", 0
	}
	v, err := contract.HistoricalEnrollment(raw, pinned, base, fp, endpoint, role)
	if err != nil || now.Unix() < v.Issued {
		return "invalid", 0
	}
	if now.Unix() >= v.Expires {
		return "expired", v.Expires
	}
	if _, _, err := readEnrollment(dir, pinned, base, endpoint, role, now); err != nil {
		return "invalid", 0
	}
	if v.Expires-now.Unix() <= int64((24*time.Hour)/time.Second) {
		return "renewal-needed", v.Expires
	}
	return "locally-verified", v.Expires
}
