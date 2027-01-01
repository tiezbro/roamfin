package ruleservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

const demoBase = "00000000000000000000000000000001"
const endpoint = "https://100.101.102.1/v1/rules"

type authority struct {
	cert  *x509.Certificate
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func makeAuthority(t *testing.T, now time.Time) authority {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return authority{cert, key, roots}
}
func (a authority) leaf(t *testing.T, now time.Time, serial int64, server bool) (tls.Certificate, string) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		template.IPAddresses = []net.IP{net.ParseIP("100.101.102.1")}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	raw, e := x509.CreateCertificate(rand.Reader, template, a.cert, pub, a.key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, a.cert.Raw}, PrivateKey: key, Leaf: cert}, KeyFingerprint(cert.RawSubjectPublicKeyInfo)
}
func rules(t *testing.T, now time.Time, revision uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	s := contract.RuleSnapshot{Schema: 1, BaseID: demoBase, Revision: revision, Issued: now.Unix() - 1, Expires: now.Unix() + 60, Source: "cidr-file", Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.1/32"}}
	s.Digest = s.ContentDigest()
	raw, e := contract.SignRules(s, key, now)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestAuthenticatedSyncAndRevocation(t *testing.T) {
	if os.Getuid() < 501 {
		t.Skip("ordinary user only")
	}
	now := time.Now()
	a := makeAuthority(t, now)
	server, serverPin := a.leaf(t, now, 2, true)
	clientCert, clientPin := a.leaf(t, now, 3, false)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p, e := NewPublisher(demoBase, pub)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Publish(rules(t, now, 1, key), now); e != nil {
		t.Fatal(e)
	}
	acl := NewACL()
	if e = acl.Set(clientPin, Grant{BaseID: demoBase, Expires: now.Add(time.Minute)}); e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(p.Handler(acl, func() time.Time { return now }))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: a.roots, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	c, e := NewClient(endpoint, serverPin, a.roots, clientCert)
	if e != nil {
		t.Fatal(e)
	}
	// Only the test redirects the TCP connection to a loopback listener;
	// the actual TLS connection still validates the expected Tailnet IP.
	c.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "100.101.102.1:443" {
			t.Fatalf("unexpected destination %q", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
	}
	defer c.http.CloseIdleConnections()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	cache := contract.Cache{Dir: dir, BaseID: demoBase, Publisher: pub}
	ctx := context.Background()
	got, changed, e := c.Sync(ctx, cache, now)
	if e != nil || !changed || got.Revision != 1 {
		t.Fatal(got, changed, e)
	}
	if _, changed, e = c.Sync(ctx, cache, now); e != nil || changed {
		t.Fatal("idempotent sync", changed, e)
	}
	if e = p.Publish(rules(t, now, 2, key), now); e != nil {
		t.Fatal(e)
	}
	got, changed, e = c.Sync(ctx, cache, now)
	if e != nil || !changed || got.Revision != 2 {
		t.Fatal(got, changed, e)
	}
	acl.Revoke(clientPin)
	if _, _, e = c.Sync(ctx, cache, now); e == nil {
		t.Fatal("revoked device fetched rules")
	}
	cached, e := cache.Current(now)
	if e != nil || cached.Revision != 2 {
		t.Fatal("revocation overwrote verified data", e)
	}
	if _, e = cache.Current(now.Add(time.Minute)); e == nil {
		t.Fatal("expired cache usable")
	}
	badPin := KeyFingerprint([]byte("different"))
	bad, e := NewClient(endpoint, badPin, a.roots, clientCert)
	if e != nil {
		t.Fatal(e)
	}
	bad.http.Transport.(*http.Transport).DialContext = c.http.Transport.(*http.Transport).DialContext
	defer bad.http.CloseIdleConnections()
	if _, e = bad.fetch(ctx); e == nil {
		t.Fatal("incorrect TLS pin")
	}
}
func TestPrivateBindAndPublisher(t *testing.T) {
	for _, v := range []string{"0.0.0.0:443", "127.0.0.1:443", "100.101.102.1:0", "100.101.102.1:abc", "100.101.102.1:65536", "100.100.100.100:443"} {
		if ValidateBind(v) == nil {
			t.Fatal("bad bind", v)
		}
	}
	if e := ValidateBind("100.101.102.1:8443"); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p, _ := NewPublisher(demoBase, pub)
	raw := rules(t, now, 2, key)
	if e := p.Publish(raw, now); e != nil {
		t.Fatal(e)
	}
	if e := p.Publish(raw, now); e == nil {
		t.Fatal("replay")
	}
	if _, e := p.currentAt(now.Add(time.Minute)); e == nil {
		t.Fatal("expired rules served")
	}
}

func TestFileACLRevokesImmediately(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	f := FileACL{Dir: dir}
	now := time.Unix(1000000, 0)
	fingerprint := KeyFingerprint([]byte("device"))
	doc := diskACL{Schema: 1, Grants: []diskGrant{{Fingerprint: fingerprint, BaseID: demoBase, Expires: now.Unix() + 60}}}
	path := filepath.Join(dir, "acl.json")
	write := func() {
		t.Helper()
		raw, _ := json.Marshal(doc)
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write()
	if !f.Allowed(fingerprint, demoBase, now) {
		t.Fatal("valid grant rejected")
	}
	doc.Grants[0].Revoked = true
	write()
	if f.Allowed(fingerprint, demoBase, now) {
		t.Fatal("revoked grant preserved")
	}
	doc.Grants[0].Revoked = false
	write()
	if e := os.WriteFile(path, []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if f.Allowed(fingerprint, demoBase, now) {
		t.Fatal("malformed ACL preserved access")
	}
}

func TestPublisherRestartRetainsRevisionFloor(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	path := filepath.Join(dir, "candidate.json")
	older := rules(t, now, 1, key)
	newer := rules(t, now, 2, key)
	if e := os.WriteFile(path, newer, 0600); e != nil {
		t.Fatal(e)
	}
	p, e := OpenPublisher(dir, demoBase, pub)
	if e != nil {
		t.Fatal(e)
	}
	if changed, e := p.Refresh(now); e != nil || !changed {
		t.Fatal(changed, e)
	}
	if _, e := OpenPublisher(dir, demoBase, pub); e == nil {
		t.Fatal("multiple publishers")
	}
	_ = p.Close()
	p, e = OpenPublisher(dir, demoBase, pub)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	if e = os.WriteFile(path, older, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Refresh(now); e == nil {
		t.Fatal("revision rollback after restart")
	}
	current, e := p.Publisher.currentAt(now)
	if e != nil || !bytes.Equal(current, newer) {
		t.Fatal("good snapshot lost", e)
	}
}

func TestSignerMaintainsMonotonicCandidate(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	now := time.Now()
	public, e := InitPublisherKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	again, e := InitPublisherKey(dir)
	if e != nil || again != public {
		t.Fatal("key regenerated", e)
	}
	build := func(revision uint64) (contract.RuleSnapshot, error) {
		s := contract.RuleSnapshot{Schema: 1, BaseID: demoBase, Revision: revision, Issued: now.Unix() - 1, Expires: now.Unix() + 60, Source: "cidr-file", Direct: []string{"1.1.1.0/24"}, Exceptions: []string{}}
		s.Digest = s.ContentDigest()
		return s, nil
	}
	s, e := SignCandidate(dir, demoBase, now, build)
	if e != nil || s.Revision != 1 {
		t.Fatal(s, e)
	}
	s, e = SignCandidate(dir, demoBase, now, build)
	if e != nil || s.Revision != 2 {
		t.Fatal(s, e)
	}
	raw, e := readPrivate(dir, "candidate.json", contract.MaxWire)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := hex.DecodeString(public)
	if e != nil {
		t.Fatal(e)
	}
	got, e := contract.VerifyRules(raw, ed25519.PublicKey(pub), demoBase, 1, now)
	if e != nil || got.Revision != 2 {
		t.Fatal(got, e)
	}
}

// A connection can outlive the leaf used at handshake. A later grant to
// the same device key must not extend that leaf's validity on keep-alive.
func TestPublisherChecksCertificateOnEveryRequest(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	a := makeAuthority(t, now)
	client, fp := a.leaf(t, now, 3, false)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p, e := NewPublisher(demoBase, pub)
	if e != nil {
		t.Fatal(e)
	}
	acl := NewACL()
	if e = acl.Set(fp, Grant{BaseID: demoBase, Expires: now.Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	at := client.Leaf.NotAfter.Add(-time.Second)
	if e = p.Publish(rules(t, at, 1, key), at); e != nil {
		t.Fatal(e)
	}
	h := p.Handler(acl, func() time.Time { return at })
	req := httptest.NewRequest(http.MethodGet, endpoint, nil)
	chains, e := client.Leaf.Verify(x509.VerifyOptions{Roots: a.roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if e != nil {
		t.Fatal(e)
	}
	req.TLS = &tls.ConnectionState{VerifiedChains: chains, PeerCertificates: []*x509.Certificate{client.Leaf}}
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
	}
	check(http.StatusOK)
	acl.Revoke(fp)
	check(http.StatusForbidden)
	if e = acl.Set(fp, Grant{BaseID: demoBase, Expires: now.Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	at = client.Leaf.NotAfter
	check(http.StatusForbidden)
}

func TestACLUpdatePreservesRevocationAtReadLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000000, 0)
	entry := diskGrant{Fingerprint: KeyFingerprint([]byte("existing")), BaseID: demoBase, Expires: now.Unix() + 60}
	one, _ := json.Marshal(entry)
	empty, _ := json.Marshal(diskACL{Schema: 1, Grants: []diskGrant{}})
	n := (maxACLBytes - len(empty) + 1) / (len(one) + 1)
	doc := diskACL{Schema: 1, Grants: []diskGrant{entry}}
	for i := 1; i < n; i++ {
		next := entry
		next.Fingerprint = KeyFingerprint([]byte(big.NewInt(int64(i)).Bytes()))
		doc.Grants = append(doc.Grants, next)
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, "acl.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	f := FileACL{Dir: dir}
	if !f.Allowed(entry.Fingerprint, demoBase, now) {
		t.Fatal("invalid starting ACL")
	}
	extra := entry
	extra.Fingerprint = KeyFingerprint([]byte("new"))
	if err := updateDiskACL(dir, extra); err == nil {
		t.Error("wrote ACL larger than the reader accepts")
	}
	if err := RevokeDevice(dir, entry.Fingerprint, demoBase); err != nil {
		t.Fatal("cannot revoke after failed update", err)
	}
	if f.Allowed(entry.Fingerprint, demoBase, now) || !f.Allowed(doc.Grants[1].Fingerprint, demoBase, now) {
		t.Fatal("revocation affected unrelated device")
	}
}
