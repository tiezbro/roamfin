package ruleservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

func TestEnrollmentLifecycle(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dir, member, other := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{dir, member, other} {
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	keyHex, e := InitPublisherKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	key, _ := hex.DecodeString(keyHex)
	publisher := ed25519.PublicKey(key)
	if e = InitTLSAuthority(dir, endpoint, now); e != nil {
		t.Fatal(e)
	}
	if e = InitTLSAuthority(dir, endpoint, now); e == nil {
		t.Fatal("overwrote authority")
	}
	csr, e := CreateDeviceCSR(member)
	if e != nil {
		t.Fatal(e)
	}
	pemBlock, _ := pem.Decode(csr)
	req, e := x509.ParseCertificateRequest(pemBlock.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	fp := KeyFingerprint(req.RawSubjectPublicKeyInfo)
	csr2, e := CreateDeviceCSR(member)
	if e != nil || !bytes.Equal(csr, csr2) {
		t.Fatal("device key changed", e)
	}
	if _, e = CreateDeviceCSR(other); e != nil {
		t.Fatal(e)
	}
	wire, e := IssueEnrollment(dir, demoBase, endpoint, contract.TeamMember, csr, now, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(wire, []byte("PRIVATE KEY")) {
		t.Fatal("secret in enrollment")
	}
	wrong, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, x := range []struct {
		dir      string
		pub      ed25519.PublicKey
		endpoint string
		role     contract.Role
	}{
		{other, publisher, endpoint, contract.TeamMember}, {member, wrong, endpoint, contract.TeamMember}, {member, publisher, "https://100.101.102.2", contract.TeamMember}, {member, publisher, endpoint, contract.SharedExit},
	} {
		if e = StoreEnrollment(x.dir, wire, x.pub, demoBase, x.endpoint, x.role, now); e == nil {
			t.Fatal("accepted mismatched enrollment")
		}
	}
	if state, expiry := LocalEnrollmentStatus(member, publisher, demoBase, endpoint, contract.TeamMember, now); state != "not-enrolled" || expiry != 0 {
		t.Fatal(state, expiry)
	}
	if e = StoreEnrollment(member, wire, publisher, demoBase, endpoint, contract.TeamMember, now); e != nil {
		t.Fatal(e)
	}
	if e = StoreEnrollment(member, wire, publisher, demoBase, endpoint, contract.TeamMember, now); e == nil {
		t.Fatal("replay")
	}
	for _, tc := range []struct {
		at     time.Time
		state  string
		expiry int64
	}{
		{now, "renewal-needed", now.Add(time.Hour).Unix()},
		{now.Add(-time.Second), "invalid", 0},
		{now.Add(time.Hour), "expired", now.Add(time.Hour).Unix()},
	} {
		state, expiry := LocalEnrollmentStatus(member, publisher, demoBase, endpoint, contract.TeamMember, tc.at)
		if state != tc.state || expiry != tc.expiry {
			t.Fatal(state, expiry, tc)
		}
	}
	if state, _ := LocalEnrollmentStatus(member, wrong, demoBase, endpoint, contract.TeamMember, now); state != "invalid" {
		t.Fatal(state)
	}
	tlsConfig, e := LoadServerTLS(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, e := NewPublisher(demoBase, publisher)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := publisherKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Publish(rules(t, now, 1, priv), now); e != nil {
		t.Fatal(e)
	}
	acl := FileACL{Dir: dir}
	s := httptest.NewUnstartedServer(p.Handler(acl, func() time.Time { return now }))
	s.TLS = tlsConfig
	s.StartTLS()
	defer s.Close()
	c, e := EnrolledClient(member, publisher, demoBase, endpoint, contract.TeamMember, now)
	if e != nil {
		t.Fatal(e)
	}
	c.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "100.101.102.1:443" {
			t.Fatal("unexpected endpoint", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
	}
	defer c.http.CloseIdleConnections()
	cache := contract.Cache{Dir: member, BaseID: demoBase, Publisher: publisher}
	dial := c.http.Transport.(*http.Transport).DialContext
	if got := probeEndpoint(context.Background(), endpoint, dial, c, publisher, demoBase, "renewal-needed", now); got.TCP != "reachable" || got.Rules != "verified" || got.Revision != 1 {
		t.Fatal(got)
	}
	if _, err := cache.Current(now); err == nil {
		t.Fatal("probe wrote cache")
	}
	if got := probeEndpoint(context.Background(), endpoint, dial, nil, publisher, demoBase, "expired", now); got.TCP != "reachable" || got.Rules != "not-tested" {
		t.Fatal(got)
	}
	if got, changed, e := c.Sync(context.Background(), cache, now); e != nil || !changed || got.Revision != 1 {
		t.Fatal(got, changed, e)
	}
	if !acl.Allowed(fp, demoBase, now) || acl.Allowed(fp, demoBase, now.Add(time.Hour)) {
		t.Fatal("expiry")
	}
	if e = RevokeDevice(dir, fp, demoBase); e != nil {
		t.Fatal(e)
	}
	if _, _, e = c.Sync(context.Background(), cache, now); e == nil {
		t.Fatal("revoked access")
	}
	if got := probeEndpoint(context.Background(), endpoint, dial, c, publisher, demoBase, "renewal-needed", now); got.TCP != "reachable" || got.Rules != "unavailable-or-untrusted" {
		t.Fatal(got)
	}
	if _, e = EnrolledClient(member, publisher, demoBase, endpoint, contract.TeamMember, now.Add(time.Hour)); e == nil {
		t.Fatal("expired enrollment")
	}
	// The same device key is reused on renewal, and expired prior material
	// still supplies the authenticated issuance floor. Renewal is an explicit
	// administrator grant, not an automatic reactivation of a revoked device.
	renewalAt := now.Add(time.Hour + time.Second)
	renewed, e := IssueEnrollment(dir, demoBase, endpoint, contract.TeamMember, csr, renewalAt, 48*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if e = StoreEnrollment(member, renewed, publisher, demoBase, endpoint, contract.TeamMember, renewalAt); e != nil {
		t.Fatal(e)
	}
	if state, expiry := LocalEnrollmentStatus(member, publisher, demoBase, endpoint, contract.TeamMember, renewalAt); state != "locally-verified" || expiry != renewalAt.Add(48*time.Hour).Unix() {
		t.Fatal(state, expiry)
	}
	if e = StoreEnrollment(member, wire, publisher, demoBase, endpoint, contract.TeamMember, now); e == nil {
		t.Fatal("prior signed enrollment replay accepted after renewal")
	}
	if e = StoreEnrollment(member, renewed, publisher, demoBase, endpoint, contract.TeamMember, renewalAt); e == nil {
		t.Fatal("renewal replay accepted")
	}
	if e = os.WriteFile(filepath.Join(dir, "acl.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = IssueEnrollment(dir, demoBase, endpoint, contract.TeamMember, csr, now.Add(time.Second), time.Hour); e == nil {
		t.Fatal("corrupt ACL overwritten")
	}
}
