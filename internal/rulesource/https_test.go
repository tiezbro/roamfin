package rulesource

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"github.com/tiezbro/roamfin/internal/testhttp"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHTTPSFetcher(t *testing.T) {
	targetHits := 0
	s, pipe := testhttp.Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", 302)
		case "/target":
			targetHits++
			_, _ = w.Write([]byte("1.1.1.0/24"))
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("a", MaxInput+1)))
		default:
			_, _ = w.Write([]byte("1.1.1.0/24\n"))
		}
	}))
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	hash := sha256.Sum256(s.Certificate().RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(hash[:])
	fetch := func(path, pin string, ca *x509.CertPool) ([]byte, error) {
		f, e := newHTTPSFetcher(s.URL+path, pin, ca)
		if e != nil {
			return nil, e
		}
		f.transport.DialContext = pipe
		defer f.Close()
		return f.Fetch(context.Background())
	}
	raw, e := fetch("/ok", pin, roots)
	if e != nil || string(raw) != "1.1.1.0/24\n" {
		t.Fatal(string(raw), e)
	}
	if v, e := FromHTTPS("00000000000000000000000000000001", 1, time.Now(), time.Hour, raw, nil); e != nil || v.Source != "cidr-https" {
		t.Fatal(v, e)
	}
	if _, e = fetch("/ok", strings.Repeat("0", 64), roots); e == nil {
		t.Fatal("wrong pin")
	}
	if _, e = fetch("/ok", pin, x509.NewCertPool()); e == nil {
		t.Fatal("untrusted CA")
	}
	if _, e = fetch("/redirect", pin, roots); e == nil || targetHits != 0 {
		t.Fatal("followed redirect")
	}
	if _, e = fetch("/large", pin, roots); e == nil {
		t.Fatal("unbounded response")
	}
	for _, url := range []string{"http://example.test/x", "https://user@example.test/x", "https://example.test/x?key=abc", "https://example.test/x#fragment"} {
		if _, e = NewHTTPSFetcher(url, pin); e == nil {
			t.Fatal("unsafe URL")
		}
	}
}
