package ruleservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/testhttp"
)

const teamEndpoint = "http://100.101.102.1:18443/v1/rules"

func TestTeamRuleEndpointUsesExactAuthorizedPeer(t *testing.T) {
	for _, bad := range []string{
		"http://192.168.1.1:18443/v1/rules", "http://100.101.102.2:18443/v1/rules",
		"http://100.101.102.1:18443/v1/rules?q=1", "http://100.101.102.1/v1/rules",
		"http://100.101.102.1:18443/admin", "http://user@100.101.102.1:18443/v1/rules",
		"https://100.101.102.1:18443/v1/rules", "http://100.101.102.1:018443/v1/rules",
	} {
		if _, err := contract.TeamRuleAddress(bad, "100.101.102.1"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if got, err := contract.TeamRuleAddress(teamEndpoint, "100.101.102.1"); err != nil || got != "100.101.102.1:18443" {
		t.Fatal(got, err)
	}
}

func TestTeamRuleHandlerOnlyReadThroughTailnet(t *testing.T) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p, err := NewPublisher(demoBase, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Publish(rules(t, now, 1, key), now); err != nil {
		t.Fatal(err)
	}
	h := p.TeamHandler(func() time.Time { return now })
	for _, tc := range []struct {
		remote, method, path string
		status               int
	}{
		{"100.101.102.9:1234", "GET", "/v1/rules", 200},
		{"127.0.0.1:1234", "GET", "/v1/rules", 403},
		{"100.100.100.100:1234", "GET", "/v1/rules", 403},
		{"192.168.1.9:1234", "GET", "/v1/rules", 403},
		{"100.101.102.9:1234", "POST", "/v1/rules", 405},
		{"100.101.102.9:1234", "GET", "/v1/rules?q=1", 404},
		{"100.101.102.9:1234", "GET", "/admin", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%+v got %d", tc, w.Code)
		}
	}
	now = now.Add(2 * time.Minute)
	r := httptest.NewRequest("GET", "/v1/rules", nil)
	r.RemoteAddr = "100.101.102.9:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatal("expired snapshot served", w.Code)
	}
}

func TestTeamTransportUsesSignedBytesWithoutDeviceCredential(t *testing.T) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p, err := NewPublisher(demoBase, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Publish(rules(t, now, 1, key), now); err != nil {
		t.Fatal(err)
	}
	h := p.TeamHandler(func() time.Time { return now })
	s, dial := testhttp.Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.RemoteAddr = "100.101.102.9:1234"; h.ServeHTTP(w, r) }))
	s.Start()
	defer s.Close()
	c, err := newTeamClient(teamEndpoint, "100.101.102.1", func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "100.101.102.1:18443" {
			t.Fatalf("unexpected dial %s %s", network, address)
		}
		return dial(ctx, network, address)
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(rules(t, now, 1, key)) {
		t.Fatal("signed bytes changed")
	}
	// Reusing an authorized network connection requires no credential file, CSR or grant expiry.
	if tc := c.http.Transport.(*http.Transport).TLSClientConfig; tc != nil && len(tc.Certificates) != 0 {
		t.Fatal("unexpected device cert")
	}
}
