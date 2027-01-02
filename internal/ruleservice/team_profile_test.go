package ruleservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/identity"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPublishedTeamRefreshKeepsRoleScopeAndRevisions(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := InitPublisherKey(dir); e != nil {
		t.Fatal(e)
	}
	pub, e := PublisherPublicKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	base := contract.BaseNetwork{Schema: 1, ID: demoBase, Name: "Example", ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", Engine: "openclash",
		RuleEndpoint: teamEndpoint, ProfileEndpoint: "http://100.101.102.1:18444/v1/profile", LAN: []string{"192.168.50.0/24"},
		Samples: []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:02"}}}
	for _, role := range []contract.Role{contract.TeamMember, contract.SharedExit} {
		p, e := base.TeamTemplate(role)
		if e != nil {
			t.Fatal(e)
		}
		p.Issued = now.Unix()
		p.Expires = now.Add(contract.MaxProfileAge).Unix()
		raw, e := SignTeamDocument(dir, p, now)
		if e != nil {
			t.Fatal(e)
		}
		fresh, e := PublishedTeamProfile(dir, demoBase, role, pub, now.Add(time.Hour))
		if e != nil || !bytes.Equal(fresh, raw) {
			t.Fatal("unnecessary refresh", e)
		}
		future := now.Add(8 * 24 * time.Hour)
		fresh, e = PublishedTeamProfile(dir, demoBase, role, pub, future)
		if e != nil {
			t.Fatal(e)
		}
		old, e := contract.HistoricalTeam(raw, pub, demoBase, future)
		if e != nil {
			t.Fatal(e)
		}
		got, e := contract.VerifyTeam(fresh, pub, demoBase, old.Revision, future)
		if e != nil {
			t.Fatal(e)
		}
		if got.Role != role || got.Name != old.Name || got.ProfileEndpoint != old.ProfileEndpoint || got.RuleEndpoint != old.RuleEndpoint || !bytes.Equal([]byte(got.ExitID), []byte(old.ExitID)) {
			t.Fatal("altered scope")
		}
		if role == contract.SharedExit && len(got.LAN) != 0 {
			t.Fatal("shared profile leaked LAN")
		}
		if role == contract.TeamMember && len(got.LAN) != 1 {
			t.Fatal("member scope lost")
		}
	}
	p, e := NewPublisher(demoBase, pub)
	if e != nil {
		t.Fatal(e)
	}
	for _, role := range []contract.Role{contract.TeamMember, contract.SharedExit} {
		h := p.TeamProfileHandler(dir, role, func() time.Time { return now.Add(8 * 24 * time.Hour) })
		req := httptest.NewRequest("GET", "/v1/profile", nil)
		req.RemoteAddr = "100.101.102.9:9999"
		req.Header.Set("X-Role", "administrator")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatal(role, w.Code)
		}
		_, got, e := contract.DecodeTeamDelivery(w.Body.Bytes(), pub, demoBase, now.Add(8*24*time.Hour))
		if e != nil || got.Role != role {
			t.Fatal("role supplied by request", e)
		}
	}
}

func TestAutomaticMemberRefreshDoesNotChangeModeOrAuthorizeNewScope(t *testing.T) {
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary login user only")
	}
	home := t.TempDir()
	if e := os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	st, e := config.UserStore(home, uid, true)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	o := identity.Observation{DeviceID: "nExampleMac", TailnetID: "test-tailnet", StableID: "stable-node-account", ControlBound: true, IPv4: netip.MustParseAddr("100.101.102.5"), Online: true}
	profile := contract.TeamProfile{Schema: 1, BaseID: demoBase, Name: "Team", Role: contract.TeamMember, Revision: 1, Issued: now.Unix() - 1, Expires: now.Add(time.Hour).Unix(), ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: teamEndpoint, ProfileEndpoint: "http://100.101.102.1:18444/v1/profile", LAN: []string{"192.168.50.0/24"}, Samples: []contract.NetworkSample{{Gateway: "192.168.50.2", MAC: "02:00:00:00:50:02"}}}
	raw, e := contract.SignTeam(profile, key, now)
	if e != nil {
		t.Fatal(e)
	}
	local, e := st.AcceptTeam(raw, pub, demoBase, uid, o, now)
	if e != nil {
		t.Fatal(e)
	}
	local, e = st.ChooseMode(uid, o, "full", "", true, local.Preferences.Revision, now)
	if e != nil {
		t.Fatal(e)
	}
	future := now.Add(8 * 24 * time.Hour)
	profile.Revision = 2
	profile.Issued = future.Unix()
	profile.Expires = future.Add(contract.MaxProfileAge).Unix()
	raw, e = contract.SignTeam(profile, key, future)
	if e != nil {
		t.Fatal(e)
	}
	renewed, e := acceptPublishedProfile(st, raw, uid, o, local, future)
	if e != nil {
		t.Fatal(e)
	}
	if renewed.TeamRevision != 2 || renewed.Preferences != local.Preferences {
		t.Fatal("automatic refresh lost mode")
	}
	profile.Revision = 3
	profile.LAN = []string{"192.168.50.0/24", "192.168.1.0/24"}
	raw, e = contract.SignTeam(profile, key, future)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = acceptPublishedProfile(st, raw, uid, o, renewed, future); e == nil {
		t.Fatal("automatic refresh expanded scope")
	}
}

func TestTeamJoinRequiresSelectedPeerAndRole(t *testing.T) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	profile := contract.TeamProfile{Schema: 1, BaseID: demoBase, Name: "Shared", Role: contract.SharedExit, Revision: 1, Issued: now.Unix() - 1, Expires: now.Add(time.Hour).Unix(), ExitID: "nExampleGateway", ExitIPv4: "100.101.102.1", RuleEndpoint: teamEndpoint, ProfileEndpoint: "http://100.101.102.1:18443/v1/profile", LAN: []string{}}
	raw, e := contract.SignTeam(profile, key, now)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := contract.EncodeTeamDelivery(pub, raw, demoBase, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = verifyJoinDelivery(wire, contract.SharedExit, profile.ExitID, profile.ExitIPv4, 18443, profile.ProfileEndpoint, now); e != nil {
		t.Fatal(e)
	}
	if _, _, e = verifyJoinDelivery(wire, contract.TeamMember, profile.ExitID, profile.ExitIPv4, 18443, profile.ProfileEndpoint, now); e == nil {
		t.Fatal("shared promoted to team")
	}
	if _, _, e = verifyJoinDelivery(wire, contract.SharedExit, "nOtherGateway", profile.ExitIPv4, 18443, profile.ProfileEndpoint, now); e == nil {
		t.Fatal("other gateway accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, e = contract.DecodeTeamDelivery(wire, other, demoBase, now); e == nil {
		t.Fatal("existing pinned publisher replaced")
	}
}
