package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func teamCommand(args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet("make-team", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	file := f.String("output", "", "new local .roamfin file")
	base := f.String("base", "", "Base Network ID")
	baseFile := f.String("base-file", "", "exported canonical Base Network")
	digest := f.String("digest", "", "reviewed Base Network SHA-256")
	name := f.String("name", "", "display name")
	role := f.String("role", "", "team-member or shared-exit")
	exit := f.String("exit-id", "", "exit node identity")
	ip := f.String("exit-ip", "", "exit Tailnet IPv4")
	endpoint := f.String("endpoint", "", "rule service endpoint")
	lan := f.String("lan", "", "comma-separated private prefixes (team member only)")
	ttl := f.Int("ttl-hours", 168, "profile lifetime")
	gateway := f.String("gateway", "", "optional signed team network entrance")
	mac := f.String("mac", "", "optional signed team gateway MAC")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || !strings.HasSuffix(*file, ".roamfin") || *ttl < 1 || *ttl > 168 {
		return errors.New("invalid share options")
	}
	var p contract.TeamProfile
	if *baseFile != "" || *digest != "" {
		if *baseFile == "" || len(*digest) != 64 || *name != "" || *exit != "" || *ip != "" || *endpoint != "" || *lan != "" || *gateway != "" || *mac != "" {
			return errors.New("use a reviewed Base export and digest without inline overrides")
		}
		raw, err := sourceFile(*baseFile)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		b, err := contract.DecodeBase(raw)
		if err != nil || b.ID != *base || hex.EncodeToString(sum[:]) != *digest {
			return errors.New("Base export invalid or changed since review")
		}
		p, err = b.TeamTemplate(contract.Role(*role))
		if err != nil {
			return err
		}
	} else {
		// Preserve the legacy command and its signed wire format.
		ranges := []string{}
		if *lan != "" {
			ranges = strings.Split(*lan, ",")
		}
		p = contract.TeamProfile{Schema: 1, BaseID: *base, Name: *name, Role: contract.Role(*role), ExitID: *exit, ExitIPv4: *ip, RuleEndpoint: *endpoint, LAN: ranges}
		if *gateway != "" || *mac != "" {
			p.Samples = []contract.NetworkSample{{Gateway: *gateway, MAC: *mac}}
		}
	}
	if p.Role == contract.TeamMember && len(p.Samples) == 0 {
		return errors.New("team profile requires a confirmed LAN entrance")
	}
	p.Issued = now.Unix()
	p.Expires = now.Add(time.Duration(*ttl) * time.Hour).Unix()
	// Exclusive destination prevents overwriting any existing user file.
	dest, e := os.OpenFile(*file, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return errors.New("share destination exists or unavailable")
	}
	success := false
	defer func() {
		dest.Close()
		if !success {
			_ = os.Remove(*file)
		}
	}()
	wire, e := ruleservice.SignTeamDocument(*dir, p, now)
	if e != nil {
		return e
	}
	if _, e = dest.Write(wire); e != nil {
		return e
	}
	if e = dest.Sync(); e != nil {
		return e
	}
	if e = dest.Close(); e != nil {
		return e
	}
	success = true
	result := sha256.Sum256(wire)
	return json.NewEncoder(out).Encode(map[string]string{"status": "signed-not-authorized", "documentDigest": hex.EncodeToString(result[:])})
}
