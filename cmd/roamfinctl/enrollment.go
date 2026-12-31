package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func enrollmentCommand(command string, args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	file := f.String("file", "", "signed enrollment file")
	digest := f.String("digest", "", "confirmed document SHA-256")
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid enrollment arguments")
	}
	u, o, e := probe()
	if e != nil || !o.Online || u.UID < 501 {
		return errors.New("local identity unavailable")
	}
	st, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return errors.New("profile not configured")
	}
	p, e := st.Load(uint32(u.UID), o, now)
	if e != nil {
		return errors.New("profile or account not verified")
	}
	if command == "request-enrollment" {
		if *file != "" || *digest != "" {
			return errors.New("unexpected CSR arguments")
		}
		raw, e := ruleservice.CreateDeviceCSR(st.Dir)
		if e != nil {
			return e
		}
		_, e = out.Write(raw)
		return e
	}
	if command != "import-enrollment" || *file == "" || *digest == "" {
		return errors.New("import requires file and confirmed digest")
	}
	raw, e := safeRead(*file)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(raw)
	if *digest != hex.EncodeToString(sum[:]) {
		return errors.New("enrollment file digest changed")
	}
	if e = ruleservice.StoreEnrollment(st.Dir, raw, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]any{"protocol": cliProtocol, "status": "enrollment-saved"})
}
