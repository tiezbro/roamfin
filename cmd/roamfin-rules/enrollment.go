package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func enrollmentCommand(command string, args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	state := f.String("state", "", "private publisher state")
	endpoint := f.String("endpoint", "", "signed rule endpoint")
	base := f.String("base", "", "base network")
	role := f.String("role", "", "device role")
	csr := f.String("csr", "", "device CSR file")
	device := f.String("device-key", "", "device public key fingerprint")
	ttl := f.Duration("ttl", 24*time.Hour, "certificate lifetime")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *state == "" {
		return errors.New("invalid enrollment arguments")
	}
	switch command {
	case "init-tls":
		if *endpoint == "" || *base != "" || *role != "" || *csr != "" || *device != "" {
			return errors.New("init-tls requires state and endpoint")
		}
		if e := ruleservice.InitTLSAuthority(*state, *endpoint, now); e != nil {
			return e
		}
	case "grant":
		if *endpoint == "" || *base == "" || *csr == "" || *device != "" {
			return errors.New("grant requires state, base, endpoint, role and CSR")
		}
		if contract.Role(*role) != contract.Administrator && contract.Role(*role) != contract.TeamMember && contract.Role(*role) != contract.SharedExit {
			return errors.New("invalid device role")
		}
		raw, e := sourceFile(*csr)
		if e != nil {
			return e
		}
		wire, e := ruleservice.IssueEnrollment(*state, *base, *endpoint, contract.Role(*role), raw, now, *ttl)
		if e != nil {
			return e
		}
		_, e = out.Write(wire)
		return e
	case "revoke":
		if *device == "" || *base == "" || *endpoint != "" || *role != "" || *csr != "" {
			return errors.New("revoke requires state, base and device-key")
		}
		if e := ruleservice.RevokeDevice(*state, *device, *base); e != nil {
			return e
		}
	default:
		return errors.New("unknown enrollment command")
	}
	return json.NewEncoder(out).Encode(map[string]any{"protocol": 1, "status": command + "-complete"})
}
