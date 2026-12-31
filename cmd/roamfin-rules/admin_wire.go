package main

import (
	"encoding/json"
	"errors"
	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	"io"
	"os"
	"os/user"
	"strconv"
	"time"
)

func adminWire(in io.Reader, out io.Writer) error {
	c, e := readServiceConfig()
	if e != nil {
		return e
	}
	account, e := user.Lookup(gs.ServiceUser)
	if e != nil {
		return e
	}
	uid, e := strconv.Atoi(account.Uid)
	if e != nil || uid == 0 || uid != os.Getuid() || uid != os.Geteuid() {
		return errors.New("administrator wire requires dedicated publisher account")
	}
	raw, e := io.ReadAll(io.LimitReader(in, 128*1024+1))
	if e != nil {
		return e
	}
	now := time.Now()
	r, e := gs.DecodeAdmin(raw, c, now)
	if e != nil {
		return e
	}
	switch r.Action {
	case "team":
		p := *r.Team
		p.Issued = now.Unix()
		p.Expires = now.Add(time.Duration(r.TTLSeconds) * time.Second).Unix()
		signed, e := ruleservice.SignTeamDocument(gs.StateDir, p, now)
		if e != nil {
			return e
		}
		_, e = out.Write(signed)
		return e
	case "grant":
		signed, e := ruleservice.IssueEnrollment(gs.StateDir, c.Base, c.Endpoint, r.Role, r.CSR, now, time.Duration(r.TTLSeconds)*time.Second)
		if e != nil {
			return e
		}
		_, e = out.Write(signed)
		return e
	case "revoke":
		if e = ruleservice.RevokeDevice(gs.StateDir, r.DeviceKey, c.Base); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "revoked", "deviceKey": r.DeviceKey})
	}
	return errors.New("unsupported administrator action")
}
