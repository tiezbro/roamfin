// roamfinctl currently provides read-only inspection and signed-file
// verification. Deployment commands are deliberately not exposed until
// their journal, authorization and rollback paths are implemented.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/deploy"
	"github.com/tiezbro/roamfin/internal/identity"
)

const cliProtocol = 1
const tailscaleCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
const maxStatus = 8 << 20

type localUser struct {
	UID  int
	Home string
}
type identityProbe func() (localUser, identity.Observation, error)

type inspector struct {
	Protocol         int    `json:"protocol"`
	UID              int    `json:"uid,omitempty"`
	Identity         string `json:"identity"`
	DeviceID         string `json:"deviceId,omitempty"`
	TailnetBinding   string `json:"tailnetBinding,omitempty"`
	IPv4             string `json:"ipv4,omitempty"`
	LocalFingerprint string `json:"localFingerprint,omitempty"`
}

func fingerprint(u localUser, o identity.Observation) string {
	raw, _ := json.Marshal([]string{strconv.Itoa(u.UID), o.DeviceID, o.TailnetID})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func systemUser() (localUser, error) {
	uid := os.Getuid()
	if uid < 501 || uid != os.Geteuid() {
		return localUser{}, errors.New("requires ordinary login user")
	}
	u, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || u.Uid != strconv.Itoa(uid) || !filepath.IsAbs(u.HomeDir) {
		return localUser{}, errors.New("login identity unavailable")
	}
	return localUser{uid, u.HomeDir}, nil
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxStatus-b.Len() {
		return 0, errors.New("status too large")
	}
	return b.Buffer.Write(p)
}
func localStatus() (localUser, identity.Observation, error) {
	u, e := systemUser()
	if e != nil {
		return u, identity.Observation{}, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tailscaleCLI, "status", "--json")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + u.Home}
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return u, identity.Observation{}, errors.New("Tailscale status unavailable")
	}
	obs, e := identity.ParseStatus(out.Bytes())
	return u, obs, e
}
func safeRead(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("cannot read document")
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > contract.MaxWire {
		return nil, errors.New("invalid document file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, contract.MaxWire+1))
	if e != nil || len(raw) > contract.MaxWire {
		return nil, errors.New("document too large")
	}
	return raw, nil
}

type verification struct {
	Protocol int           `json:"protocol"`
	Kind     string        `json:"kind"`
	Status   string        `json:"status"`
	BaseID   string        `json:"baseId"`
	Revision uint64        `json:"revision"`
	Expires  int64         `json:"expires"`
	Role     contract.Role `json:"role,omitempty"`
}

func run(args []string, out io.Writer, probe identityProbe, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: roamfinctl inspect | plan | verify | version")
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return errors.New("unexpected version arguments")
		}
		return json.NewEncoder(out).Encode(map[string]int{"protocol": cliProtocol})
	case "inspect":
		if len(args) != 1 {
			return errors.New("unexpected inspect arguments")
		}
		u, o, e := probe()
		v := inspector{Protocol: cliProtocol, UID: u.UID, Identity: "unavailable"}
		if e == nil && o.Online {
			v.Identity = "observed"
			v.DeviceID = o.DeviceID
			v.TailnetBinding = o.TailnetID
			v.IPv4 = o.IPv4.String()
			v.LocalFingerprint = fingerprint(u, o)
		}
		return json.NewEncoder(out).Encode(v)
	case "plan":
		flags := flag.NewFlagSet("plan", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		role := flags.String("role", "", "administrator, team-member or shared-exit")
		base := flags.String("base", "", "Base Network ID")
		task := flags.String("task", "", "task ID (generated when omitted)")
		source := flags.String("inventory", "", "locally prepared inventory JSON")
		if e := flags.Parse(args[1:]); e != nil || flags.NArg() != 0 || *base == "" || *source == "" {
			return errors.New("plan requires --role --base --inventory")
		}
		u, observed, e := probe()
		if e != nil || !observed.Online || u.UID < 501 {
			return errors.New("local identity not observed")
		}
		raw, e := safeRead(*source)
		if e != nil {
			return e
		}
		var inv deploy.Inventory
		if json.Unmarshal(raw, &inv) != nil {
			return errors.New("invalid inventory")
		}
		canonical, e := json.Marshal(inv)
		if e != nil || !bytes.Equal(canonical, raw) {
			return errors.New("inventory must be canonical; unknown fields rejected")
		}
		if inv.Local.Scope != deploy.Local || inv.Local.Identity != fingerprint(u, observed) {
			return errors.New("local inventory identity changed")
		}
		if *task == "" {
			*task, e = contract.NewID()
			if e != nil {
				return e
			}
		}
		p, e := deploy.BuildPlan(*task, *base, uint32(u.UID), contract.Role(*role), inv)
		if e != nil {
			return e
		}
		d, e := p.Digest()
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(struct {
			Status string      `json:"status"`
			Plan   deploy.Plan `json:"plan"`
			Digest string      `json:"digest"`
		}{"proposal-only", p, d})
	case "verify":
		flags := flag.NewFlagSet("verify", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		kind := flags.String("kind", "", "team or rules")
		file := flags.String("file", "", "signed document")
		publisher := flags.String("publisher", "", "independently pinned public key (hex)")
		base := flags.String("base", "", "expected Base Network ID")
		after := flags.Uint64("after", 0, "last accepted revision")
		if e := flags.Parse(args[1:]); e != nil || flags.NArg() != 0 || *file == "" || *base == "" {
			return errors.New("verify requires --kind --file --publisher --base and optional --after")
		}
		pub, e := hex.DecodeString(*publisher)
		if e != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("publisher public key not pinned")
		}
		raw, e := safeRead(*file)
		if e != nil {
			return e
		}
		result := verification{Protocol: cliProtocol, Kind: *kind, Status: "signature-verified", BaseID: *base}
		switch *kind {
		case "team":
			p, e := contract.VerifyTeam(raw, ed25519.PublicKey(pub), *base, *after, now)
			if e != nil {
				return e
			}
			result.Revision, result.Expires, result.Role = p.Revision, p.Expires, p.Role
		case "rules":
			s, e := contract.VerifyRules(raw, ed25519.PublicKey(pub), *base, *after, now)
			if e != nil {
				return e
			}
			result.Revision, result.Expires = s.Revision, s.Expires
		default:
			return errors.New("unknown document kind")
		}
		return json.NewEncoder(out).Encode(result)
	default:
		return errors.New("unsupported command")
	}
}
func main() {
	if e := run(os.Args[1:], os.Stdout, localStatus, time.Now()); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
