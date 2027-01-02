package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/gatewayservice"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func readServiceConfig() (gatewayservice.Config, error) {
	f, e := os.OpenFile(gatewayservice.ConfigPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return gatewayservice.Config{}, errors.New("gateway configuration unavailable")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > 16384 {
		return gatewayservice.Config{}, errors.New("unsafe gateway configuration")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil {
		return gatewayservice.Config{}, e
	}
	return gatewayservice.Decode(raw)
}
func configuredService(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("service", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	component := f.String("component", "", "capture, watch or serve")
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid service configuration")
	}
	cfg, e := readServiceConfig()
	if e != nil {
		return e
	}
	if *component == "capture" {
		if cfg.Source != "openclash" || os.Geteuid() != 0 || os.Getuid() != 0 {
			return errors.New("capture requires privileged OpenClash instance")
		}
		if e = ensureCaptureDir(); e != nil {
			return e
		}
		return captureLoop(ctx, cfg.CaptureArgs(), out, readOpenClashTable)
	}
	account, e := user.Lookup(gatewayservice.ServiceUser)
	if e != nil {
		return errors.New("dedicated service account missing")
	}
	uid, e := strconv.Atoi(account.Uid)
	if e != nil || uid <= 0 || uid != os.Getuid() || uid != os.Geteuid() {
		return errors.New("publisher must use dedicated non-root service account")
	}
	switch *component {
	case "watch":
		return watchCommand(ctx, cfg.WatchArgs(), out)
	case "health":
		var v ruleservice.Health
		var e error
		if cfg.TeamTransport() {
			v, e = ruleservice.ProbeTeamPublished(ctx, gatewayservice.StateDir, cfg.Base, cfg.Endpoint, time.Now())
		} else {
			v, e = ruleservice.ProbePublished(ctx, gatewayservice.StateDir, cfg.Base, cfg.Endpoint, time.Now())
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(v)
	case "serve":
		bind, e := cfg.Bind()
		if e != nil {
			return e
		}
		pub, e := ruleservice.PublisherPublicKey(gatewayservice.StateDir)
		if e != nil {
			return e
		}
		poll := publisherPoll(time.Duration(cfg.TTLSeconds)*time.Second, time.Duration(cfg.IntervalSeconds)*time.Second)
		if cfg.TeamTransport() {
			return serveTeam(ctx, gatewayservice.StateDir, cfg.Endpoint, cfg.ProfileEndpoint, cfg.Base, pub, poll)
		}
		return serve(ctx, gatewayservice.StateDir, bind, cfg.Base, pub, poll)
	default:
		return errors.New("unsupported service component")
	}
}

func ensureCaptureDir() error {
	g, e := user.LookupGroup(gatewayservice.ServiceUser)
	if e != nil {
		return errors.New("capture service group missing")
	}
	gid, e := strconv.Atoi(g.Gid)
	if e != nil || gid <= 0 {
		return errors.New("invalid capture group")
	}
	dir := gatewayservice.CaptureDir
	if e = os.Mkdir(dir, 0750); e == nil {
		if e = os.Chown(dir, 0, gid); e != nil {
			return e
		}
		if e = os.Chmod(dir, 0750); e != nil {
			return e
		}
	} else if !os.IsExist(e) {
		return e
	}
	f, st, e := captureDirectory(dir, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	if st.Gid != uint32(gid) {
		return errors.New("capture group mismatch")
	}
	return nil
}
