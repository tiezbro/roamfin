package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
)

func profileCommand(command string, args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	baseFile := f.String("file", "", "canonical Base Network JSON")
	publisher := f.String("publisher", "", "publisher public key")
	baseID := f.String("base", "", "base network ID")
	name := f.String("name", "", "display name")
	exitID := f.String("exit-id", "", "exit identity")
	exitIP := f.String("exit-ip", "", "exit IPv4")
	endpoint := f.String("endpoint", "", "rule endpoint")
	engine := f.String("engine", "openclash", "rule engine")
	lan := f.String("lan", "", "authorized LAN prefixes")
	router := f.String("ssh-router", "", "trusted local SSH alias")
	exit := f.String("ssh-exit", "", "separate trusted SSH alias")
	mode := f.String("mode", "", "auto, direct, split or full")
	fallback := f.Bool("fallback", false, "allow local fallback on exit failure")
	revision := f.Uint64("expected-revision", 0, "displayed preference revision")
	gateway := f.String("gateway", "", "explicitly trusted physical gateway")
	mac := f.String("mac", "", "explicitly trusted gateway MAC")
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid profile operation")
	}
	u, o, e := probe()
	if e != nil || !o.Online || u.UID != os.Getuid() || u.UID < 501 {
		return errors.New("local identity unavailable")
	}
	var result config.Profile
	switch command {
	case "init-admin":
		var b contract.BaseNetwork
		if *baseFile != "" {
			raw, e := safeRead(*baseFile)
			if e != nil {
				return e
			}
			if json.Unmarshal(raw, &b) != nil {
				return errors.New("invalid base profile")
			}
			canonical, e := json.Marshal(b)
			if e != nil || !bytes.Equal(canonical, raw) {
				return errors.New("noncanonical base profile")
			}
		} else {
			ranges := []string{}
			if *lan != "" {
				ranges = strings.Split(*lan, ",")
			}
			b = contract.BaseNetwork{Schema: contract.Schema, ID: *baseID, Name: *name, ExitID: *exitID, ExitIPv4: *exitIP, RuleEndpoint: *endpoint, Engine: *engine, LAN: ranges, Samples: []contract.NetworkSample{}}
			if *gateway != "" || *mac != "" {
				sample, e := observePhysical()
				if e != nil || sample.Gateway != *gateway || sample.MAC != *mac {
					return errors.New("physical network changed or not confirmed")
				}
				b.Samples = []contract.NetworkSample{{Gateway: *gateway, MAC: *mac}}
			}
		}

		pub, e := hex.DecodeString(*publisher)
		if e != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("publisher key not pinned")
		}
		result = config.Profile{Schema: config.Schema, Base: b, Binding: contract.LocalBinding{Schema: contract.Schema, BaseID: b.ID, UID: uint32(u.UID), DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: contract.Administrator, SSHRouter: *router, SSHExit: *exit, PublisherKey: pub}, Preferences: config.Preferences{Mode: "direct", Revision: 1}}
		if e = result.Validate(uint32(u.UID), o, now); e != nil {
			return e
		}
		store, e := config.UserStore(u.Home, uint32(u.UID), true)
		if e != nil {
			return e
		}
		if e = store.CreateAdmin(result, uint32(u.UID), o, now); e != nil {
			return e
		}
	case "mode":
		store, e := config.UserStore(u.Home, uint32(u.UID), false)
		if e != nil {
			return e
		}
		result, e = store.SetPreferences(uint32(u.UID), o, *mode, *fallback, *revision, now)
		if e != nil {
			return e
		}
	case "trust-sample":
		// The user must explicitly review the current observation before
		// recording it. Never learn a gateway automatically during roaming.
		s, e := observePhysical()
		if e != nil || s.Gateway != *gateway || s.MAC != *mac {
			return errors.New("physical network changed or not confirmed")
		}
		store, e := config.UserStore(u.Home, uint32(u.UID), false)
		if e != nil {
			return e
		}
		result, e = store.AddTrustedSample(uint32(u.UID), o, contract.NetworkSample{Gateway: *gateway, MAC: *mac}, now)
		if e != nil {
			return e
		}
	default:
		return errors.New("unknown profile operation")
	}
	return json.NewEncoder(out).Encode(struct {
		Protocol int    `json:"protocol"`
		Status   string `json:"status"`
		BaseID   string `json:"baseId"`
		Mode     string `json:"mode"`
		Revision uint64 `json:"revision"`
	}{1, "profile-saved", result.Base.ID, result.Preferences.Mode, result.Preferences.Revision})
}
