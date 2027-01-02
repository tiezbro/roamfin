package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func (observations modeObservations) profileCommand(command string, args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	baseFile := f.String("file", "", "canonical Base Network JSON")
	publisher := f.String("publisher", "", "publisher public key")
	baseID := f.String("base", "", "base network ID")
	name := f.String("name", "", "display name")
	exitID := f.String("exit-id", "", "exit identity")
	exitIP := f.String("exit-ip", "", "exit IPv4")
	endpoint := f.String("endpoint", "", "rule endpoint")
	profileEndpoint := f.String("profile-endpoint", "", "team-only profile endpoint")
	engine := f.String("engine", "openclash", "rule engine")
	lan := f.String("lan", "", "authorized LAN prefixes")
	router := f.String("ssh-router", "", "trusted local SSH alias")
	exit := f.String("ssh-exit", "", "separate trusted SSH alias")
	mode := f.String("mode", "", "auto, direct, split or full")
	fallback := f.Bool("fallback", false, "deprecated, must be false")
	resume := f.Bool("resume", false, "resume management with no selected exit")
	takeover := f.String("takeover", "", "confirm the displayed manual Base exit")
	cancel := f.String("cancel-takeover", "", "withdraw pending confirmation")
	revision := f.Uint64("expected-revision", 0, "displayed preference revision")
	gateway := f.String("gateway", "", "explicitly trusted physical gateway")
	mac := f.String("mac", "", "explicitly trusted gateway MAC")
	var req identityRequest
	var oldRouter, oldExit, alias, separate string
	if command != "mode" {
		f.StringVar(&req.probeRouter, "probe-router", "", "review a private router for measurement only")
		f.BoolVar(&req.preview, "preview", false, "review LAN identity before saving")
		f.StringVar(&req.confirm, "confirm", "", "exact identity preview token")
		f.BoolVar(&req.acceptInterface, "accept-interface", false, "confirm the displayed LAN interfaces are client gateways")
		if command == "trust-sample" || command == "refresh-identity" {
			f.BoolVar(&req.replace, "replace-entrances", false, "review a complete replacement of registered entrances")
		}
		if command == "management-aliases" {
			f.StringVar(&oldRouter, "old-router", "", "previous router alias")
			f.StringVar(&oldExit, "old-exit", "", "previous exit alias")
			f.StringVar(&alias, "router", "", "router alias")
			f.StringVar(&separate, "exit", "", "exit alias")
		}
		if command == "init-admin" || command == "refresh-identity" {
			f.StringVar(&req.proposal, "proposal", "", "reviewed direct gateway proposal")
			f.StringVar(&req.digest, "digest", "", "reviewed deployment proposal digest")
			f.StringVar(&req.keyPath, "identity", "", "optional local SSH identity path")
		}
		if command == "init-admin" {
			f.StringVar(&req.pin, "router-pin", "", "independent SSH host SHA-256")
		}
	}
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return errors.New("invalid profile operation")
	}
	req.gateway, req.mac = *gateway, *mac
	started := time.Now().UTC()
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
			b, e = contract.DecodeBase(raw)
			if e != nil || b.Identity != nil || len(b.Samples) != 0 {
				return errors.New("base template must omit unverified identity and entrances")
			}
		} else {
			ranges := []string{}
			if *lan != "" {
				ranges = strings.Split(*lan, ",")
			}
			b = contract.BaseNetwork{Schema: contract.Schema, ID: *baseID, Name: *name, ExitID: *exitID, ExitIPv4: *exitIP, RuleEndpoint: *endpoint, ProfileEndpoint: *profileEndpoint, Engine: *engine, LAN: ranges, Samples: []contract.NetworkSample{}}
		}

		pub, e := hex.DecodeString(*publisher)
		if e != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("publisher key not pinned")
		}
		result = config.Profile{Schema: config.Schema, Base: b, Binding: contract.LocalBinding{Schema: contract.Schema, BaseID: b.ID, UID: uint32(u.UID), DeviceID: o.DeviceID, TailnetID: o.BindingID(b.UsesTeamTransport()), Role: contract.Administrator, SSHRouter: *router, SSHExit: *exit, PublisherKey: pub}, Preferences: config.Preferences{Mode: "auto", NetworkPolicy: true, Revision: 1}}
		if e = result.Validate(uint32(u.UID), o, now); e != nil {
			return e
		}
		return observations.reviewIdentity(command, req, result, config.Profile{}, u, o, now, out, probe)
	case "refresh-identity", "trust-sample", "management-aliases":
		st, err := config.UserStore(u.Home, uint32(u.UID), false)
		if err != nil {
			return err
		}
		prior, err := st.Load(uint32(u.UID), o, now)
		if err != nil || prior.Binding.Role != contract.Administrator {
			return errors.New("verified administrator required")
		}
		next := prior
		if *lan != "" {
			if command != "refresh-identity" && command != "trust-sample" {
				return errors.New("existing LAN scope cannot be replaced")
			}
			next.Base.LAN = append(slices.Clone(prior.Base.LAN), strings.Split(*lan, ",")...)
		}
		if command == "management-aliases" {
			if prior.Binding.SSHRouter != oldRouter || prior.Binding.SSHExit != oldExit {
				return errors.New("management alias changed")
			}
			next.Binding.SSHRouter = alias
			next.Binding.SSHExit = separate
		}
		return observations.reviewIdentity(command, req, next, prior, u, o, now, out, probe)
	case "mode":
		store, e := config.UserStore(u.Home, uint32(u.UID), false)
		if e != nil {
			return e
		}
		if *fallback {
			return errors.New("automatic fallback is disabled")
		}
		uid := uint32(u.UID)
		p, e := store.Load(uid, o, now)
		if e != nil || p.Preferences.Revision != *revision {
			return errors.New("profile changed")
		}
		if *takeover != "" || *cancel != "" {
			if *mode != "auto" || *resume || *takeover != "" && *cancel != "" || *mac != "" || *gateway != "" {
				return errors.New("invalid takeover request")
			}
			if *cancel != "" {
				result, e = store.CancelTakeover(uid, o, *revision, *cancel, now)
			} else {
				if observations.session == nil {
					return errors.New("selection unavailable")
				}
				session, err := observations.session(u, p.Base.ExitID, p.Base.ExitIPv4)
				if err != nil || session.Observation != o || session.SelectedID != p.Base.ExitID || !session.TargetConfirmed || !session.TargetOffered || !session.TargetOnline {
					return errors.New("selected exit changed")
				}
				fp, err := rt.ProfileFingerprint(p.Base, p.Binding)
				if err != nil {
					return err
				}
				worker, err := observations.worker(now.Add(time.Now().UTC().Sub(started)))
				elapsed := time.Now().UTC().Sub(started)
				at := now.Add(elapsed)
				if err != nil || worker.BindingFingerprint != fp || elapsed < 0 || elapsed > rt.EvidenceLifetime {
					return errors.New("worker authority changed")
				}
				a, err := store.AgentStatus(uid, fp, at)
				if err != nil || !takeoverReady(a, worker, *revision, at) || a.TakeoverOffer != *takeover {
					return errors.New("takeover offer expired")
				}
				result, e = store.ConfirmTakeover(uid, o, *revision, *takeover, worker.Epoch, at)
			}
			if e != nil {
				return e
			}
			break
		}
		if *resume {
			if observations.session == nil {
				return errors.New("selection unavailable")
			}
			session, err := observations.session(u, p.Base.ExitID, p.Base.ExitIPv4)
			if err != nil || session.Observation != o || session.SelectedID != "" {
				return errors.New("resume requires an empty exit selection")
			}
		}
		network := ""
		if *mode == "direct" {
			fp, err := rt.ProfileFingerprint(p.Base, p.Binding)
			if err != nil {
				return err
			}
			a, err := store.AgentStatus(uid, fp, now)
			if err != nil || a.Revision != *revision || a.PhysicalGateway != *gateway || a.PhysicalMAC != *mac || now.Sub(a.ObservedAt) > rt.EvidenceLifetime {
				return errors.New("missing stable physical samples")
			}
			worker, err := observations.worker(now)
			if err != nil || !worker.ModePolicy || worker.BindingFingerprint != fp || worker.Build != a.Build || worker.Epoch != a.Epoch || worker.Generation != a.Generation || now.Sub(worker.ObservedAt) > rt.EvidenceLifetime || worker.ObservedAt.After(now) {
				return errors.New("network evidence changed")
			}
			live, err := observations.physical()
			if err != nil || live.Gateway != *gateway || live.MAC != *mac ||
				live.Interface != a.PhysicalInterface || live.Source != a.PhysicalSource ||
				a.PhysicalPrefix == "" || live.Prefix != a.PhysicalPrefix {
				return errors.New("physical network changed")
			}
			at := now.Add(time.Now().UTC().Sub(started))
			link := rt.LinkEvidence{Gateway: live.Gateway, Interface: live.Interface, Source: live.Source, MAC: live.MAC, Prefix: live.Prefix, Generation: a.Generation, ObservedAt: a.ObservedAt, Stable: true}
			if string(rt.ResolveLocation(p.Base, p.Binding.Role, link, at).Location) != a.Location {
				return errors.New("physical network no longer matches reported location")
			}
			switch a.Location {
			case "base":
				*mode = "auto"
			case "away", "conflict":
				network = rt.NetworkKey(live.Prefix, live.MAC)
			default:
				return errors.New("unknown physical network")
			}
		}
		result, e = store.ChooseMode(uid, o, *mode, network, *resume, *revision, now)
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

func takeoverReady(a config.AgentStatus, w rt.WorkerStatus, revision uint64, now time.Time) bool {
	return w.Protocol == rt.Protocol && w.ModePolicy && w.Epoch > 0 && w.Generation > 0 && w.Build != "" && w.Ready(now) &&
		w.BindingFingerprint == a.BindingFingerprint && a.State == string(rt.RespectManual) && !a.Owned &&
		a.Build == w.Build && a.Revision == revision && a.Epoch == w.Epoch && a.Generation == w.Generation &&
		!now.Before(a.ObservedAt) && now.Sub(a.ObservedAt) <= rt.EvidenceLifetime
}
