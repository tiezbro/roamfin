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
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/deploy"
	"github.com/tiezbro/roamfin/internal/gateway"
	"github.com/tiezbro/roamfin/internal/identity"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

const cliProtocol = 1

type localUser = identity.User
type identityProbe func() (localUser, identity.Observation, error)

type inspector struct {
	Protocol           int      `json:"protocol"`
	UID                int      `json:"uid,omitempty"`
	Identity           string   `json:"identity"`
	DeviceID           string   `json:"deviceId,omitempty"`
	TailnetBinding     string   `json:"tailnetBinding,omitempty"`
	IPv4               string   `json:"ipv4,omitempty"`
	LocalFingerprint   string   `json:"localFingerprint,omitempty"`
	ProfileStatus      string   `json:"profileStatus,omitempty"`
	ProfileName        string   `json:"profileName,omitempty"`
	ProfileMode        string   `json:"profileMode,omitempty"`
	ProfileRole        string   `json:"profileRole,omitempty"`
	ProfileRevision    uint64   `json:"profileRevision,omitempty"`
	ProfileFallback    bool     `json:"profileFallback"`
	RuntimeState       string   `json:"runtimeState,omitempty"`
	AgentState         string   `json:"agentState,omitempty"`
	AgentBuild         string   `json:"agentBuild,omitempty"`
	ExitID             string   `json:"profileExitId,omitempty"`
	ExitIP             string   `json:"profileExitIPv4,omitempty"`
	LAN                []string `json:"profileLan,omitempty"`
	Location           string   `json:"profileLocation,omitempty"`
	RuleRevision       uint64   `json:"ruleRevision,omitempty"`
	RuleCount          int      `json:"ruleCount,omitempty"`
	RuleExpires        int64    `json:"ruleExpires,omitempty"`
	RuleSample         string   `json:"ruleSample,omitempty"`
	Enrollment         string   `json:"enrollmentStatus,omitempty"`
	AllowPreservedExit bool     `json:"allowPreservedExit,omitempty"`
	EnrollmentExpires  int64    `json:"enrollmentExpires,omitempty"`
	WorkerObserved     int64    `json:"workerObservedAt,omitempty"`
	AgentObserved      int64    `json:"agentObservedAt,omitempty"`
	ObservedGateway    string   `json:"profileObservedGateway,omitempty"`
	ObservedMAC        string   `json:"profileObservedMac,omitempty"`
	ObservedInterface  string   `json:"observedInterface,omitempty"`
	ObservedSource     string   `json:"observedSource,omitempty"`
	Generation         uint64   `json:"networkGeneration,omitempty"`
	RoutesCleared      bool     `json:"routesCleared,omitempty"`
	RulesApplied       bool     `json:"rulesApplied,omitempty"`
	Owned              bool     `json:"ownedExit,omitempty"`
	Scoped             bool     `json:"networkPolicy,omitempty"`
	Router             string   `json:"trustedRouter,omitempty"`
	RouterLAN          string   `json:"routerLan,omitempty"`
	RouterAlias        string   `json:"routerAlias,omitempty"`
	ExitAlias          string   `json:"exitAlias,omitempty"`

	Coverage       *rt.RouteCoverage `json:"routeCoverage,omitempty"`
	DirectPrefixes []string          `json:"directPrefixes,omitempty"`
}

func (v *inspector) inspectCoverage(worker rt.WorkerStatus, digest string) {
	v.RuntimeState = worker.State
	if worker.State != "route-active" && worker.State != "route-partial" {
		return
	}
	if worker.RoutesCleared || digest == "" || worker.ActiveDigest != digest || worker.ActiveRevision != v.RuleRevision ||
		worker.Coverage == nil || !worker.Coverage.Valid(v.RuleCount) {
		v.RuntimeState = "route-unconfirmed"
		return
	}
	v.Coverage = worker.Coverage
	if worker.Coverage.Conflicts > 0 {
		v.RuntimeState = "route-partial"
	}
	v.RulesApplied = v.RuntimeState == "route-active"
}

func fingerprint(u localUser, o identity.Observation) string {
	raw, _ := json.Marshal([]string{strconv.Itoa(u.UID), o.DeviceID, o.TailnetID})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func localStatus() (localUser, identity.Observation, error) { return identity.ObserveLocal() }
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
	Protocol       int                      `json:"protocol"`
	Kind           string                   `json:"kind"`
	Status         string                   `json:"status"`
	BaseID         string                   `json:"baseId"`
	Revision       uint64                   `json:"revision"`
	Expires        int64                    `json:"expires"`
	Role           contract.Role            `json:"role,omitempty"`
	Name           string                   `json:"name,omitempty"`
	ExitID         string                   `json:"exitId,omitempty"`
	ExitIPv4       string                   `json:"exitIPv4,omitempty"`
	RuleEndpoint   string                   `json:"ruleEndpoint,omitempty"`
	LAN            []string                 `json:"lan,omitempty"`
	Samples        []contract.NetworkSample `json:"samples,omitempty"`
	DocumentDigest string                   `json:"documentDigest"`
}

type modeObservations struct {
	worker   func(time.Time) (rt.WorkerStatus, error)
	physical func() (physicalObservation, error)
}

func (observations modeObservations) run(args []string, out io.Writer, probe identityProbe, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: roamfinctl inspect | plan | verify | join | sync-rules | version")
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return errors.New("unexpected version arguments")
		}
		return json.NewEncoder(out).Encode(map[string]int{"protocol": cliProtocol})
	case "inspect":
		includeRules := len(args) == 2 && args[1] == "--include-rules"
		if len(args) != 1 && !includeRules {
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
			v.ProfileStatus = "unbound"
			if u.Home != "" {
				store, e := config.UserStore(u.Home, uint32(u.UID), false)
				if e == nil {
					p, e := store.Load(uint32(u.UID), o, now)
					if e == nil {
						v.ProfileStatus = "profile-saved"
						v.ProfileName = p.Base.Name
						v.ProfileMode = p.Preferences.Mode
						v.ProfileRole = string(p.Binding.Role)
						if p.Binding.Role == contract.Administrator {
							v.RouterAlias = p.Binding.SSHRouter
							v.ExitAlias = p.Binding.SSHExit
						}
						v.ProfileRevision = p.Preferences.Revision
						v.Scoped = p.Preferences.NetworkPolicy
						var digest string
						v.ExitID = p.Base.ExitID
						v.ExitIP = p.Base.ExitIPv4
						v.LAN = p.Base.LAN
						v.Location = "waiting"
						v.Enrollment, v.EnrollmentExpires = ruleservice.LocalEnrollmentStatus(store.Dir, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
						cache := contract.Cache{Dir: store.Dir, BaseID: p.Base.ID, Publisher: ed25519.PublicKey(p.Binding.PublisherKey)}
						if rule, e := cache.Current(now); e == nil {
							if effective, e := rule.EffectiveDirect(); e == nil && len(effective) > 0 {
								v.RuleRevision = rule.Revision
								digest = rule.Digest
								v.RuleCount = len(effective)
								if includeRules {
									v.DirectPrefixes = effective
								}
								v.RuleExpires = rule.Expires
								if first, e := netip.ParsePrefix(effective[0]); e == nil {
									v.RuleSample = first.Addr().String()
								}
							}
						}
						v.RuntimeState = "not-activated"
						if fp, e := rt.ProfileFingerprint(p.Base, p.Binding); e == nil {
							if worker, e := observations.worker(now); e == nil && worker.BindingFingerprint == fp {
								v.inspectCoverage(worker, digest)
								v.RoutesCleared = worker.RoutesCleared
								if worker.ModePolicy {
									v.Generation = worker.Generation
								}
								v.AllowPreservedExit = worker.AllowPreservedExit
								v.WorkerObserved = worker.ObservedAt.Unix()
								if agent, e := store.AgentStatus(uint32(u.UID), fp, now); e == nil && agent.Build == worker.Build {
									v.AgentState = agent.State
									v.ObservedInterface = agent.PhysicalInterface
									v.ObservedSource = agent.PhysicalSource
									v.Owned = agent.Owned
									v.AgentObserved = agent.ObservedAt.Unix()
									v.AgentBuild = agent.Build
									if agent.Revision != v.ProfileRevision || agent.Generation != 0 && (agent.Epoch != worker.Epoch || agent.Generation != worker.Generation) {
										v.AgentState = "awaiting current observation"
									} else if agent.Location == "base" || agent.Location == "away" || agent.Location == "conflict" {
										v.Router, v.RouterLAN = trustedRouter(p, agent)
										v.Location = agent.Location
										v.ObservedGateway = agent.PhysicalGateway
										v.ObservedMAC = agent.PhysicalMAC
									}
								}
							}
						}
					} else if !os.IsNotExist(e) {
						v.ProfileStatus = "identity-or-profile-invalid"
					}
				} else if !os.IsNotExist(e) {
					v.ProfileStatus = "identity-or-profile-invalid"
				}
			}
		}
		return json.NewEncoder(out).Encode(v)
	case "gateway-share", "gateway-grant", "gateway-revoke":
		return remoteAdminCommand(args[0], args[1:], out, probe, now)
	case "gateway-prepare", "gateway-apply", "gateway-status", "gateway-account", "inspect-gateway":
		if !canConfigureGateway(probe, now) {
			return errors.New("gateway setup requires an unbound login or verified administrator")
		}
		if args[0] == "inspect-gateway" {
			return inspectGateway(args[1:], out, gateway.Probe)
		}
		return remoteCommand(args[0], args[1:], out, now)
	case "management-aliases":
		return managementAliases(args[1:], out, probe, now)
	case "gateway-path":
		if len(args) != 1 {
			return errors.New("unexpected gateway path arguments")
		}
		return gatewayPath(out, probe, gateway.Probe, now)
	case "gateway-inventory":
		if len(args) != 1 {
			return errors.New("unexpected inventory arguments")
		}
		return gatewayInventory(out, probe, gateway.Probe, now)
	case "migration-preview":
		flags := flag.NewFlagSet("migration-preview", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("file", "", "old settings file")
		if e := flags.Parse(args[1:]); e != nil || flags.NArg() != 0 || *path == "" {
			return errors.New("legacy settings file required")
		}
		raw, e := safeRead(*path)
		if e != nil {
			return e
		}
		preview, e := config.PreviewLegacy(raw)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(preview)
	case "detach-ownership":
		if len(args) != 1 {
			return errors.New("unexpected ownership arguments")
		}
		return detachOwnership(out, probe)
	case "deactivate-agent":
		if len(args) == 1 {
			return deactivateAgent(out, probe, now, false)
		}
		if len(args) == 2 && args[1] == "--preserve-exit" {
			return deactivateAgent(out, probe, now, true)
		}
		return errors.New("unexpected deactivate-agent arguments")
	case "activate-agent":
		if len(args) != 1 {
			return errors.New("unexpected activate-agent arguments")
		}
		return activateAgent(out, probe, now)
	case "prepare-uninstall":
		return prepareUninstall(args[1:], out, probe, now, false)
	case "prepare-rollback":
		return prepareUninstall(args[1:], out, probe, now, true)
	case "rollback-list":
		if len(args) != 1 {
			return errors.New("unexpected rollback-list arguments")
		}
		return listRollbackCandidates(out)
	case "prepare-install":
		return prepareInstall(args[1:], out, probe, now, "clean-install")
	case "prepare-upgrade":
		return prepareInstall(args[1:], out, probe, now, "upgrade-generic")
	case "prepare-migration":
		return prepareInstall(args[1:], out, probe, now, "migrate-site")
	case "init-admin", "mode", "trust-sample":
		return observations.profileCommand(args[0], args[1:], out, probe, now)
	case "new-id":
		if len(args) != 1 {
			return errors.New("unexpected new-id arguments")
		}
		id, e := contract.NewID()
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"baseId": id})
	case "request-enrollment", "import-enrollment":
		return enrollmentCommand(args[0], args[1:], out, probe, now)
	case "check-rules":
		if len(args) != 1 {
			return errors.New("unexpected check-rules arguments")
		}
		u, o, e := probe()
		if e != nil {
			return errors.New("local identity unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		result, e := ruleservice.ProbeLocalProfile(ctx, u, o, now)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(result)
	case "sync-rules":
		if len(args) != 1 {
			return errors.New("unexpected sync-rules arguments")
		}
		u, o, e := probe()
		if e != nil {
			return errors.New("local identity unavailable")
		}
		result, e := ruleservice.SyncLocalProfile(context.Background(), u, o, now)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(result)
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
	case "verify", "join":
		flags := flag.NewFlagSet("verify", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		kind := flags.String("kind", "", "team or rules")
		file := flags.String("file", "", "signed document")
		publisher := flags.String("publisher", "", "independently pinned public key (hex)")
		base := flags.String("base", "", "expected Base Network ID")
		after := flags.Uint64("after", 0, "last accepted revision")
		digest := flags.String("digest", "", "exact verified document SHA-256 (required for join)")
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
		sum := sha256.Sum256(raw)
		documentDigest := hex.EncodeToString(sum[:])
		if args[0] == "join" && (*kind != "team" || *digest != documentDigest) {
			return errors.New("join requires the exact previously verified team document digest")
		}
		result := verification{Protocol: cliProtocol, Kind: *kind, Status: "signature-verified", BaseID: *base, DocumentDigest: documentDigest}
		switch *kind {
		case "team":
			p, e := contract.VerifyTeam(raw, ed25519.PublicKey(pub), *base, *after, now)
			if e != nil {
				return e
			}
			result.Revision, result.Expires, result.Role = p.Revision, p.Expires, p.Role
			result.Name, result.ExitID, result.ExitIPv4, result.RuleEndpoint, result.LAN = p.Name, p.ExitID, p.ExitIPv4, p.RuleEndpoint, p.LAN
			result.Samples = p.Samples
			if args[0] == "join" {
				u, o, e := probe()
				if e != nil || !o.Online || u.UID != os.Getuid() || u.UID < 501 {
					return errors.New("local identity not observed")
				}
				if _, e := config.Join(raw, ed25519.PublicKey(pub), *base, uint32(u.UID), o, nil, now); e != nil {
					return e
				}
				store, e := config.UserStore(u.Home, uint32(u.UID), true)
				if e != nil {
					return e
				}
				if _, e = store.AcceptTeam(raw, ed25519.PublicKey(pub), *base, uint32(u.UID), o, now); e != nil {
					return e
				}
				result.Status = "profile-saved-not-authorized"
			}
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
	if e := (modeObservations{rt.ReadSystemStatus, observePhysical}).run(os.Args[1:], os.Stdout, localStatus, time.Now()); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// Only registered physical routers can be measured. Never synthesize
// a host from a LAN prefix or substitute a Tailscale exit address.
func trustedRouter(p config.Profile, a config.AgentStatus) (string, string) {
	if p.Binding.Role == contract.SharedExit || (a.Location != "base" && a.Location != "away") {
		return "", ""
	}
	router, lan := "", ""
	for _, sample := range p.Base.Samples {
		if a.Location == "base" && (sample.Gateway != a.PhysicalGateway || sample.MAC != a.PhysicalMAC) {
			continue
		}
		ip, err := netip.ParseAddr(sample.Gateway)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			continue
		}
		for _, cidr := range p.Base.LAN {
			prefix, e := netip.ParsePrefix(cidr)
			if e != nil || !prefix.Contains(ip) || ip == prefix.Addr() || !prefix.Contains(ip.Next()) {
				continue
			}
			if router != "" && (router != sample.Gateway || lan != cidr) {
				return "", ""
			}
			router, lan = sample.Gateway, cidr
		}
	}
	return router, lan
}
