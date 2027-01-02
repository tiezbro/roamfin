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
	"slices"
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
	Protocol           int                   `json:"protocol"`
	UID                int                   `json:"uid,omitempty"`
	Identity           string                `json:"identity"`
	DeviceID           string                `json:"deviceId,omitempty"`
	TailnetBinding     string                `json:"tailnetBinding,omitempty"`
	IPv4               string                `json:"ipv4,omitempty"`
	LocalFingerprint   string                `json:"localFingerprint,omitempty"`
	ProfileStatus      string                `json:"profileStatus,omitempty"`
	ProfileName        string                `json:"profileName,omitempty"`
	ProfileMode        string                `json:"profileMode,omitempty"`
	ProfileRole        string                `json:"profileRole,omitempty"`
	ProfileRevision    uint64                `json:"profileRevision,omitempty"`
	ProfileFallback    bool                  `json:"profileFallback"`
	RuntimeState       string                `json:"runtimeState,omitempty"`
	AgentState         string                `json:"agentState,omitempty"`
	AgentBuild         string                `json:"agentBuild,omitempty"`
	ExitID             string                `json:"profileExitId,omitempty"`
	ExitIP             string                `json:"profileExitIPv4,omitempty"`
	LAN                []string              `json:"profileLan,omitempty"`
	TrustedSampleCount *int                  `json:"trustedSampleCount,omitempty"`
	Location           string                `json:"profileLocation,omitempty"`
	LocationObserved   int64                 `json:"locationObservedAt,omitempty"`
	LocationReason     string                `json:"locationReason,omitempty"`
	ProposedBase       *contract.BaseNetwork `json:"proposedBase,omitempty"`
	IdentityDigest     string                `json:"identityDigest,omitempty"`
	IdentityRevision   uint64                `json:"identityRevision,omitempty"`
	IdentityMissing    []string              `json:"identityMissing,omitempty"`
	ObservedPrefix     string                `json:"observedPrefix,omitempty"`
	RuleCacheKey       string                `json:"ruleCacheKey,omitempty"`
	RuleDigest         string                `json:"ruleDigest,omitempty"`
	RuleIssued         int64                 `json:"ruleIssued,omitempty"`
	WorkerRuleDigest   string                `json:"workerRuleDigest,omitempty"`
	WorkerRuleRevision uint64                `json:"workerRuleRevision,omitempty"`
	WorkerRulesApplied bool                  `json:"workerRulesApplied,omitempty"`
	RuleRevision       uint64                `json:"ruleRevision,omitempty"`
	RuleCount          int                   `json:"ruleCount,omitempty"`
	RuleExpires        int64                 `json:"ruleExpires,omitempty"`
	RuleSample         string                `json:"ruleSample,omitempty"`
	Enrollment         string                `json:"enrollmentStatus,omitempty"`
	AllowPreservedExit bool                  `json:"allowPreservedExit,omitempty"`
	EnrollmentExpires  int64                 `json:"enrollmentExpires,omitempty"`
	WorkerObserved     int64                 `json:"workerObservedAt,omitempty"`
	AgentObserved      int64                 `json:"agentObservedAt,omitempty"`
	ObservedGateway    string                `json:"profileObservedGateway,omitempty"`
	ObservedMAC        string                `json:"profileObservedMac,omitempty"`
	ObservedInterface  string                `json:"observedInterface,omitempty"`
	ObservedSource     string                `json:"observedSource,omitempty"`
	Generation         uint64                `json:"networkGeneration,omitempty"`
	RoutesCleared      bool                  `json:"routesCleared,omitempty"`
	ActiveUntil        int64                 `json:"activeUntil,omitempty"`
	RulesApplied       bool                  `json:"rulesApplied,omitempty"`
	TakeoverOffer      string                `json:"takeoverOffer,omitempty"`
	PendingTakeover    string                `json:"pendingTakeover,omitempty"`
	Owned              bool                  `json:"ownedExit,omitempty"`
	Scoped             bool                  `json:"networkPolicy,omitempty"`
	Router             string                `json:"trustedRouter,omitempty"`
	RouterLAN          string                `json:"routerLan,omitempty"`
	RouterTCPPort      uint16                `json:"routerTCPPort,omitempty"`
	RouterAlias        string                `json:"routerAlias,omitempty"`
	ExitAlias          string                `json:"exitAlias,omitempty"`

	Coverage       *rt.RouteCoverage `json:"routeCoverage,omitempty"`
	DirectPrefixes []string          `json:"directPrefixes,omitempty"`
}

func (v *inspector) inspectCoverage(worker rt.WorkerStatus, digest string, takeover bool, now time.Time) {
	v.RuntimeState = worker.State
	if worker.State != "route-active" && worker.State != "route-partial" {
		return
	}
	stalePreference := (takeover || worker.ActivePreferenceRevision != 0) && worker.ActivePreferenceRevision != v.ProfileRevision
	// The signed cache may advance before the next lease. Only identical
	// content under a still-live worker authorization has the same coverage.
	v.ActiveUntil = worker.ActiveUntil
	renewing := worker.ActiveRevision > 0 && worker.ActiveRevision < v.RuleRevision && worker.ActiveUntil > now.Unix()
	if stalePreference || worker.RoutesCleared || digest == "" || worker.ActiveDigest != digest ||
		worker.ActiveUntil != 0 && worker.ActiveUntil <= now.Unix() || worker.ActiveRevision != v.RuleRevision && !renewing ||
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

// Health polls return worker observations, never a claim that the current
// signed list is active. The desktop must join these with a still-valid,
// previously verified snapshot using the cache key, digest, revision and count.
func (v *inspector) inspectWorkerCoverage(worker rt.WorkerStatus, takeover bool, now time.Time) {
	report := inspector{ProfileRevision: v.ProfileRevision, RuleRevision: worker.ActiveRevision}
	if worker.Coverage != nil {
		report.RuleCount = worker.Coverage.Covered + worker.Coverage.Conflicts
	}
	var digest string
	if v.RuleCacheKey != "" && worker.ActiveRevision > 0 {
		digest = worker.ActiveDigest
	}
	report.inspectCoverage(worker, digest, takeover, now)
	v.RuntimeState, v.ActiveUntil, v.Coverage = report.RuntimeState, report.ActiveUntil, report.Coverage
	if report.Coverage != nil {
		v.WorkerRuleDigest, v.WorkerRuleRevision, v.WorkerRulesApplied = worker.ActiveDigest, worker.ActiveRevision, report.RulesApplied
	}
}

type inspectionCache interface {
	InspectionKey(string) string
	Current(time.Time) (contract.RuleSnapshot, error)
}

func (v *inspector) inspectRules(cache inspectionCache, binding string, includeRules, health bool, now time.Time) {
	var key string
	if health || includeRules {
		key = cache.InspectionKey(binding)
	}
	if health {
		v.RuleCacheKey = key
		return
	}
	rule, err := cache.Current(now)
	if err != nil {
		return
	}
	effective, err := rule.EffectiveDirect()
	if err != nil || len(effective) == 0 {
		return
	}
	v.RuleRevision, v.RuleCount, v.RuleExpires = rule.Revision, len(effective), rule.Expires
	v.RuleDigest = rule.Digest
	if includeRules {
		v.DirectPrefixes, v.RuleIssued = effective, rule.Issued
		if key != "" && key == cache.InspectionKey(binding) {
			v.RuleCacheKey = key
		}
	}
	if first, err := netip.ParsePrefix(effective[0]); err == nil {
		v.RuleSample = first.Addr().String()
	}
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
	Protocol       int                       `json:"protocol"`
	Kind           string                    `json:"kind"`
	Status         string                    `json:"status"`
	BaseID         string                    `json:"baseId"`
	Revision       uint64                    `json:"revision"`
	Expires        int64                     `json:"expires"`
	Role           contract.Role             `json:"role,omitempty"`
	Name           string                    `json:"name,omitempty"`
	ExitID         string                    `json:"exitId,omitempty"`
	ExitIPv4       string                    `json:"exitIPv4,omitempty"`
	RuleEndpoint   string                    `json:"ruleEndpoint,omitempty"`
	LAN            []string                  `json:"lan,omitempty"`
	Samples        []contract.NetworkSample  `json:"samples,omitempty"`
	IdentityDigest string                    `json:"identityDigest,omitempty"`
	Identity       *contract.NetworkIdentity `json:"identity,omitempty"`
	DocumentDigest string                    `json:"documentDigest"`
}

type modeObservations struct {
	inventory pinnedProbe
	transport func(context.Context, gateway.PinnedHost, string) (gateway.RemoteCommand, func(), error)
	directLAN func(context.Context, gateway.PinnedHost, string, []string) (gateway.LANReport, error)
	lan       func(context.Context, string, []string, string) (gateway.LANReport, error)
	host      func(context.Context, string) (string, error)
	installed func() bool
	worker    func(time.Time) (rt.WorkerStatus, error)
	physical  func() (physicalObservation, error)
	session   func(localUser, string, string) (identity.Session, error)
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
		health := len(args) == 2 && args[1] == "--health"
		if len(args) != 1 && !includeRules && !health {
			return errors.New("unexpected inspect arguments")
		}
		started := time.Now()
		u, o, e := probe()
		now = now.Add(time.Since(started))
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
						v.TailnetBinding = p.Binding.TailnetID
						v.ProfileName = p.Base.Name
						v.ProfileMode = p.Preferences.Mode
						v.ProfileRole = string(p.Binding.Role)
						if p.Binding.Role == contract.Administrator {
							v.RouterAlias = p.Binding.SSHRouter
							v.ExitAlias = p.Binding.SSHExit
						}
						v.ProfileRevision = p.Preferences.Revision
						v.Scoped = p.Preferences.NetworkPolicy
						v.ExitID = p.Base.ExitID
						v.ExitIP = p.Base.ExitIPv4
						v.LAN = p.Base.LAN
						if p.Binding.Role != contract.SharedExit {
							v.IdentityMissing = missingLAN(p.Base)
							if p.Base.Identity != nil {
								v.IdentityRevision = p.Base.Identity.Revision
							}
							count := len(p.Base.Samples)
							v.TrustedSampleCount = &count
						}
						v.Location = "waiting"
						if p.Base.UsesTeamTransport() {
							v.Enrollment = "tailnet-managed"
						} else {
							v.Enrollment, v.EnrollmentExpires = ruleservice.LocalEnrollmentStatus(store.Dir, ed25519.PublicKey(p.Binding.PublisherKey), p.Base.ID, p.Base.RuleEndpoint, p.Binding.Role, now)
						}
						cache := contract.Cache{Dir: store.Dir, BaseID: p.Base.ID, Publisher: ed25519.PublicKey(p.Binding.PublisherKey)}
						v.RuntimeState = "not-activated"
						if fp, e := rt.ProfileFingerprint(p.Base, p.Binding); e == nil {
							v.inspectRules(cache, fp, includeRules, health, now)
							if worker, e := observations.worker(now); e == nil && worker.BindingFingerprint == fp {
								if health {
									v.inspectWorkerCoverage(worker, p.Preferences.Takeover != "", now)
								} else {
									v.inspectCoverage(worker, v.RuleDigest, p.Preferences.Takeover != "", now)
								}
								if b, d, e := store.IdentityProposal(uint32(u.UID), o, now, worker.Epoch); e == nil {
									v.ProposedBase, v.IdentityDigest = &b, d
								}
								if token := p.Preferences.Takeover; token != "" {
									if r, err := store.ReadOwnership(uint32(u.UID)); err == nil && r.BindingFingerprint == fp && r.TakeoverKey(p, worker.Epoch, v.ProfileRevision) == token {
										v.PendingTakeover = token
									}
								}
								v.RoutesCleared = worker.RoutesCleared
								if worker.ModePolicy {
									v.Generation = worker.Generation
								}
								v.AllowPreservedExit = worker.AllowPreservedExit
								v.WorkerObserved = worker.ObservedAt.Unix()
								if agent, e := store.AgentStatus(uint32(u.UID), fp, now); e == nil && agent.Build == worker.Build {
									v.AgentState = agent.State
									if agent.TakeoverOffer != "" && takeoverReady(agent, worker, v.ProfileRevision, now) && v.PendingTakeover == "" {
										v.TakeoverOffer = agent.TakeoverOffer
									}
									v.ObservedInterface = agent.PhysicalInterface
									v.ObservedSource = agent.PhysicalSource
									v.Owned = agent.Owned
									v.AgentObserved = agent.ObservedAt.Unix()
									v.AgentBuild = agent.Build
									if agent.Revision != v.ProfileRevision || agent.Generation != 0 && (agent.Epoch != worker.Epoch || agent.Generation != worker.Generation) {
										v.AgentState = "awaiting current observation"
										v.Owned = false
									} else if agent.Generation == 0 && agent.Epoch == worker.Epoch && agent.Location == "waiting" && now.Sub(agent.ObservedAt) <= rt.EvidenceLifetime {
										v.LocationReason = agent.LocationReason
									} else if agent.Generation > 0 && now.Sub(agent.ObservedAt) <= rt.EvidenceLifetime {
										v.LocationReason = agent.LocationReason
										v.ObservedPrefix = agent.PhysicalPrefix
										if agent.Location == "base" || agent.Location == "away" || agent.Location == "conflict" {
											v.Router, v.RouterLAN = trustedRouter(p, agent)
											v.RouterTCPPort = p.Base.RouterTCPPort(v.Router, v.RouterLAN)
											v.Location = agent.Location
											v.ObservedGateway = agent.PhysicalGateway
											v.ObservedMAC = agent.PhysicalMAC
										}
									}
								}
							}
						}
					} else if !os.IsNotExist(e) {
						v.ProfileStatus = "identity-or-profile-invalid"
						if prior, e := store.RenewalSource(uint32(u.UID), o, now); e == nil && prior.Binding.Role == contract.TeamMember && prior.TeamExpires <= now.Unix() {
							if epoch, e := observations.priorEpoch(prior, now); e == nil && epoch > 0 {
								if b, pending, e := store.IdentityProposal(uint32(u.UID), o, now, epoch); e == nil {
									v.ProposedBase = &b
									v.ProfileStatus, v.IdentityDigest = "identity-renewal-pending", pending
								}
							}
						}
					}
				} else if !os.IsNotExist(e) {
					v.ProfileStatus = "identity-or-profile-invalid"
				}
			}
		}
		if v.Identity == "unavailable" && u.Home != "" {
			observations.inspectPhysical(&v, u, now)
		}
		return json.NewEncoder(out).Encode(v)
	case "export-base":
		return observations.exportBase(args[1:], out, probe, now)
	case "gateway-share", "gateway-grant", "gateway-revoke":
		return observations.remoteAdminCommand(args[0], args[1:], out, probe, now)
	case "gateway-prepare", "gateway-apply", "gateway-status", "gateway-account", "inspect-gateway":
		p, err := observations.gatewayAuthority(probe, now, true)
		if err != nil {
			return err
		}
		if args[0] == "inspect-gateway" {
			return inspectGateway(args[1:], out, pinnedInventory(p, observations.inventory))
		}
		return observations.remoteCommand(args[0], args[1:], out, now, p.Base)
	case "gateway-path":
		if len(args) != 1 {
			return errors.New("unexpected gateway path arguments")
		}
		return observations.gatewayPath(out, probe, observations.inventory, now)
	case "gateway-inventory":
		if len(args) != 1 {
			return errors.New("unexpected inventory arguments")
		}
		return observations.gatewayInventory(out, probe, observations.inventory, now)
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
	case "init-admin", "mode", "trust-sample", "refresh-identity", "management-aliases":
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
	case "prepare-team-migration":
		if len(args) != 1 {
			return errors.New("unexpected transport migration arguments")
		}
		return observations.prepareTeamMigration(out, probe, now)
	case "join-team":
		f := flag.NewFlagSet("join-team", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		id := f.String("exit-id", "", "selected Tailscale Base peer")
		ip := f.String("exit-ip", "", "selected Tailscale peer IPv4")
		port := f.Uint("rule-port", 18443, "configured private rule port")
		if e := f.Parse(args[1:]); e != nil || f.NArg() != 0 || *id == "" || *ip == "" || *port < 1024 || *port > 65535 {
			return errors.New("select an authorized Base peer")
		}
		u, o, e := probe()
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		p, e := ruleservice.TeamJoin(ctx, u, o, *id, *ip, uint16(*port), now)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "profile-saved-not-authorized", "name": p.Base.Name, "role": string(p.Binding.Role)})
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
			result.Samples, result.Identity = p.Samples, p.Identity
			if args[0] == "join" {
				if p.Role != contract.SharedExit && len(p.Samples) == 0 {
					return errors.New("team profile requires a confirmed LAN entrance")
				}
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
				result.Status, result.IdentityDigest, e = observations.acceptTeam(store, raw, pub, *base, uint32(u.UID), o, now)
				if e != nil {
					return e
				}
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
	if e := (modeObservations{inventory: gateway.ProbePinned, transport: gateway.OpenPinnedTransport, directLAN: gateway.ProbeDirectLAN, lan: gateway.ProbePinnedLAN, host: gateway.ProbeHost, installed: installationPresent, worker: rt.ReadSystemStatus, physical: observePhysical, session: identity.ReadSession}).run(os.Args[1:], os.Stdout, localStatus, time.Now()); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// Address history is not proof of a reachable router. At Base use the
// current stable default. Away require a separately reviewed target.
// Swift independently checks the actual winning route before and after I/O.
func trustedRouter(p config.Profile, a config.AgentStatus) (string, string) {
	if p.Binding.Role == contract.SharedExit || p.Base.Validate() != nil {
		return "", ""
	}
	link := rt.LinkEvidence{Gateway: a.PhysicalGateway, MAC: a.PhysicalMAC, Source: a.PhysicalSource, Interface: a.PhysicalInterface, Prefix: a.PhysicalPrefix, ObservedAt: a.ObservedAt, Generation: a.Generation, Stable: true}
	result := rt.ResolveLocation(p.Base, p.Binding.Role, link, a.ObservedAt)
	if string(result.Location) != a.Location {
		return "", ""
	}
	if result.Location == rt.AtBase && slices.Contains(p.Base.LAN, link.Prefix) {
		return link.Gateway, link.Prefix
	}
	if result.Location == rt.Away && !a.RouterDisputed {
		return p.Base.RouterProbe()
	}
	return "", ""
}
