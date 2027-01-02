package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/gateway"
	"github.com/tiezbro/roamfin/internal/identity"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type identityRequest struct {
	preview, acceptInterface, replace      bool
	confirm, pin, gateway, mac             string
	proposal, digest, keyPath, probeRouter string
}

type identityReview struct {
	PreviousProbeRouter string `json:"previousProbeRouter,omitempty"`
	PreviousProbeLAN    string `json:"previousProbeLan,omitempty"`
	RemovesProbe        bool   `json:"removesProbe,omitempty"`

	ProbeRouter       string                   `json:"probeRouter,omitempty"`
	ProbeLAN          string                   `json:"probeLan,omitempty"`
	OtherRouters      map[string]string        `json:"otherRouters,omitempty"`
	History           []contract.NetworkSample `json:"history,omitempty"`
	Observed          []contract.NetworkSample `json:"observed,omitempty"`
	Issues            map[string]string        `json:"issues,omitempty"`
	Blocked           string                   `json:"blocked,omitempty"`
	RequiresInterface bool                     `json:"requiresInterface,omitempty"`
	Status            string                   `json:"status"`
	Confirmation      string                   `json:"confirmation,omitempty"`
	Revision          uint64                   `json:"revision"`
	LAN               []string                 `json:"lan"`
	Samples           []contract.NetworkSample `json:"samples"`
	Candidates        []contract.NetworkSample `json:"candidates"`
	Missing           []string                 `json:"missing"`
	RouterPin         string                   `json:"routerPin,omitempty"`
	ExitPin           string                   `json:"exitPin,omitempty"`
	IdentityDigest    string                   `json:"identityDigest,omitempty"`
}

// A missing/stale status is not evidence of a clean installation.
func installationPresent() bool {
	for _, path := range []string{"/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist", "/private/var/run/roamfin-install-v1.lock", "/private/var/db/roamfin", "/private/var/db/roamfin-status", "/private/var/run/roamfin", "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes", "/private/var/db/roamfin-install-v1.lock", "/private/var/db/roamfin-install-v1.owner"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func (ops modeObservations) priorEpoch(prior config.Profile, now time.Time) (uint64, error) {
	if ops.worker == nil {
		return 0, errors.New("worker authority unavailable")
	}
	w, err := ops.worker(now)
	if err != nil && os.IsNotExist(err) && ops.installed != nil && !ops.installed() {
		return 0, nil
	}
	fp, e := rt.ProfileFingerprint(prior.Base, prior.Binding)
	if err != nil || e != nil || w.BindingFingerprint != fp || !w.Ready(now) || w.Epoch == 0 || w.Generation == 0 || w.Protocol != rt.Protocol {
		return 0, errors.New("worker authority unavailable or changed")
	}
	return w.Epoch, nil
}

func clientRanges(lan []string) []string {
	result := []string{}
	for _, raw := range lan {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Bits() <= 30 {
			result = append(result, raw)
		}
	}
	return result
}

func missingLAN(b contract.BaseNetwork) []string {
	return slices.DeleteFunc(clientRanges(b.LAN), func(cidr string) bool {
		return slices.ContainsFunc(b.Samples, func(s contract.NetworkSample) bool {
			if s.CIDR != "" {
				return s.CIDR == cidr
			}
			ip, e := netip.ParseAddr(s.Gateway)
			return e == nil && netip.MustParsePrefix(cidr).Contains(ip)
		})
	})
}

// Retain only scoped pairs from the authenticated predecessor. Legacy
// settings, migration previews and a different Base never enter this path.
func priorEntrances(b contract.BaseNetwork, epoch uint64) ([]contract.NetworkSample, error) {
	out := []contract.NetworkSample{}
	for _, s := range b.Samples {
		if b.Identity == nil {
			if epoch == 0 {
				return nil, errors.New("legacy samples require verified worker authority")
			}
			ip, err := netip.ParseAddr(s.Gateway)
			if err != nil {
				return nil, err
			}
			for _, r := range clientRanges(b.LAN) {
				if netip.MustParsePrefix(r).Contains(ip) {
					if s.CIDR != "" {
						return nil, errors.New("ambiguous legacy scope")
					}
					s.CIDR = r
				}
			}
			if s.CIDR == "" {
				return nil, errors.New("legacy gateway outside authorized scope")
			}
			s.Role, s.Source = "lan", "legacy"
		}
		if slices.ContainsFunc(out, func(v contract.NetworkSample) bool { return s.Gateway == v.Gateway && s.MAC != v.MAC }) {
			return nil, errors.New("duplicate legacy gateway: review MACs and replace entrances explicitly")
		}
		out = append(out, s)
	}
	return out, nil
}

func mergeEntrances(old, incoming []contract.NetworkSample) ([]contract.NetworkSample, error) {
	combined := slices.Clone(old)
	for _, s := range incoming {
		for _, v := range combined {
			if v.Gateway == s.Gateway && (v.CIDR != s.CIDR || v.MAC != s.MAC) {
				return nil, errors.New("conflicting LAN gateway evidence")
			}
		}
		i := slices.IndexFunc(combined, func(v contract.NetworkSample) bool { return v.CIDR == s.CIDR && v.MAC == s.MAC })
		if i < 0 {
			combined = append(combined, s)
			continue
		}
		// Replace the address of the same scoped entrance, without accumulating
		// stale probe targets or downgrading a matching DHCP observation.
		if combined[i].Gateway != s.Gateway || s.Source != "physical" || combined[i].Source == "legacy" {
			combined[i] = s
		}
	}
	slices.SortFunc(combined, func(a, b contract.NetworkSample) int { return strings.Compare(a.Gateway, b.Gateway) })
	return combined, nil
}

// Interactive review and the offline display share the same local sampler.
// Only the latter reads a real worker generation. Review grants no lease.
func (ops modeObservations) physicalPair(now time.Time, generation uint64) (rt.LinkEvidence, time.Time, error) {
	if ops.physical == nil {
		return rt.LinkEvidence{}, now, errors.New("physical observation unavailable")
	}
	start := time.Now().UTC()
	a, err := ops.physical()
	if err != nil {
		return rt.LinkEvidence{}, now, err
	}
	time.Sleep(50 * time.Millisecond)
	second := time.Now().UTC()
	b, err := ops.physical()
	end := time.Now().UTC()
	at := now.Add(end.Sub(start))
	link := rt.LinkEvidence{Gateway: a.Gateway, MAC: a.MAC, Interface: a.Interface, Source: a.Source, Prefix: a.Prefix, Stable: a == b && rt.FreshPair(start, second, end), Generation: generation, ObservedAt: now}
	return link, at, err
}

func (ops modeObservations) physicalSample(req identityRequest, now time.Time) (contract.NetworkSample, error) {
	link, at, e := ops.physicalPair(now, 1)
	if e != nil || !link.ValidPhysical(at) || link.Gateway != req.gateway || link.MAC != req.mac {
		return contract.NetworkSample{}, errors.New("physical network changed or unstable")
	}
	return contract.NetworkSample{Gateway: link.Gateway, MAC: link.MAC, CIDR: link.Prefix, Role: "lan", Source: "physical"}, nil
}

func (ops modeObservations) routerEvidence(ctx context.Context, req identityRequest, next config.Profile, pin string) (gateway.LANReport, error) {
	if req.proposal == "" {
		if ops.lan == nil {
			return gateway.LANReport{}, errors.New("SSH probe unavailable")
		}
		return ops.lan(ctx, next.Binding.SSHRouter, next.Base.LAN, pin)
	}
	if pin == "" || next.Binding.SSHRouter != "" || ops.directLAN == nil {
		return gateway.LANReport{}, errors.New("direct SSH requires a pinned deployment without an alias")
	}
	raw, err := safeRead(req.proposal)
	if err != nil {
		return gateway.LANReport{}, err
	}
	plan, err := gateway.DecodeRemoteProposal(raw)
	if err != nil {
		return gateway.LANReport{}, err
	}
	digest, err := plan.Digest()
	if err != nil || digest != req.digest || plan.Host.Fingerprint != pin || plan.Plan.Config.Base != next.Base.ID || plan.Plan.Config.Endpoint != next.Base.RuleEndpoint || plan.Plan.Config.ProfileEndpoint != next.Base.ProfileEndpoint {
		return gateway.LANReport{}, errors.New("deployment pin, scope or proposal changed")
	}
	return ops.directLAN(ctx, plan.Host, req.keyPath, next.Base.LAN)
}

func (ops modeObservations) collect(command string, req identityRequest, next config.Profile, epoch uint64, now time.Time) (identityReview, error) {
	b := next.Base
	r := identityReview{Status: "identity-preview", Revision: 1, LAN: slices.Clone(b.LAN), Candidates: []contract.NetworkSample{}, RouterPin: req.pin}
	if id := b.Identity; id != nil {
		// Review history is never a default for the newly authorized target.
		r.PreviousProbeRouter, r.PreviousProbeLAN = id.ProbeRouter, id.ProbeLAN
		r.RemovesProbe = id.ProbeRouter != "" && req.probeRouter == ""
		r.Revision = id.Revision + 1
		if id.RouterPin != "" {
			if r.RouterPin != "" && r.RouterPin != id.RouterPin {
				return r, errors.New("router SSH pin changed")
			}
			r.RouterPin = id.RouterPin
		}
		r.ExitPin = id.ExitPin
		if r.Revision == 0 || id.ObservedAt > now.Unix() {
			return r, errors.New("invalid identity revision or time")
		}
	}
	var err error
	r.History = slices.Clone(b.Samples)
	if req.replace {
		b.Samples = nil
	}
	r.Samples, err = priorEntrances(b, epoch)
	if err != nil {
		return r, err
	}
	router, exit := next.Binding.SSHRouter, next.Binding.SSHExit
	if exit != "" && (router == "" || router == exit) {
		return r, errors.New("distinct router and exit SSH aliases required")
	}
	if req.proposal == "" && (req.digest != "" || req.keyPath != "") {
		return r, errors.New("direct SSH proposal required")
	}
	if (router != "" || req.proposal != "") && command != "trust-sample" {
		ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
		defer cancel()
		report, e := ops.routerEvidence(ctx, req, next, r.RouterPin)
		if e != nil {
			return r, fmt.Errorf("SSH LAN observation failed: %w", e)
		}
		if report.Fingerprint == "" || r.RouterPin != "" && report.Fingerprint != r.RouterPin {
			return r, errors.New("router SSH pin changed")
		}
		r.RouterPin = report.Fingerprint
		if exit != "" {
			if ops.host == nil {
				return r, errors.New("exit SSH probe unavailable")
			}
			pin, e := ops.host(ctx, exit)
			if e != nil || pin == "" || pin == r.RouterPin || r.ExitPin != "" && pin != r.ExitPin {
				return r, errors.New("independent exit SSH pin changed or unavailable")
			}
			r.ExitPin = pin
		}
		r.Issues = report.Issues
		r.OtherRouters = report.OtherRouters
		for _, reason := range report.Issues {
			if reason == "other-router" {
				r.Blocked = "dhcp-conflict"
			}
		}
		for _, s := range report.Samples {
			if len(b.LAN) == 0 && !slices.Contains(r.LAN, s.CIDR) {
				r.LAN = append(r.LAN, s.CIDR)
			}
			if !slices.Contains(r.LAN, s.CIDR) {
				return r, errors.New("SSH entrance outside authorized LAN scope")
			}
			if s.Source == "interface" {
				r.Candidates = append(r.Candidates, s)
			} else if s.Source == "dhcp" {
				r.Observed = append(r.Observed, s)
				r.Samples, err = mergeEntrances(r.Samples, []contract.NetworkSample{s})
				if err != nil {
					return r, err
				}
			} else {
				return r, errors.New("unsupported SSH LAN evidence")
			}
		}
		for _, old := range r.Samples {
			if old.Source != "dhcp" {
				continue
			}
			same := func(v contract.NetworkSample) bool { return old.CIDR == v.CIDR && old.MAC == v.MAC }
			if slices.ContainsFunc(r.Observed, same) {
				continue
			}
			if slices.ContainsFunc(r.Candidates, same) {
				r.RequiresInterface = true
			} else if r.Blocked == "" {
				r.Blocked = "dhcp-unverified"
			}
		}
		r.Missing = slices.Clone(report.Missing)
	}
	if req.gateway != "" || req.mac != "" || command == "trust-sample" {
		if command != "trust-sample" && command != "init-admin" {
			return r, errors.New("unexpected physical sample")
		}
		s, e := ops.physicalSample(req, now)
		if e != nil {
			return r, e
		}
		// On initial setup the administrator may be standing behind the
		// other router. Only a fresh physical pair for that exact option can
		// establish its MAC. SSH refresh alone never resolves a contradiction.
		if command == "init-admin" && r.Blocked == "dhcp-conflict" && len(r.OtherRouters) == 1 && r.OtherRouters[s.CIDR] == s.Gateway {
			r.Blocked = ""
			if len(b.LAN) == 0 && !slices.Contains(r.LAN, s.CIDR) {
				r.LAN = append(r.LAN, s.CIDR)
			}
		}
		r.Missing = slices.DeleteFunc(r.Missing, func(c string) bool { return c == s.CIDR })
		r.Observed = append(r.Observed, s)
		r.Samples, err = mergeEntrances(r.Samples, []contract.NetworkSample{s})
		if err != nil {
			return r, err
		}
		r.Candidates = slices.DeleteFunc(r.Candidates, func(v contract.NetworkSample) bool { return v.Gateway == s.Gateway && v.MAC == s.MAC })
	}
	b.LAN = r.LAN
	if len(r.Observed) == 0 {
		if len(r.Candidates) > 0 {
			r.RequiresInterface = true
		} else if r.Blocked == "" {
			r.Blocked = "no-fresh-entrance"
		}
	}
	// Show gaps in this read independently of retained history.
	b.Samples = r.Observed
	for _, cidr := range missingLAN(b) {
		if !slices.Contains(r.Missing, cidr) {
			r.Missing = append(r.Missing, cidr)
		}
	}
	if r.Missing == nil {
		r.Missing = []string{}
	}
	b.Samples, err = mergeEntrances(r.Samples, r.Candidates)
	if err != nil {
		return r, err
	}
	if req.probeRouter != "" {
		ip, err := netip.ParseAddr(req.probeRouter)
		if err != nil {
			return r, errors.New("invalid probe router address")
		}
		for _, cidr := range clientRanges(r.LAN) {
			if netip.MustParsePrefix(cidr).Contains(ip) {
				r.ProbeRouter, r.ProbeLAN = req.probeRouter, cidr
			}
		}
		if r.ProbeLAN == "" {
			return r, errors.New("probe router outside approved scope")
		}
	}
	b.Identity = r.identity(now)
	if err = b.Validate(); err != nil {
		return r, fmt.Errorf("invalid LAN scope or evidence: %w", err)
	}
	return r, nil
}

func (r identityReview) identity(now time.Time) *contract.NetworkIdentity {
	return &contract.NetworkIdentity{Version: 1, Revision: r.Revision, ObservedAt: now.Unix(), RouterPin: r.RouterPin, ExitPin: r.ExitPin, Complete: len(clientRanges(r.LAN)) > 0, ProbeRouter: r.ProbeRouter, ProbeLAN: r.ProbeLAN}
}

// A short-lived review binds both the before-image and the complete set of
// observations. Confirmation re-runs the fixed reads, never accepts UI data.
func (ops modeObservations) reviewIdentity(command string, req identityRequest, next, prior config.Profile, u localUser, o identity.Observation, now time.Time, out io.Writer, probe identityProbe) error {
	uid := uint32(u.UID)
	creating := command == "init-admin"
	if req.probeRouter != "" && !req.preview && req.confirm == "" {
		return errors.New("probe target requires identity review")
	}
	if req.preview && (req.confirm != "" || req.acceptInterface) || !req.preview && req.confirm == "" && (!creating || next.Binding.SSHRouter != "" || req.proposal != "" || req.acceptInterface) {
		return errors.New("review with --preview and repeat with --confirm")
	}
	if err := next.Validate(uid, o, now); err != nil {
		return err
	}
	var epoch uint64
	var err error
	if !creating {
		epoch, err = ops.priorEpoch(prior, now)
		if err != nil {
			return err
		}
	} else if !ops.uninstalled(now) {
		return errors.New("existing installation requires verified profile recovery")
	} else if st, e := config.UserStore(u.Home, uid, false); e == nil {
		if _, e = st.RenewalSource(uid, o, now); !os.IsNotExist(e) {
			return errors.New("existing profile requires explicit refresh")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	issued := now.Unix()
	if req.confirm != "" {
		t, rest, ok := strings.Cut(req.confirm, ".")
		pin, digest, found := strings.Cut(rest, ".")
		if !found || len(digest) != 64 || req.pin != "" && req.pin != pin {
			return errors.New("identity pin or confirmation changed")
		}
		req.pin = pin
		issued, err = strconv.ParseInt(t, 10, 64)
		if !ok || err != nil || issued > now.Unix() || issued < now.Unix()-300 {
			return errors.New("identity confirmation expired")
		}
	}
	started := time.Now().UTC()
	r, err := ops.collect(command, req, next, epoch, now)
	if err != nil {
		return err
	}
	raw, err := json.Marshal([]any{command, req.replace, req.digest, prior, next, epoch, r, issued})
	if err != nil {
		return err
	}
	token := fmt.Sprintf("%d.%s.%x", issued, r.RouterPin, sha256.Sum256(raw))
	if req.preview {
		r.Confirmation = token
		return json.NewEncoder(out).Encode(r)
	}
	if req.confirm != "" && req.confirm != token {
		return errors.New("identity evidence changed since preview")
	}
	if req.confirm != "" {
		current, observed, e := probe()
		elapsed := time.Now().UTC().Sub(started)
		if e != nil || current != u || observed != o || elapsed < 0 || now.Add(elapsed).Unix()-issued > 300 {
			return errors.New("identity changed or confirmation expired")
		}
		now = now.Add(elapsed)
		if !creating {
			latest, e := ops.priorEpoch(prior, now)
			if e != nil || latest != epoch {
				return errors.New("worker authority changed")
			}
		}
	}
	if r.Blocked != "" {
		return fmt.Errorf("entrance verification blocked: %s", r.Blocked)
	}
	if r.RequiresInterface && !req.acceptInterface {
		return errors.New("fresh entrance or explicit interface confirmation required")
	}
	if req.acceptInterface {
		if len(r.Candidates) == 0 {
			return errors.New("no interface candidates")
		}
		r.Samples, err = mergeEntrances(r.Samples, r.Candidates)
		if err != nil {
			return err
		}
	}
	if len(r.Samples) == 0 {
		return errors.New("profile requires a confirmed physical or SSH entrance")
	}
	next.Base.LAN, next.Base.Samples, next.Base.Identity = r.LAN, r.Samples, r.identity(now)
	if id := prior.Base.Identity; id != nil && slices.Equal(prior.Base.LAN, next.Base.LAN) && id.Complete == next.Base.Identity.Complete && id.RouterPin == r.RouterPin && id.ExitPin == r.ExitPin && id.ProbeRouter == next.Base.Identity.ProbeRouter && id.ProbeLAN == next.Base.Identity.ProbeLAN && slices.Equal(prior.Base.Samples, r.Samples) {
		next.Base.Identity = id
		r.Revision = id.Revision
	}
	if !creating && !config.AllowedLANChange(prior, next) {
		return errors.New("new LAN scope needs an explicitly confirmed entrance")
	}
	if err = next.Validate(uid, o, now); err != nil {
		return err
	}
	st, err := config.UserStore(u.Home, uid, creating)
	if err != nil {
		return err
	}
	r.Status = "profile-saved"
	r.Missing = missingLAN(next.Base)
	if creating {
		if !ops.uninstalled(now) {
			return errors.New("installation changed")
		}
		err = st.CreateAdmin(next, uid, o, now)
	} else if reflect.DeepEqual(prior.Base, next.Base) {
		if prior.Binding.SSHRouter == next.Binding.SSHRouter && prior.Binding.SSHExit == next.Binding.SSHExit {
			r.Status = "identity-unchanged"
		} else {
			err = st.UpdateManagement(uid, o, prior.Binding.SSHRouter, prior.Binding.SSHExit, next.Binding.SSHRouter, next.Binding.SSHExit, now)
		}
	} else {
		r.Status, r.IdentityDigest, err = ops.replaceIdentity(st, uid, o, prior, next, epoch, now)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(r)
}

func (ops modeObservations) replaceIdentity(st config.Store, uid uint32, o identity.Observation, prior, next config.Profile, epoch uint64, now time.Time) (string, string, error) {
	if epoch == 0 {
		return "profile-saved", "", st.ReplaceUninstalled(uid, o, prior, next, now, ops.installed)
	}
	digest, err := st.StageIdentity(uid, o, prior, next, epoch, now)
	return "identity-staged", digest, err
}

func (ops modeObservations) acceptTeam(st config.Store, raw []byte, pub ed25519.PublicKey, base string, uid uint32, o identity.Observation, now time.Time) (string, string, error) {
	prior, err := st.RenewalSource(uid, o, now)
	if err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	if err == nil {
		next, e := config.Join(raw, pub, base, uid, o, &prior, now)
		if e != nil {
			return "", "", e
		}
		if !reflect.DeepEqual(prior.Base, next.Base) {
			epoch, e := ops.priorEpoch(prior, now)
			if e != nil {
				return "", "", e
			}
			return ops.replaceIdentity(st, uid, o, prior, next, epoch, now)
		}
	}
	_, err = st.AcceptTeam(raw, pub, base, uid, o, now)
	return "profile-saved-not-authorized", "", err
}

// An offline worker still publishes the attested binding. This check has
// no use on the route authorization path, where WorkerStatus.Ready is required.
func locationWitness(w rt.WorkerStatus, now time.Time) bool {
	return w.Protocol == rt.Protocol && w.Generation > 0 && w.Epoch > 0 && (w.Ready(now) ||
		w.State == "identity-unavailable" && !now.Before(w.ObservedAt) && now.Sub(w.ObservedAt) <= rt.EvidenceLifetime)
}

// With no account observation only show location, never actionable service
// state, management aliases, route grants, preferences or a takeover offer.
func (ops modeObservations) inspectPhysical(v *inspector, u localUser, now time.Time) {
	if ops.worker == nil || ops.physical == nil {
		return
	}
	uid := uint32(u.UID)
	st, err := config.UserStore(u.Home, uid, false)
	if err != nil {
		return
	}
	w, err := ops.worker(now)
	if err != nil || !locationWitness(w, now) {
		return
	}
	b, binding, err := st.LocationScope(uid, now)
	if err != nil {
		return
	}
	fp, err := rt.ProfileFingerprint(b, binding)
	if err != nil || fp != w.BindingFingerprint {
		return
	}
	v.ProfileStatus, v.Location, v.LocationReason = "location-only", "waiting", "physical-unavailable"
	l, at, err := ops.physicalPair(now, w.Generation)
	if err != nil {
		return
	}
	latest, err := ops.worker(at)
	if err != nil || !locationWitness(latest, at) || latest.Epoch != w.Epoch || latest.BindingFingerprint != fp || latest.Generation != w.Generation {
		return
	}
	result := rt.ResolveLocation(b, binding.Role, l, at)
	v.Location, v.LocationReason = string(result.Location), result.Reason
	v.ObservedGateway, v.ObservedMAC, v.ObservedInterface, v.ObservedSource, v.ObservedPrefix = l.Gateway, l.MAC, l.Interface, l.Source, l.Prefix
	v.WorkerObserved, v.LocationObserved, v.Generation = latest.ObservedAt.Unix(), now.Unix(), w.Generation
}

func (ops modeObservations) exportBase(args []string, out io.Writer, probe identityProbe, now time.Time) error {
	f := flag.NewFlagSet("export-base", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	target := f.String("output", "", "new private Base file")
	if f.Parse(args) != nil || f.NArg() != 0 || *target == "" {
		return errors.New("new Base output path required")
	}
	u, o, e := probe()
	if e != nil {
		return errors.New("local identity unavailable")
	}
	uid := uint32(u.UID)
	st, e := config.UserStore(u.Home, uid, false)
	if e != nil {
		return e
	}
	p, e := st.Load(uid, o, now)
	if e != nil || p.Binding.Role != contract.Administrator {
		return errors.New("verified administrator required")
	}
	if _, e = ops.priorEpoch(p, now); e != nil {
		return e
	}
	raw, e := json.Marshal(p.Base)
	if e != nil {
		return e
	}
	if e = writeProposal(*target, raw); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"baseId": p.Base.ID, "digest": fmt.Sprintf("%x", sha256.Sum256(raw))})
}

// prepareTeamMigration reuses the existing identity transaction and does not
// change routes, authorize an exit or replace the live profile.
func (ops modeObservations) prepareTeamMigration(out io.Writer, probe identityProbe, now time.Time) error {
	u, o, e := probe()
	if e != nil {
		return e
	}
	uid := uint32(u.UID)
	st, e := config.UserStore(u.Home, uid, false)
	if e != nil {
		return e
	}
	prior, e := st.RenewalSource(uid, o, now)
	if e != nil {
		return e
	}
	endpoint, e := url.Parse(prior.Base.RuleEndpoint)
	if e != nil {
		return e
	}
	port, e := strconv.Atoi(endpoint.Port())
	if e != nil || port < 1024 || port > 65535 || endpoint.Hostname() != prior.Base.ExitIPv4 || endpoint.Scheme != "https" {
		return errors.New("existing gateway transport is not directly migratable")
	}
	rule := "http://" + net.JoinHostPort(prior.Base.ExitIPv4, strconv.Itoa(port)) + "/v1/rules"
	profile := "" // ordinary administrator migration publishes rules only
	next, e := config.TeamTransportMigration(prior, o, rule, profile, now)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if e = ruleservice.VerifyTeamRules(ctx, u, o, next.Base, ed25519.PublicKey(prior.Binding.PublisherKey), now); e != nil {
		return errors.New("new gateway rules not verified; retain existing profile")
	}
	epoch, e := ops.priorEpoch(prior, now)
	if e != nil {
		return e
	}
	status, digest, e := ops.replaceIdentity(st, uid, o, prior, next, epoch, now)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": status, "identityDigest": digest})
}
