// The generic v1 worker is an explicitly provisioned alternative to the
// legacy site worker. It cannot start without a root-owned attestation,
// shared controller lock and private state. No installer activates it yet.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	cfg "github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

var buildID = "development"

type physicalPath = identity.PhysicalPath

func parsePhysicalDefaults(text string) (string, string, error) {
	return identity.ParsePhysicalDefaults(text)
}
func readPhysicalV1() (physicalPath, error) { return identity.ObservePhysical() }
func observedTunnel(ip string) bool         { return identity.DefaultTunnel(ip) }

type workerNetwork struct {
	path   physicalPath
	local  identity.Observation
	exit   identity.ExitObservation
	tunnel bool
}

func (n workerNetwork) stableAfter(previous workerNetwork, previousAt, started, now time.Time) bool {
	return n == previous && !started.Before(previousAt) && !now.Before(started) && now.Sub(previousAt) <= rt.EvidenceLifetime
}

func (n workerNetwork) matchesCandidate(c rt.Candidate, live workerNetwork, now time.Time) bool {
	return c.ValidAt(now) && n == live && live.local.Online && live.exit.Online && live.tunnel &&
		live.path.Gateway == c.Gateway && live.path.Interface == c.Interface && live.path.Source == c.Source
}

type v1Sink struct {
	uid      uint32
	network  workerNetwork
	coverage rt.RouteCoverage
}

func (s *v1Sink) matches(c rt.Candidate) bool {
	if !c.ValidAt(time.Now()) {
		return false
	}
	path, e := readPhysicalV1()
	if e != nil || path != s.network.path {
		return false
	}
	obs, exit, e := identity.ObserveAsUID(s.uid)
	if e != nil {
		return false
	}
	live := workerNetwork{path, obs, exit, observedTunnel(obs.IPv4.String())}
	return s.network.matchesCandidate(c, live, time.Now())
}
func parseCoverage(out string, code, total int) (rt.RouteCoverage, error) {
	var r rt.RouteCoverage
	const format = "managed=%d covered=%d conflicts=%d"
	line := out[strings.LastIndex(out, "\n")+1:]
	_, err := fmt.Sscanf(line, format, &r.Managed, &r.Covered, &r.Conflicts)
	if err != nil || line != fmt.Sprintf(format, r.Managed, r.Covered, r.Conflicts) ||
		!r.Valid(total) || (code != 0 && code != 3) || (code == 3) != (r.Conflicts > 0) {
		return rt.RouteCoverage{}, errors.New("unverified route coverage")
	}
	return r, nil
}

func (s *v1Sink) Apply(c rt.Candidate) error {
	if len(c.Prefixes) == 0 || !s.matches(c) {
		return errors.New("route evidence changed before apply")
	}
	text := strings.Join(c.Prefixes, "\n") + "\n"
	if len(text) > 400000 {
		return errors.New("rule file too large")
	}
	if e := atomic(cidrFile, text); e != nil {
		return e
	}
	if !s.matches(c) {
		return errors.New("route evidence changed before apply")
	}
	out, err := run(35, admin+"/msroute", "apply", cidrFile, c.Gateway)
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 3 {
			return err
		}
		code = exit.ExitCode()
	}
	coverage, err := parseCoverage(out, code, len(c.Prefixes))
	if err != nil {
		return err
	}
	if !s.matches(c) {
		return errors.New("route evidence changed during apply")
	}
	s.coverage = coverage
	return nil
}
func (s *v1Sink) Clear() error {
	if err := clear(); err != nil {
		return err
	}
	if _, err := os.Lstat(ledger); !os.IsNotExist(err) {
		return errors.New("managed route cleanup not confirmed")
	}
	return nil
}
func (s *v1Sink) reportRoutes(status *rt.WorkerStatus, floor rt.Gate) {
	status.State = "route-active"
	if s.coverage.Conflicts > 0 {
		status.State = "route-partial"
	}
	status.Coverage = &s.coverage
	status.ActiveDigest = floor.Digest
	status.ActiveRevision = floor.Revision
}

func workerV1() error {
	a, e := rt.LoadSystemAttestation()
	if e != nil {
		return e
	}
	lock, e := rt.AcquireSystemController()
	if e != nil {
		return e
	}
	defer lock.Close()
	// The ordinary client cannot traverse the root-private archive directory.
	// Publish only the opaque same-login archive identifiers before status.
	if e := rt.PublishRollbackInventory(a.UID); e != nil {
		log.Print("rollback inventory unavailable")
	}
	floor, e := rt.LoadSystemFloor(a.PolicyEpoch)
	if e != nil {
		return e
	}
	sink := &v1Sink{uid: a.UID}
	controller := rt.Controller{Floor: floor, Sink: sink, Persist: rt.SaveSystemFloor}
	var last workerNetwork
	var lastAt time.Time
	generation := uint64(1)
	cleared := false
	status := func(state string) {
		report := rt.WorkerStatus{Protocol: rt.Protocol, ModePolicy: true, Epoch: a.PolicyEpoch,
			Sequence: controller.Floor.Sequence, Generation: generation, RoutesCleared: cleared,
			State: state, Build: buildID, BindingFingerprint: rt.BindingFingerprint(a),
			ObservedAt: time.Now(), AllowPreservedExit: a.AllowPreservedExit}
		if state == "route-active" {
			sink.reportRoutes(&report, controller.Floor)
		}
		if e := rt.PublishSystemStatus(report); e != nil {
			log.Print("v1 worker status unavailable")
			_ = controller.Stop()
		}
	}
	fail := func(reason string) {
		cleared = controller.Stop() == nil
		if !cleared {
			reason = "cleanup-failed"
		}
		status(reason)
	}
	loop(func() {
		cleared = false
		current, e := rt.LoadSystemAttestation()
		if e != nil || !reflect.DeepEqual(current, a) {
			fail("attestation-changed")
			return
		}
		// Use wall time from before sampling. A monotonic clock can pause
		// during sleep, including while an observation is in progress.
		started := time.Now().UTC()
		o, exit, e := identity.ObserveAsUID(a.UID)
		if e != nil {
			last = workerNetwork{}
			generation++
			fail("identity-unavailable")
			return
		}
		p, e := readPhysicalV1()
		if e != nil {
			last = workerNetwork{}
			generation++
			fail("network-waiting")
			return
		}
		tunnel := observedTunnel(o.IPv4.String())
		network := workerNetwork{p, o, exit, tunnel}
		stable := network.stableAfter(last, lastAt, started, time.Now())
		last, lastAt = network, started
		if !stable {
			generation++
			fail("network-settling")
			return
		}
		if e := rt.PublishSystemStatus(rt.WorkerStatus{Protocol: rt.Protocol, ModePolicy: true, Epoch: a.PolicyEpoch, Sequence: controller.Floor.Sequence, Generation: generation, State: "observing", Build: buildID, BindingFingerprint: rt.BindingFingerprint(a), ObservedAt: time.Now(), AllowPreservedExit: a.AllowPreservedExit}); e != nil {
			fail("status-unavailable")
			return
		}
		now := time.Now()
		input, e := cfg.LoadWorkerInput(a.UID, o, now)
		if e != nil {
			fail("profile-or-lease-unavailable")
			return
		}
		mode := input.Profile.Preferences.Mode
		lease, leaseErr := rt.DecodeLease(input.Lease)
		if leaseErr != nil || lease.PublicOverlap && !input.Profile.Preferences.NetworkPolicy || lease.PreserveExit != (mode == rt.PreserveExitMode) || (mode != rt.PreserveExitMode && mode != "auto" && mode != "split") || (mode == rt.PreserveExitMode && (!a.AllowPreservedExit || input.Profile.Preferences.AllowFallback)) {
			fail("mode-does-not-authorize-split")
			return
		}
		link := rt.LinkEvidence{Gateway: p.Gateway, MAC: p.MAC, Interface: p.Interface, Source: p.Source, Prefix: p.Prefix, Generation: generation, ObservedAt: started, Stable: true, DefaultTailscale: tunnel, ExitID: exit.ID, ExitIPv4: exit.IPv4, ExitOnline: exit.Online}
		sink.network = network
		if e = controller.Tick(a, input.Profile.Base, input.Profile.Binding, o, link, input.Lease, input.SignedRules, time.Now()); e != nil {
			status("route-not-authorized")
			return
		}
		status("route-active")
	}, func() { fail("stopped") })
	return nil
}
func printWorkerProtocol() {
	fmt.Printf("{\"protocol\":%d,\"build\":%q,\"statusLayout\":%q}\n", rt.Protocol, buildID, rt.StatusLayout)
}

func verifyProvisionV1(path string) error {
	a, e := rt.LoadProvisionCandidate(path)
	if e != nil {
		return e
	}
	o, _, e := identity.ObserveAsUID(a.UID)
	if e != nil {
		return e
	}
	p, e := cfg.LoadWorkerProfile(a.UID, o, time.Now())
	if e != nil {
		return e
	}
	fp, e := rt.ProfileFingerprint(p.Base, p.Binding)
	if p.Preferences.Mode == rt.PreserveExitMode && !a.AllowPreservedExit {
		return errors.New("preserved exit mode not authorized")
	}
	if e != nil || fp != rt.BindingFingerprint(a) {
		return errors.New("provisioning identity or profile changed")
	}
	return nil
}

func verifyLegacyIdleV1(uid uint32) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || uid < 501 {
		return errors.New("root migration check required")
	}
	u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if e != nil || !filepath.IsAbs(u.HomeDir) {
		return errors.New("login home unavailable")
	}
	for _, sub := range []string{"Library", "Library/LaunchAgents", ".local", ".local/state", ".local/state/roamfin", ".local/state/roamfin/auto"} {
		p := filepath.Join(u.HomeDir, sub)
		fi, e := os.Lstat(p)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uid {
			return errors.New("untrusted legacy user directory")
		}
	}
	for _, sub := range []string{"Library/LaunchAgents/io.github.tiezbro.roamfin.agent.plist", ".local/state/roamfin/auto/active", ".local/state/roamfin/auto/managed", ".local/state/roamfin/auto/testing"} {
		if _, e := os.Lstat(filepath.Join(u.HomeDir, sub)); !os.IsNotExist(e) {
			return errors.New("legacy user agent still configured or active")
		}
	}
	return nil
}

// Verify the old and new attestation under root before replacing services.
// A different login, Base ID, account, publisher or role requires a clean,
// independently approved enrollment, not a silent upgrade.
func verifyGenericUpgradeV1(candidate, oldFingerprint string, epoch uint64) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || epoch == 0 || epoch == ^uint64(0) {
		return errors.New("invalid upgrade authority")
	}
	old, e := rt.LoadSystemAttestation()
	if e != nil {
		return e
	}
	next, e := rt.LoadProvisionCandidate(candidate)
	if e != nil {
		return e
	}
	if old.PolicyEpoch != epoch || rt.BindingFingerprint(old) != oldFingerprint || next.PolicyEpoch != epoch+1 || !rt.SameBindingAuthority(old, next) {
		return errors.New("generic upgrade changes binding authority or baseline")
	}
	return verifyProvisionV1(candidate)
}

// prepareRollbackAttestationV1 retains the archived authority but advances
// the epoch beyond the current installation. It refuses to resurrect an
// older/revoked profile: the current validated profile must still match it.
func prepareRollbackAttestationV1(archive, output string) (string, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return "", errors.New("root maintenance required")
	}
	current, e := rt.LoadSystemAttestation()
	if e != nil {
		return "", e
	}
	previous, e := rt.LoadProvisionCandidate(archive)
	if e != nil {
		return "", e
	}
	if current.PolicyEpoch == ^uint64(0) || previous.PolicyEpoch >= current.PolicyEpoch || !rt.SameBindingAuthority(current, previous) {
		return "", errors.New("archive changes authority or is not an older epoch")
	}
	previous.PolicyEpoch = current.PolicyEpoch + 1
	data, e := json.Marshal(previous)
	if e != nil {
		return "", e
	}
	f, e := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return "", e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	if e = verifyProvisionV1(output); e != nil {
		_ = os.Remove(output)
		return "", errors.New("saved profile no longer matches the archive")
	}
	return rt.BindingFingerprint(previous), nil
}
