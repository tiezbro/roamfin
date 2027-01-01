package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/installplan"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func prepareInstall(args []string, out io.Writer, probe identityProbe, now time.Time, operation string) error {
	f := flag.NewFlagSet("prepare-install", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	output := f.String("output", "", "new local installer package")
	change := f.String("identity", "", "confirmed staged identity digest for an installed Base")
	allowPreserve := f.Bool("allow-preserved-exit", false, "explicitly authorize limited split of an existing selected exit; never select or release it")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *output == "" {
		return errors.New("output package path required")
	}
	if *change != "" && operation != "upgrade-generic" {
		return errors.New("staged identities require prepare-upgrade")
	}
	u, o, e := probe()
	if e != nil || !o.Online || u.UID != os.Getuid() {
		return errors.New("local identity unavailable")
	}
	store, e := config.UserStore(u.Home, uint32(u.UID), false)
	if e != nil {
		return e
	}
	var profile config.Profile
	if *change == "" {
		profile, e = store.Load(uint32(u.UID), o, now)
		if e != nil {
			return e
		}
	}
	// The bundled package is clean-install only. Existing installations
	// require a separate migration plan; do not generate a deceptive upgrade.
	if operation == "clean-install" {
		for _, p := range []string{"/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes", "/private/var/db/roamfin", "/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist", "/private/var/db/roamfin-status", "/private/var/run/roamfin", "/private/var/db/roamfin-install-v1.lock", "/private/var/db/roamfin-install-v1.owner", "/private/var/run/roamfin-install-v1.lock"} {
			if _, e := os.Lstat(p); !os.IsNotExist(e) {
				return errors.New("existing installation requires separate migration")
			}
		}
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	resources := filepath.Dir(exe)
	bundle := filepath.Join(resources, "generic-v1")
	var a installplan.Artifacts
	for name, d := range map[string]*string{"worker": &a.WorkerSHA256, "msroute": &a.RouteSHA256, "agent-v2": &a.AgentSHA256, "postinstall": &a.PostinstallSHA256, "worker.plist": &a.PlistSHA256} {
		*d, e = installplan.HashFile(filepath.Join(bundle, name))
		if e != nil {
			return e
		}
	}
	// Read the exact bundled executable's build marker only; protocol-v1
	// is a non-mutating command and starts no worker.
	raw, e := exec.Command(filepath.Join(bundle, "worker"), "protocol-v1").Output()
	if e != nil {
		return errors.New("candidate helper not executable")
	}
	var protocol struct {
		Protocol int    `json:"protocol"`
		Build    string `json:"build"`
	}
	if json.Unmarshal(raw, &protocol) != nil || protocol.Protocol != 1 {
		return errors.New("candidate helper protocol mismatch")
	}
	a.Build = protocol.Build
	version, e := exec.Command("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", filepath.Join(filepath.Dir(resources), "Info.plist")).Output()
	if e != nil {
		return errors.New("candidate application version unavailable")
	}
	epoch := uint64(1)
	var oldGeneric installplan.GenericBaseline
	if operation == "upgrade-generic" {
		w, e := rt.ReadSystemStatus(now)
		if e != nil || w.Epoch == ^uint64(0) {
			return errors.New("existing generic worker status unavailable")
		}
		oldGeneric.Fingerprint = w.BindingFingerprint
		oldGeneric.Epoch = w.Epoch
		epoch = w.Epoch + 1
		if *change != "" {
			profile, e = store.PreparedIdentity(uint32(u.UID), o, w.BindingFingerprint, w.Epoch, *change, now)
			if e != nil {
				return e
			}
			oldGeneric.IdentityDigest = *change
			if *allowPreserve && !w.AllowPreservedExit {
				return errors.New("identity refresh cannot add preserved-exit permission")
			}
			*allowPreserve = w.AllowPreservedExit
		} else if fp, err := rt.ProfileFingerprint(profile.Base, profile.Binding); err != nil || fp != w.BindingFingerprint {
			return errors.New("active profile differs from installed authority; restore the previous profile and review the identity change")
		}
	}
	p, e := installplan.Build(profile, o, uint32(u.UID), epoch, a, now)
	if e != nil {
		return e
	}
	if profile.Preferences.Mode == rt.PreserveExitMode && !*allowPreserve {
		return errors.New("preserved exit mode requires explicit installer authorization; select another mode first")
	}
	p.Attestation.AllowPreservedExit = *allowPreserve
	if operation == "migrate-site" {
		var old installplan.LegacyBaseline
		for path, d := range map[string]*string{"/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin": &old.WorkerSHA256, "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/msroute": &old.RouteSHA256, "/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist": &old.PlistSHA256} {
			*d, e = installplan.HashFile(path)
			if e != nil {
				return errors.New("incomplete legacy baseline")
			}
		}
		legacyPlist, e := installplan.HashFile(filepath.Join(bundle, "legacy-worker.plist"))
		if e != nil || legacyPlist != old.PlistSHA256 {
			return errors.New("unknown legacy launch descriptor; preserve existing service")
		}
		p, e = installplan.Migration(p, old)
		if e != nil {
			return e
		}
	}
	if operation == "upgrade-generic" {
		for path, d := range map[string]*string{"/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin": &oldGeneric.WorkerSHA256, "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/msroute": &oldGeneric.RouteSHA256, "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/agent-v2": &oldGeneric.AgentSHA256, "/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist": &oldGeneric.PlistSHA256} {
			*d, e = installplan.HashFile(path)
			if e != nil {
				return errors.New("incomplete generic installed baseline")
			}
		}
		p, e = installplan.Upgrade(p, oldGeneric)
		if e != nil {
			return e
		}
	}
	digest, e := p.Digest()
	if e != nil {
		return e
	}
	sha, e := installplan.Package(p, bundle, *output, strings.TrimSpace(string(version)))
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "package-prepared-not-installed", "planDigest": digest, "packageSha256": sha, "helperBuild": a.Build})
}

func prepareUninstall(args []string, out io.Writer, probe identityProbe, now time.Time, rollback bool) error {
	f := flag.NewFlagSet("prepare-uninstall", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	output := f.String("output", "", "new maintenance package")
	backup := f.String("backup-id", "", "specific legacy archive identifier")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *output == "" {
		return errors.New("output package path required")
	}
	u, _, _ := probe()
	if u.UID != os.Getuid() || u.UID < 501 {
		return errors.New("local login identity unavailable")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	resources := filepath.Dir(exe)
	bundle := filepath.Join(resources, "generic-v1")
	var a installplan.Artifacts
	for _, v := range []struct {
		Bundled, Installed string
		Digest             *string
	}{
		{"worker", "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin", &a.WorkerSHA256},
		{"msroute", "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/msroute", &a.RouteSHA256},
		{"agent-v2", "/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/agent-v2", &a.AgentSHA256},
		{"worker.plist", "/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist", &a.PlistSHA256},
	} {
		expected, e := installplan.HashFile(filepath.Join(bundle, v.Bundled))
		if e != nil {
			return e
		}
		actual, e := installplan.HashFile(v.Installed)
		if e != nil || actual != expected {
			return errors.New("installed helper differs from this exact candidate; preserve it")
		}
		*v.Digest = expected
	}
	version, e := exec.Command("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", filepath.Join(filepath.Dir(resources), "Info.plist")).Output()
	if e != nil {
		return errors.New("application version unavailable")
	}
	var sha string
	result := "removal-package-prepared-not-installed"
	plan := installplan.Removal{UID: uint32(u.UID), Artifacts: a}
	if rollback {
		sha, e = installplan.RollbackPackage(plan, bundle, *output, strings.TrimSpace(string(version)), *backup)
		result = "rollback-package-prepared-not-installed"
	} else {
		if *backup != "" {
			return errors.New("unexpected backup identifier")
		}
		sha, e = installplan.UninstallPackage(plan, bundle, *output, strings.TrimSpace(string(version)))
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": result, "packageSha256": sha})
}

func listRollbackCandidates(out io.Writer) error {
	ids, err := rt.ReadRollbackInventory(uint32(os.Getuid()))
	if err != nil {
		return errors.New("verified rollback inventory unavailable")
	}
	return json.NewEncoder(out).Encode(ids)
}
