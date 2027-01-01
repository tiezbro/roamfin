package installplan

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func copyInput(src, dst string, mode os.FileMode, limit int64) error {
	in, e := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer in.Close()
	fi, e := in.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Size() > limit {
		return errors.New("invalid package input")
	}
	out, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	n, e := io.Copy(out, io.LimitReader(in, limit+1))
	if e != nil || n > limit {
		out.Close()
		return errors.New("package input too large")
	}
	return out.Close()
}

// Stage copies only known resource filenames from the bundled directory,
// writes the plan's exact attestation, and binds every executable/data file
// to a checksum. Caller uses a fresh private staging directory.
func Stage(p Plan, bundle, stage string) error {
	if p.Schema != Schema || (p.Operation != "clean-install" && p.Operation != "migrate-site" && p.Operation != "upgrade-generic") || p.Attestation.UID < 501 || p.Attestation.Protocol != rt.Protocol {
		return errors.New("invalid candidate plan")
	}
	if !filepath.IsAbs(bundle) || !filepath.IsAbs(stage) {
		return errors.New("absolute package directories required")
	}
	fi, e := os.Lstat(stage)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("stage directory must be private")
	}
	children, e := os.ReadDir(stage)
	if e != nil || len(children) != 0 {
		return errors.New("stage directory must be empty")
	}
	for _, name := range []string{"worker", "msroute", "agent-v2", "postinstall", "worker.plist"} {
		mode := os.FileMode(0600)
		if name != "worker.plist" {
			mode = 0700
		}
		if e = copyInput(filepath.Join(bundle, name), filepath.Join(stage, name), mode, MaxBinary); e != nil {
			return e
		}
	}
	for name, expected := range map[string]string{"worker": p.Artifacts.WorkerSHA256, "msroute": p.Artifacts.RouteSHA256, "agent-v2": p.Artifacts.AgentSHA256, "postinstall": p.Artifacts.PostinstallSHA256, "worker.plist": p.Artifacts.PlistSHA256} {
		d, e := HashFile(filepath.Join(stage, name))
		if e != nil || d != expected {
			return errors.New("candidate artifact changed")
		}
	}
	raw, e := json.Marshal(p.Attestation)
	if e != nil {
		return e
	}
	for name, contents := range map[string][]byte{"attestation.json": raw, "login-uid": []byte(strconv.FormatUint(uint64(p.Attestation.UID), 10)), "binding-fingerprint": []byte(rt.BindingFingerprint(p.Attestation)), "operation": []byte(p.Operation), "helper-build": []byte(p.Artifacts.Build)} {
		if e = os.WriteFile(filepath.Join(stage, name), contents, 0600); e != nil {
			return e
		}
	}
	var checksums strings.Builder
	names := []string{"worker", "msroute", "agent-v2", "worker.plist", "attestation.json", "login-uid", "binding-fingerprint", "operation", "helper-build"}
	if p.Operation == "migrate-site" {
		if p.Legacy == nil || !digestPattern.MatchString(p.Legacy.WorkerSHA256) || !digestPattern.MatchString(p.Legacy.RouteSHA256) || !digestPattern.MatchString(p.Legacy.PlistSHA256) {
			return errors.New("missing legacy baseline")
		}
		raw := p.Legacy.WorkerSHA256 + "  worker\n" + p.Legacy.RouteSHA256 + "  msroute\n" + p.Legacy.PlistSHA256 + "  worker.plist\n"
		if e = os.WriteFile(filepath.Join(stage, "migration-baseline"), []byte(raw), 0600); e != nil {
			return e
		}
		names = append(names, "migration-baseline")
	}
	if p.Operation == "upgrade-generic" {
		old := p.Generic
		if old == nil || old.Epoch == 0 || p.Attestation.PolicyEpoch != old.Epoch+1 || !digestPattern.MatchString(old.Fingerprint) {
			return errors.New("invalid upgrade baseline")
		}
		if old.IdentityDigest != "" {
			if !digestPattern.MatchString(old.IdentityDigest) {
				return errors.New("invalid identity digest")
			}
			if e = os.WriteFile(filepath.Join(stage, "identity-change"), []byte(old.IdentityDigest), 0600); e != nil {
				return e
			}
			names = append(names, "identity-change")
		}
		var b strings.Builder
		for n, d := range map[string]string{"worker": old.WorkerSHA256, "msroute": old.RouteSHA256, "agent-v2": old.AgentSHA256, "worker.plist": old.PlistSHA256} {
			if !digestPattern.MatchString(d) {
				return errors.New("invalid upgrade artifact")
			}
			b.WriteString(d + "  " + n + "\n")
		}
		for n, raw := range map[string][]byte{"upgrade-baseline": []byte(b.String()), "old-fingerprint": []byte(old.Fingerprint), "old-epoch": []byte(strconv.FormatUint(old.Epoch, 10))} {
			if e = os.WriteFile(filepath.Join(stage, n), raw, 0600); e != nil {
				return e
			}
			names = append(names, n)
		}
	}
	for _, name := range names {
		d, e := HashFile(filepath.Join(stage, name))
		if e != nil {
			return e
		}
		checksums.WriteString(d + "  " + name + "\n")
	}
	return os.WriteFile(filepath.Join(stage, "checksums"), []byte(checksums.String()), 0600)
}
