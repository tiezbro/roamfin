//go:build darwin

package installplan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
)

var versionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// Package builds but never installs the clean-install candidate. Output is
// exclusive; private staging is removed after the package is assembled.
func Package(p Plan, bundle, output, version string) (string, error) {
	if !filepath.IsAbs(output) || filepath.Ext(output) != ".pkg" || !versionPattern.MatchString(version) {
		return "", errors.New("invalid candidate output or version")
	}
	if _, e := os.Lstat(output); !os.IsNotExist(e) {
		return "", errors.New("candidate destination already exists")
	}
	tmp, e := os.MkdirTemp("", "roamfin-install-candidate-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(tmp)
	stage := filepath.Join(tmp, "scripts")
	if e = os.Mkdir(stage, 0700); e != nil {
		return "", e
	}
	if e = Stage(p, bundle, stage); e != nil {
		return "", e
	}
	built := filepath.Join(tmp, "candidate.pkg")
	cmd := exec.Command("/usr/bin/pkgbuild", "--nopayload", "--identifier", "io.github.tiezbro.roamfin.routes.v1", "--version", version, "--scripts", stage, built)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	if e = cmd.Run(); e != nil {
		return "", errors.New("candidate pkgbuild failed")
	}
	// Publish a complete package without overwriting the chosen destination.
	adjacent, e := os.MkdirTemp(filepath.Dir(output), ".roamfin-package-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(adjacent)
	ready := filepath.Join(adjacent, "ready.pkg")
	if e = copyInput(built, ready, 0600, MaxBinary); e != nil {
		return "", e
	}
	digest, e := HashFile(ready)
	if e != nil {
		return "", e
	}
	if e = os.Link(ready, output); e != nil {
		return "", errors.New("candidate destination unavailable")
	}
	return digest, nil
}
