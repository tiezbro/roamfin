//go:build darwin

package installplan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type Removal struct {
	UID       uint32
	Artifacts Artifacts
}

func UninstallPackage(p Removal, bundle, output, version string) (string, error) {
	if p.UID < 501 || !filepath.IsAbs(output) || filepath.Ext(output) != ".pkg" || !versionPattern.MatchString(version) {
		return "", errors.New("invalid removal plan")
	}
	if _, e := os.Lstat(output); !os.IsNotExist(e) {
		return "", errors.New("output already exists")
	}
	tmp, e := os.MkdirTemp("", "roamfin-remove-candidate-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(tmp)
	stage := filepath.Join(tmp, "scripts")
	if e = os.Mkdir(stage, 0700); e != nil {
		return "", e
	}
	if e = copyInput(filepath.Join(bundle, "uninstall"), filepath.Join(stage, "postinstall"), 0700, MaxBinary); e != nil {
		return "", e
	}
	if e = os.WriteFile(filepath.Join(stage, "login-uid"), []byte(strconv.FormatUint(uint64(p.UID), 10)), 0600); e != nil {
		return "", e
	}
	var checks strings.Builder
	for _, v := range []struct{ Name, Hash string }{{"worker", p.Artifacts.WorkerSHA256}, {"msroute", p.Artifacts.RouteSHA256}, {"agent-v2", p.Artifacts.AgentSHA256}, {"worker.plist", p.Artifacts.PlistSHA256}} {
		if !digestPattern.MatchString(v.Hash) {
			return "", errors.New("invalid expected installed artifact")
		}
		checks.WriteString(v.Hash + "  " + v.Name + "\n")
	}
	uidHash, e := HashFile(filepath.Join(stage, "login-uid"))
	if e != nil {
		return "", e
	}
	checks.WriteString(uidHash + "  login-uid\n")
	if e = os.WriteFile(filepath.Join(stage, "checksums"), []byte(checks.String()), 0600); e != nil {
		return "", e
	}
	built := filepath.Join(tmp, "remove.pkg")
	cmd := exec.Command("/usr/bin/pkgbuild", "--nopayload", "--identifier", "io.github.tiezbro.roamfin.routes.v1.remove", "--version", version, "--scripts", stage, built)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	if e = cmd.Run(); e != nil {
		return "", errors.New("removal package build failed")
	}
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
