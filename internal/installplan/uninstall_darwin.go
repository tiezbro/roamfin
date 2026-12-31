//go:build darwin

package installplan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type Removal struct {
	UID       uint32
	Artifacts Artifacts
}

var backupIDPattern = regexp.MustCompile(`^roamfin-(legacy|v1-upgrade)\.[A-Za-z0-9]{8}$`)

func UninstallPackage(p Removal, bundle, output, version string) (string, error) {
	return maintenancePackage(p, bundle, output, version, "")
}
func RollbackPackage(p Removal, bundle, output, version, backupID string) (string, error) {
	if !backupIDPattern.MatchString(backupID) {
		return "", errors.New("invalid backup identifier")
	}
	return maintenancePackage(p, bundle, output, version, backupID)
}
func maintenancePackage(p Removal, bundle, output, version, backupID string) (string, error) {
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
	script := "uninstall"
	identifier := "io.github.tiezbro.roamfin.routes.v1.remove"
	if backupID != "" {
		script = "rollback"
		identifier = "io.github.tiezbro.roamfin.routes.v1.rollback"
		if strings.HasPrefix(backupID, "roamfin-v1-upgrade.") {
			script = "rollback-generic"
			identifier = "io.github.tiezbro.roamfin.routes.v1.rollback-generic"
		}
	}
	if e = copyInput(filepath.Join(bundle, script), filepath.Join(stage, "postinstall"), 0700, MaxBinary); e != nil {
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
	if backupID != "" {
		if e = os.WriteFile(filepath.Join(stage, "backup-id"), []byte(backupID), 0600); e != nil {
			return "", e
		}
		d, e := HashFile(filepath.Join(stage, "backup-id"))
		if e != nil {
			return "", e
		}
		checks.WriteString(d + "  backup-id\n")
		if script == "rollback-generic" {
			if e = copyInput(filepath.Join(bundle, "postinstall"), filepath.Join(stage, "upgrade-postinstall"), 0700, MaxBinary); e != nil {
				return "", e
			}
			d, e = HashFile(filepath.Join(stage, "upgrade-postinstall"))
			if e != nil {
				return "", e
			}
			checks.WriteString(d + "  upgrade-postinstall\n")
		}
	}
	if e = os.WriteFile(filepath.Join(stage, "checksums"), []byte(checks.String()), 0600); e != nil {
		return "", e
	}
	built := filepath.Join(tmp, "remove.pkg")
	cmd := exec.Command("/usr/bin/pkgbuild", "--nopayload", "--identifier", identifier, "--version", version, "--scripts", stage, built)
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
