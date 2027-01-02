//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	gs "github.com/tiezbro/roamfin/internal/gatewayservice"
)

// A transport migration reuses the existing durable installer guard and
// unchanged service definitions. Do not touch publisher keys, caches, TLS
// archives, firewall, Tailscale, OpenClash or the dedicated login.
func rootBytes(path string, max int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("unsafe installed file")
	}
	return readBounded(path, max)
}
func archivedTransaction(task string) string { return txnDir + "-archive-" + task }
func planAt(dir string) (gs.InstallPlan, error) {
	if e := rootDirectory(dir); e != nil {
		return gs.InstallPlan{}, e
	}
	raw, e := rootBytes(dir+"/plan.json", 32768)
	if e != nil {
		return gs.InstallPlan{}, e
	}
	return gs.DecodePlan(raw)
}
func checkedCommit(dir string) (gs.InstallPlan, error) {
	p, e := planAt(dir)
	if e != nil {
		return p, e
	}
	raw, e := rootBytes(dir+"/committed", 128)
	if e != nil || string(raw) != p.Task {
		return p, errors.New("gateway has no committed receipt")
	}
	return p, nil
}

// An interrupted upgrade may not license another action. A rolled-back one
// resolves to its exact previous committed receipt for another review.
func activeCommit() (gs.InstallPlan, string, error) {
	p, e := checkedCommit(txnDir)
	if e == nil {
		return p, txnDir, nil
	}
	current, e := planAt(txnDir)
	if e != nil || current.Previous == nil {
		return gs.InstallPlan{}, "", errors.New("no verified previous gateway")
	}
	marker, e := rootBytes(txnDir+"/rolled-back", 128)
	if e != nil || string(marker) != current.Task {
		return gs.InstallPlan{}, "", errors.New("gateway transaction not terminal")
	}
	dir := archivedTransaction(current.Previous.Task)
	p, e = checkedCommit(dir)
	if e != nil {
		return p, "", e
	}
	digest, _ := p.Digest()
	if digest != current.Previous.Digest {
		return p, "", errors.New("previous gateway receipt mismatch")
	}
	return p, dir, nil
}
func installedFileHashes(p gs.InstallPlan) ([]byte, []byte, error) {
	cfg, e := rootBytes(gs.ConfigPath, 16384)
	if e != nil {
		return nil, nil, e
	}
	want, _ := json.Marshal(p.Config)
	image, e := rootBytes(gs.Binary, 32<<20)
	if e != nil || !bytes.Equal(cfg, want) || hashBytes(image) != p.Artifact {
		return nil, nil, errors.New("installed gateway differs from committed receipt")
	}
	return image, cfg, nil
}
func serviceDefinitions(p gs.InstallPlan) ([]gs.ServiceFile, error) {
	files, e := gs.ServiceFiles(p.Manager, p.Config.Source)
	if e != nil {
		return nil, e
	}
	for _, f := range files {
		raw, e := rootBytes(unitPath(p.Manager, f.Name), 65536)
		if e != nil || !bytes.Equal(raw, []byte(f.Contents)) {
			return nil, errors.New("gateway service definition changed")
		}
	}
	return files, nil
}
func upgradeBaseline(p gs.InstallPlan) (gs.InstallPlan, []byte, []byte, error) {
	old, _, e := activeCommit()
	if e != nil {
		return old, nil, nil, e
	}
	if p.Previous == nil || old.Task != p.Previous.Task || old.Artifact != p.Previous.Artifact || old.Manager != p.Manager || old.Arch != p.Arch || !gs.TransportUpgrade(old.Config, p.Config) {
		return old, nil, nil, errors.New("gateway migration scope changed")
	}
	digest, _ := old.Digest()
	if digest != p.Previous.Digest {
		return old, nil, nil, errors.New("gateway baseline receipt changed")
	}
	image, cfg, e := installedFileHashes(old)
	if e != nil || hashBytes(cfg) != p.Previous.ConfigSHA {
		return old, nil, nil, errors.New("gateway predecessor hashes changed")
	}
	if _, e = serviceDefinitions(old); e != nil {
		return old, nil, nil, e
	}
	guard := guardFile(p.Manager)
	raw, e := rootBytes(unitPath(p.Manager, guard.Name), 65536)
	if e != nil || !bytes.Equal(raw, []byte(guard.Contents)) {
		return old, nil, nil, errors.New("gateway recovery definition changed")
	}
	return old, image, cfg, nil
}

// Replace an exact expected file atomically; a repeated rollback is harmless.
// An unknown hash never gets overwritten.
func replaceExact(path string, want []byte, oldHash, newHash string, mode os.FileMode, task string) error {
	raw, e := rootBytes(path, 32<<20)
	if e != nil {
		return e
	}
	got := hashBytes(raw)
	if got == newHash {
		return nil
	}
	if got != oldHash || hashBytes(want) != newHash {
		return errors.New("unexpected gateway file baseline")
	}
	tmp := filepath.Join(filepath.Dir(path), ".roamfin-transport-"+task+"-"+filepath.Base(path))
	if !absent(tmp) {
		b, e := rootBytes(tmp, 32<<20)
		if e != nil || hashBytes(b) != newHash {
			return errors.New("unexpected transport staging file")
		}
	} else if e = writeNew(tmp, want, mode); e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func knownGatewayFiles(p gs.InstallPlan, allowCandidate bool) error {
	cfg, _ := json.Marshal(p.Config)
	for _, v := range []struct{ path, prior, next string }{{gs.Binary, p.Previous.Artifact, p.Artifact}, {gs.ConfigPath, p.Previous.ConfigSHA, hashBytes(cfg)}} {
		raw, e := rootBytes(v.path, 32<<20)
		if e != nil {
			return e
		}
		d := hashBytes(raw)
		if d != v.prior && (!allowCandidate || d != v.next) {
			return errors.New("unexpected gateway files; no service stop")
		}
	}
	return nil
}
func (l *LinuxInstaller) installUpgrade(p gs.InstallPlan) error {
	if e := knownGatewayFiles(p, false); e != nil {
		return e
	}
	oldImage, e := rootBytes(txnDir+"/previous-binary", 32<<20)
	if e != nil || hashBytes(oldImage) != p.Previous.Artifact {
		return errors.New("migration binary backup unavailable")
	}
	oldConfig, e := rootBytes(txnDir+"/previous-config", 16384)
	if e != nil || hashBytes(oldConfig) != p.Previous.ConfigSHA {
		return errors.New("migration config backup unavailable")
	}
	files, e := serviceDefinitions(p)
	if e != nil {
		return e
	}
	for i := len(files) - 1; i >= 0; i-- {
		if e = unitOp(l.ctx, p.Manager, files[i].Name, "stop"); e != nil {
			return e
		}
	}
	if e = replaceExact(gs.Binary, l.image, p.Previous.Artifact, p.Artifact, 0755, p.Task); e != nil {
		return e
	}
	cfg, _ := json.Marshal(p.Config)
	return replaceExact(gs.ConfigPath, cfg, p.Previous.ConfigSHA, hashBytes(cfg), 0644, p.Task)
}
func rollbackUpgrade(ctx context.Context, p gs.InstallPlan) error {
	if e := knownGatewayFiles(p, true); e != nil {
		return e
	}
	oldImage, e := rootBytes(txnDir+"/previous-binary", 32<<20)
	if e != nil || hashBytes(oldImage) != p.Previous.Artifact {
		return errors.New("migration binary recovery unavailable")
	}
	oldConfig, e := rootBytes(txnDir+"/previous-config", 16384)
	if e != nil || hashBytes(oldConfig) != p.Previous.ConfigSHA {
		return errors.New("migration config recovery unavailable")
	}
	files, e := serviceDefinitions(p)
	if e != nil {
		return e
	}
	newConfig, _ := json.Marshal(p.Config)
	for i := len(files) - 1; i >= 0; i-- {
		if e = unitOp(ctx, p.Manager, files[i].Name, "stop"); e != nil {
			return e
		}
	}
	if e = replaceExact(gs.ConfigPath, oldConfig, hashBytes(newConfig), p.Previous.ConfigSHA, 0644, p.Task+"-rollback"); e != nil {
		return e
	}
	if e = replaceExact(gs.Binary, oldImage, p.Artifact, p.Previous.Artifact, 0755, p.Task+"-rollback"); e != nil {
		return e
	}
	for _, f := range files {
		if e = unitOp(ctx, p.Manager, f.Name, "start"); e != nil {
			return e
		}
	}
	if absent(txnDir + "/rolled-back") {
		return writeNew(txnDir+"/rolled-back", []byte(p.Task), 0600)
	}
	return nil
}

// Snapshot exact old committed files and receipt before the existing guard
// is armed. No serving component changes until Arm succeeds.
func (l *LinuxInstaller) archiveUpgrade(p gs.InstallPlan) (string, []byte, []byte, error) {
	// Hold the exact old transaction lock across its atomic archival and
	// the new installation. A second migration cannot claim this predecessor.
	lock, e := os.OpenFile(txnDir+"/lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", nil, nil, e
	}
	fi, e := lock.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Sys().(*syscall.Stat_t).Nlink != 1 || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return "", nil, nil, errors.New("gateway migration lock unavailable")
	}
	l.priorLock = lock
	_, image, cfg, e := upgradeBaseline(p)
	if e != nil {
		return "", nil, nil, e
	}
	current, e := planAt(txnDir)
	if e != nil {
		return "", nil, nil, e
	}
	archive := archivedTransaction(current.Task)
	if !absent(archive) {
		return "", nil, nil, errors.New("gateway archive already exists")
	}
	guard := guardFile(p.Manager)
	// The previous committed/rolled-back guard is inert. Reuse its unit, not
	// its process or executable.
	if e = unitOp(l.ctx, p.Manager, guard.Name, "stop"); e != nil {
		return "", nil, nil, e
	}
	if e = unitOp(l.ctx, p.Manager, guard.Name, "disable"); e != nil {
		return "", nil, nil, e
	}
	if e = os.Rename(txnDir, archive); e != nil {
		return "", nil, nil, e
	}
	parent, e := os.Open(filepath.Dir(txnDir))
	if e != nil {
		return archive, nil, nil, e
	}
	e = parent.Sync()
	parent.Close()
	return archive, image, cfg, e
}

// Before acknowledgement, the previous service never changed. Restore only
// our transaction metadata if the independent guard did not arm.
func restoreUnarmed(ctx context.Context, p gs.InstallPlan, archive string, created os.FileInfo) {
	if archive == "" {
		return
	}
	guard := guardFile(p.Manager)
	if unitOp(ctx, p.Manager, guard.Name, "stop") != nil {
		return
	}
	_ = unitOp(ctx, p.Manager, guard.Name, "disable")
	if !absent(txnDir) {
		current, err := os.Lstat(txnDir)
		if err != nil || created == nil || !os.SameFile(created, current) {
			return
		}
		failed := archivedTransaction(p.Task)
		if !absent(failed) || os.Rename(txnDir, failed) != nil {
			return
		}
	}
	_ = os.Rename(archive, txnDir)
}
