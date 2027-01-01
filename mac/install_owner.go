//go:build darwin || linux

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const installOwnerFile = "/private/var/db/roamfin-install-v1.owner"
const maxInstallOwner = 8192

// claimOwnerAt publishes a fully written, fsynced owner receipt by an atomic
// no-replacement link. The caller never starts a controller before this
// receipt exists. A failed fsync after linking retains the marker, fail closed.
func claimOwnerAt(path string, uid uint32, raw []byte) error {
	if !filepath.IsAbs(path) || len(raw) == 0 || len(raw) > maxInstallOwner {
		return errors.New("invalid installation receipt")
	}
	dir := filepath.Dir(path)
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uid {
		return errors.New("untrusted installation receipt directory")
	}
	f, e := os.CreateTemp(dir, ".roamfin-owner-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Link(f.Name(), path); e != nil {
		return errors.New("installation owner already recorded")
	}
	// On a crash before removing the temporary name, both links refer to the
	// same root-owned, completely written inode in this trusted directory.
	if e = os.Remove(f.Name()); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

func claimInstallOwner(r io.Reader) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root transaction required")
	}
	raw, e := io.ReadAll(io.LimitReader(r, maxInstallOwner+1))
	if e != nil || len(raw) > maxInstallOwner {
		return errors.New("invalid owner receipt")
	}
	fields := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	names := []string{"pid", "start", "command", "boot", "binding", "build", "operation"}
	if len(fields) != len(names) {
		return errors.New("invalid owner fields")
	}
	values := map[string]string{}
	for i, key := range names {
		prefix := key + "="
		if !strings.HasPrefix(fields[i], prefix) || len(fields[i]) <= len(prefix) || strings.ContainsRune(fields[i], 0) {
			return errors.New("invalid owner field")
		}
		values[key] = strings.TrimPrefix(fields[i], prefix)
	}
	pid, e := strconv.Atoi(values["pid"])
	if e != nil || pid <= 1 || pid != os.Getppid() {
		return errors.New("installation parent identity changed")
	}
	if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(values["binding"]) || !regexp.MustCompile("^[A-Za-z0-9._+-]{1,128}$").MatchString(values["build"]) {
		return errors.New("invalid owner binding or build")
	}
	switch values["operation"] {
	case "clean-install", "migrate-site", "upgrade-generic", "uninstall-generic", "rollback-legacy":
	default:
		return errors.New("unknown install operation")
	}
	return claimOwnerAt(installOwnerFile, 0, raw)
}
