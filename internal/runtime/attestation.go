//go:build darwin || linux

package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The root store is a fixed path, not a setting or environment variable.
// Only an explicitly authorized installer may create it. This package has
// deliberately no operation for creating a root attestation.
const attestationPath = "/private/var/db/roamfin/attestation-v1.json"
const maxAttestation = 16384

func fileOwner(info os.FileInfo, uid uint32, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || info.Mode().Perm()&0022 != 0 {
		return false
	}
	if dir {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && st.Nlink == 1 && info.Mode().Perm()&0077 == 0
}

func readAttestation(path string, owner uint32) (Attestation, error) {
	var a Attestation
	if !filepath.IsAbs(path) {
		return a, errors.New("invalid attestation path")
	}
	parent, e := os.Lstat(filepath.Dir(path))
	if e != nil || !fileOwner(parent, owner, true) {
		return a, errors.New("untrusted attestation directory")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return a, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fileOwner(fi, owner, false) || fi.Size() > maxAttestation {
		return a, errors.New("untrusted attestation file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxAttestation+1))
	if e != nil || len(raw) > maxAttestation || json.Unmarshal(raw, &a) != nil {
		return Attestation{}, errors.New("invalid attestation encoding")
	}
	reencoded, e := json.Marshal(a)
	if e != nil || !bytes.Equal(reencoded, raw) || a.Protocol != Protocol || a.PolicyEpoch == 0 {
		return Attestation{}, errors.New("invalid attestation protocol")
	}
	return a, nil
}

func LoadSystemAttestation() (Attestation, error) {
	// macOS canonical path avoids /var's symlink. Every ancestor is trusted,
	// so no unprivileged user can redirect the root worker to another directory.
	for p := filepath.Dir(attestationPath); ; p = filepath.Dir(p) {
		fi, e := os.Lstat(p)
		if e != nil || !fileOwner(fi, 0, true) {
			return Attestation{}, errors.New("untrusted system attestation path")
		}
		if p == "/" {
			break
		}
	}
	return readAttestation(attestationPath, 0)
}

// LoadProvisionCandidate is only for the root installer. The package
// script and extracted candidate must be root-owned; the user cannot direct
// the live worker to a different attestation file.
func LoadProvisionCandidate(path string) (Attestation, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return Attestation{}, errors.New("root provisioning required")
	}
	return readAttestation(path, 0)
}
