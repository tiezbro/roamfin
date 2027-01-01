//go:build darwin || linux

package runtime

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"syscall"
)

// The archive store remains root-private. The current worker publishes only
// opaque, same-login archive identifiers, never a path or archive contents.
// This list grants no authority; the maintenance installer re-verifies every
// archive and its login, digest, current binding and epoch.
const rollbackInventoryName = "rollback-inventory-v1.json"

var rollbackID = regexp.MustCompile(`^roamfin-(legacy|v1-upgrade)\.[A-Za-z0-9]{8}$`)

type rollbackInventory struct {
	UID        uint32   `json:"uid"`
	Candidates []string `json:"candidates"`
}

func archiveLogin(dir string, owner uint32) (uint32, error) {
	if err := rootDir(dir, owner); err != nil {
		return 0, err
	}
	manifest, err := os.Lstat(filepath.Join(dir, "baseline.sha256"))
	if err != nil || !fileOwner(manifest, owner, false) {
		return 0, errors.New("untrusted archive manifest")
	}
	f, err := os.OpenFile(filepath.Join(dir, "login-uid"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fileOwner(fi, owner, false) || fi.Size() > 10 {
		return 0, errors.New("untrusted archive login")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 11))
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(string(raw), 10, 32)
	if err != nil || n < 501 {
		return 0, errors.New("invalid archive login")
	}
	return uint32(n), nil
}

func collectRollbackInventory(root string, owner, login uint32) (rollbackInventory, error) {
	out := rollbackInventory{UID: login, Candidates: []string{}}
	if login < 501 {
		return out, errors.New("invalid rollback inventory login")
	}
	if err := rootDir(root, owner); err != nil {
		return out, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !rollbackID.MatchString(entry.Name()) {
			continue
		}
		if uid, err := archiveLogin(filepath.Join(root, entry.Name()), owner); err == nil && uid == login {
			out.Candidates = append(out.Candidates, entry.Name())
		}
	}
	sort.Strings(out.Candidates)
	if len(out.Candidates) > 256 {
		return out, errors.New("rollback inventory too large")
	}
	return out, nil
}

func PublishRollbackInventory(login uint32) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root worker required")
	}
	if err := rootDir(filepath.Dir(systemStatusDir), 0); err != nil {
		return err
	}
	list, err := collectRollbackInventory("/private/var/backups", 0, login)
	if err != nil {
		return err
	}
	return rootWrite(systemStatusDir, rollbackInventoryName, 0, true, list)
}

func readRollbackInventory(dir string, owner, login uint32) ([]string, error) {
	var list rollbackInventory
	if err := rootRead(dir, rollbackInventoryName, owner, true, &list); err != nil {
		return nil, err
	}
	if list.UID != login || login < 501 || list.Candidates == nil || len(list.Candidates) > 256 {
		return nil, errors.New("rollback inventory identity mismatch")
	}
	for i, id := range list.Candidates {
		if !rollbackID.MatchString(id) || (i > 0 && list.Candidates[i-1] >= id) {
			return nil, errors.New("invalid rollback inventory")
		}
	}
	return list.Candidates, nil
}

func ReadRollbackInventory(login uint32) ([]string, error) {
	if login != uint32(os.Getuid()) {
		return nil, errors.New("rollback inventory login mismatch")
	}
	dir, err := statusDir(systemStatusDir, legacyStatusDir, 0)
	if err != nil {
		return nil, err
	}
	return readRollbackInventory(dir, 0, login)
}
