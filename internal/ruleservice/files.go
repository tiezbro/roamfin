//go:build darwin || linux

package ruleservice

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

// Files are owned by the rule service's dedicated account. Use a private,
// non-symlink directory, and publish new files by atomic replacement.
func readPrivate(dir, name string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(dir) || filepath.Base(name) != name {
		return nil, errors.New("invalid private file location")
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, errors.New("untrusted publisher directory")
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e = f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > limit {
		return nil, errors.New("untrusted publisher file")
	}
	st := fi.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Getuid()) || st.Nlink != 1 {
		return nil, errors.New("untrusted publisher owner")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("publisher file too large")
	}
	return raw, nil
}

// FileACL deliberately rereads permissions for each request. A corrupt,
// removed or replaced-with-symlink policy cannot silently preserve access.
type FileACL struct{ Dir string }

const maxACLBytes = 256 * 1024

type diskGrant struct {
	Fingerprint string `json:"fingerprint"`
	BaseID      string `json:"baseId"`
	Expires     int64  `json:"expires"`
	Revoked     bool   `json:"revoked"`
}
type diskACL struct {
	Schema int         `json:"schema"`
	Grants []diskGrant `json:"grants"`
}

func (f FileACL) Allowed(fingerprint, base string, now time.Time) bool {
	raw, e := readPrivate(f.Dir, "acl.json", maxACLBytes)
	if e != nil {
		return false
	}
	var d diskACL
	if json.Unmarshal(raw, &d) != nil || d.Schema != 1 || len(d.Grants) > 2048 || d.Grants == nil {
		return false
	}
	encoded, e := json.Marshal(d)
	if e != nil || !bytes.Equal(raw, encoded) {
		return false
	}
	acl := NewACL()
	seen := map[string]bool{}
	for _, g := range d.Grants {
		if seen[g.Fingerprint] || acl.Set(g.Fingerprint, Grant{BaseID: g.BaseID, Expires: time.Unix(g.Expires, 0), Revoked: g.Revoked}) != nil {
			return false
		}
		seen[g.Fingerprint] = true
	}
	return acl.Allowed(fingerprint, base, now)
}

// LoadServerTLS reads the locally provisioned server credential and client CA
// from the private service directory. It never creates or exports credentials.
func LoadServerTLS(dir string) (*tls.Config, error) {
	dir = filepath.Join(dir, "tls-v1")
	cert, e := readPrivate(dir, "server-cert.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	key, e := readPrivate(dir, "server-key.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, errors.New("invalid server TLS credentials")
	}
	ca, e := readPrivate(dir, "ca-cert.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid client CA")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, errors.New("invalid server TLS certificate")
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return nil, errors.New("server TLS certificate not rooted in configured authority")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, nil
}
func atomicPrivate(dir, name string, raw []byte) error {
	if e := privateDir(dir); e != nil {
		return e
	}
	if filepath.Base(name) != name || len(raw) > contract.MaxWire {
		return errors.New("invalid private state")
	}
	// Never overwrite an unexpected symlink, hardlink or non-owned object.
	if _, e := readPrivate(dir, name, contract.MaxWire); e != nil && !os.IsNotExist(e) {
		return e
	}
	f, e := os.CreateTemp(dir, ".private-pending-")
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
	if e = os.Rename(f.Name(), filepath.Join(dir, name)); e != nil {
		return e
	}
	df, e := os.Open(dir)
	if e == nil {
		defer df.Close()
		_ = df.Sync()
	}
	return nil
}
func editACL(dir string, edit func(*diskACL) error) error {
	if e := privateDir(dir); e != nil {
		return e
	}
	lock, e := os.OpenFile(filepath.Join(dir, "acl.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	fi, e := lock.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("untrusted ACL lock")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("ACL busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	d := diskACL{Schema: 1, Grants: []diskGrant{}}
	raw, e := readPrivate(dir, "acl.json", maxACLBytes)
	if e == nil {
		if json.Unmarshal(raw, &d) != nil || d.Schema != 1 || d.Grants == nil {
			return errors.New("invalid existing ACL")
		}
		b, e := json.Marshal(d)
		if e != nil || !bytes.Equal(b, raw) {
			return errors.New("invalid existing ACL")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if e = edit(&d); e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, g := range d.Grants {
		if seen[g.Fingerprint] || !validFingerprint(g.Fingerprint) || g.BaseID == "" || g.Expires <= 0 {
			return errors.New("invalid ACL grant")
		}
		seen[g.Fingerprint] = true
	}
	if len(d.Grants) > 2048 {
		return errors.New("ACL size limit")
	}
	b, e := json.Marshal(d)
	if e != nil {
		return e
	}
	if len(b) > maxACLBytes {
		return errors.New("ACL exceeds read limit")
	}
	return atomicPrivate(dir, "acl.json", b)
}
func updateDiskACL(dir string, g diskGrant) error {
	return editACL(dir, func(d *diskACL) error {
		for i, old := range d.Grants {
			if old.Fingerprint == g.Fingerprint {
				if old.BaseID != g.BaseID {
					return errors.New("device already belongs to another base")
				}
				d.Grants[i] = g
				return nil
			}
		}
		d.Grants = append(d.Grants, g)
		return nil
	})
}
func RevokeDevice(dir, fingerprint, base string) error {
	return editACL(dir, func(d *diskACL) error {
		for i, g := range d.Grants {
			if g.Fingerprint == fingerprint && g.BaseID == base {
				d.Grants[i].Revoked = true
				return nil
			}
		}
		return errors.New("device grant not found")
	})
}
