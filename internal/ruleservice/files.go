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
	"strings"
	"syscall"
	"time"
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
	raw, e := readPrivate(f.Dir, "acl.json", 256*1024)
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
	ca, e := readPrivate(dir, "client-ca.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid client CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, nil
}
func LoadClient(dir, endpoint string) (*Client, error) {
	cert, e := readPrivate(dir, "rule-client-cert.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	key, e := readPrivate(dir, "rule-client-key.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, errors.New("invalid device TLS credentials")
	}
	ca, e := readPrivate(dir, "rule-server-ca.pem", 256*1024)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid rule server CA")
	}
	pin, e := readPrivate(dir, "rule-server-pin", 128)
	if e != nil {
		return nil, e
	}
	return NewClient(endpoint, strings.TrimSpace(string(pin)), pool, pair)
}
