// Package installplan binds an exact candidate artifact set to an explicit
// local profile. It creates no system state and does not authorize installation.
package installplan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

const Schema = 1
const MaxBinary = 64 << 20

type Artifacts struct {
	WorkerSHA256      string `json:"workerSha256"`
	RouteSHA256       string `json:"routeSha256"`
	AgentSHA256       string `json:"agentSha256"`
	PostinstallSHA256 string `json:"postinstallSha256"`
	PlistSHA256       string `json:"plistSha256"`
	Build             string `json:"build"`
}
type LegacyBaseline struct {
	WorkerSHA256 string `json:"workerSha256"`
	RouteSHA256  string `json:"routeSha256"`
	PlistSHA256  string `json:"plistSha256"`
}
type GenericBaseline struct {
	IdentityDigest string `json:"identityDigest,omitempty"`
	WorkerSHA256   string `json:"workerSha256"`
	RouteSHA256    string `json:"routeSha256"`
	AgentSHA256    string `json:"agentSha256"`
	PlistSHA256    string `json:"plistSha256"`
	Fingerprint    string `json:"bindingFingerprint"`
	Epoch          uint64 `json:"epoch"`
}
type Plan struct {
	Schema      int              `json:"schema"`
	Attestation rt.Attestation   `json:"attestation"`
	Artifacts   Artifacts        `json:"artifacts"`
	Operation   string           `json:"operation"`
	Legacy      *LegacyBaseline  `json:"legacy,omitempty"`
	Generic     *GenericBaseline `json:"generic,omitempty"`
}

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var buildPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,100}$`)

func Build(p config.Profile, o identity.Observation, uid uint32, epoch uint64, artifacts Artifacts, now time.Time) (Plan, error) {
	if p.Validate(uid, o, now) != nil || epoch == 0 || !digestPattern.MatchString(artifacts.WorkerSHA256) || !digestPattern.MatchString(artifacts.RouteSHA256) || !digestPattern.MatchString(artifacts.AgentSHA256) || !digestPattern.MatchString(artifacts.PostinstallSHA256) || !digestPattern.MatchString(artifacts.PlistSHA256) || !buildPattern.MatchString(artifacts.Build) {
		return Plan{}, errors.New("invalid install candidate")
	}
	d, e := rt.BaseDigest(p.Base)
	if e != nil {
		return Plan{}, e
	}
	return Plan{Schema: Schema, Operation: "clean-install", Artifacts: artifacts, Attestation: rt.Attestation{Protocol: rt.Protocol, PolicyEpoch: epoch, UID: uid, BaseID: p.Base.ID, DeviceID: p.Binding.DeviceID, TailnetID: p.Binding.TailnetID, Role: p.Binding.Role, PublisherKey: p.Binding.PublisherKey, BaseDigest: d}}, nil
}
func (p Plan) Digest() (string, error) {
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:]), nil
}
func HashFile(path string) (string, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Size() > MaxBinary {
		return "", errors.New("invalid artifact")
	}
	sum := sha256.New()
	n, e := io.Copy(sum, io.LimitReader(f, MaxBinary+1))
	if e != nil || n > MaxBinary {
		return "", errors.New("artifact too large")
	}
	return fmt.Sprintf("%x", sum.Sum(nil)), nil
}

// Migration pins the exact observed legacy artifacts; it does not authorize
// any replacement or accept a modified/unknown legacy launch descriptor.
func Migration(p Plan, old LegacyBaseline) (Plan, error) {
	if p.Operation != "clean-install" || !digestPattern.MatchString(old.WorkerSHA256) || !digestPattern.MatchString(old.RouteSHA256) || !digestPattern.MatchString(old.PlistSHA256) {
		return Plan{}, errors.New("invalid legacy baseline")
	}
	p.Operation = "migrate-site"
	p.Legacy = &old
	return p, nil
}

func Upgrade(p Plan, old GenericBaseline) (Plan, error) {
	if p.Operation != "clean-install" || old.IdentityDigest != "" && !digestPattern.MatchString(old.IdentityDigest) || old.Epoch == 0 || old.Epoch == ^uint64(0) || p.Attestation.PolicyEpoch != old.Epoch+1 || !digestPattern.MatchString(old.WorkerSHA256) || !digestPattern.MatchString(old.RouteSHA256) || !digestPattern.MatchString(old.AgentSHA256) || !digestPattern.MatchString(old.PlistSHA256) || !digestPattern.MatchString(old.Fingerprint) {
		return Plan{}, errors.New("invalid generic upgrade baseline")
	}
	p.Operation = "upgrade-generic"
	p.Generic = &old
	return p, nil
}
