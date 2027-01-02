package gatewayservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

const MaxPlanAge = 30 * time.Minute
const GuardDuration = 3 * time.Minute

// InstallPlan is the exact clean-install proposal. It binds the selected
// binary, host observation, service manager and validated configuration.
type InstallPlan struct {
	Schema   int              `json:"schema"`
	Task     string           `json:"taskId"`
	Manager  string           `json:"manager"`
	Arch     string           `json:"architecture"`
	Target   string           `json:"targetFingerprint"`
	Artifact string           `json:"artifactSHA256"`
	Config   Config           `json:"config"`
	Issued   int64            `json:"issued"`
	Expires  int64            `json:"expires"`
	Previous *GatewayBaseline `json:"previous,omitempty"`
}

// GatewayBaseline pins the already committed installation. Migration changes
// only the rule transport, not the Base, source, publisher or service account.
type GatewayBaseline struct {
	Task      string `json:"taskId"`
	Digest    string `json:"planDigest"`
	Artifact  string `json:"artifactSHA256"`
	ConfigSHA string `json:"configSHA256"`
}

func TransportUpgrade(old, next Config) bool {
	return old.Validate() == nil && next.Validate() == nil && !old.TeamTransport() && next.TeamTransport() && next.ProfileEndpoint == "" &&
		func() bool {
			n := next
			n.Endpoint = strings.Replace(n.Endpoint, "http://", "https://", 1)
			return n == old
		}()
}
func NewTransportUpgrade(old InstallPlan, manager, arch, target, artifact string, c Config, now time.Time) (InstallPlan, error) {
	if old.Validate() != nil || old.Manager != manager || old.Arch != arch || !TransportUpgrade(old.Config, c) {
		return InstallPlan{}, errors.New("upgrade changes gateway authority or scope")
	}
	p, e := NewInstallPlan(manager, arch, target, artifact, c, now)
	if e != nil {
		return p, e
	}
	digest, _ := old.Digest()
	config, _ := json.Marshal(old.Config)
	h := sha256.Sum256(config)
	p.Previous = &GatewayBaseline{Task: old.Task, Digest: digest, Artifact: old.Artifact, ConfigSHA: hex.EncodeToString(h[:])}
	return p, p.Validate()
}

func hashValid(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == v
}
func NewInstallPlan(manager, arch, target, artifact string, c Config, now time.Time) (InstallPlan, error) {
	id, e := contract.NewID()
	if e != nil {
		return InstallPlan{}, e
	}
	p := InstallPlan{Schema: 1, Task: id, Manager: manager, Arch: arch, Target: target, Artifact: artifact, Config: c, Issued: now.Unix(), Expires: now.Add(MaxPlanAge).Unix()}
	return p, p.Validate()
}
func (p InstallPlan) Validate() error {
	if p.Schema != 1 || !basePattern.MatchString(p.Task) || !hashValid(p.Target) || !hashValid(p.Artifact) || (p.Manager != "systemd" && p.Manager != "procd") || (p.Arch != "amd64" && p.Arch != "arm64") || p.Issued <= 0 || p.Expires <= p.Issued || p.Expires-p.Issued > int64(MaxPlanAge/time.Second) {
		return errors.New("invalid gateway installation plan")
	}
	if p.Previous != nil && (!basePattern.MatchString(p.Previous.Task) || p.Previous.Task == p.Task || !hashValid(p.Previous.Digest) || !hashValid(p.Previous.Artifact) || !hashValid(p.Previous.ConfigSHA) || !p.Config.TeamTransport() || p.Config.ProfileEndpoint != "") {
		return errors.New("invalid rules-only transport migration baseline")
	}
	return p.Config.Validate()
}
func (p InstallPlan) Digest() (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
func DecodePlan(raw []byte) (InstallPlan, error) {
	var p InstallPlan
	if len(raw) == 0 || len(raw) > 32768 || json.Unmarshal(raw, &p) != nil {
		return p, errors.New("invalid installation plan")
	}
	b, e := json.Marshal(p)
	if e != nil || !bytes.Equal(raw, b) {
		return InstallPlan{}, errors.New("noncanonical installation plan")
	}
	return p, p.Validate()
}
func (p InstallPlan) Authorize(digest, manager, arch, target, artifact string, now time.Time) error {
	d, e := p.Digest()
	if e != nil || d != digest || p.Manager != manager || p.Arch != arch || p.Target != target || p.Artifact != artifact || now.Unix() < p.Issued || now.Unix() >= p.Expires {
		return errors.New("gateway plan, target, artifact or approval changed")
	}
	return nil
}

type InstallOps interface {
	// Arm must start a separate manager-supervised guard and attest that it
	// is independently alive before any service or publisher mutation.
	Arm(InstallPlan, time.Time) error
	Install(InstallPlan) error
	Start(InstallPlan) error
	Verify(InstallPlan, time.Time) error
	Enable(InstallPlan) error
	Commit(InstallPlan) error
	Rollback(InstallPlan) error
}

// ExecuteClean performs no mutation until exact approval and independent
// recovery are confirmed. The adapter must implement durable ownership,
// atomic commit/rollback and manager-specific containment.
func ExecuteClean(p InstallPlan, digest, manager, arch, target, artifact string, clock func() time.Time, ops InstallOps) error {
	if clock == nil || ops == nil {
		return errors.New("missing installation context")
	}
	now := clock()
	if e := p.Authorize(digest, manager, arch, target, artifact, now); e != nil {
		return e
	}
	deadline := now.Add(GuardDuration)
	if e := ops.Arm(p, deadline); e != nil {
		return errors.New("independent rollback guard not armed")
	}
	rollback := func() error {
		if e := ops.Rollback(p); e != nil {
			return errors.New("install failed; independent recovery must be checked")
		}
		return errors.New("install failed and rolled back")
	}
	for _, step := range []func(InstallPlan) error{ops.Install, ops.Start} {
		if !clock().Before(deadline) || step(p) != nil {
			return rollback()
		}
	}
	if !clock().Before(deadline) || ops.Verify(p, deadline) != nil || !clock().Before(deadline) || ops.Enable(p) != nil || !clock().Before(deadline) || ops.Commit(p) != nil {
		return rollback()
	}
	return nil
}
