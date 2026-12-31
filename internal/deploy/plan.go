// Package deploy implements task planning and transactional orchestration.
// It has no SSH or installer backend. An adapter must independently verify
// and implement each allowlisted step; unimplemented operations fail closed.
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

const Schema = 1
const MaxApprovalAge = 30 * time.Minute

type State string

const (
	Ready   State = "ready"
	Missing State = "missing"
	Unknown State = "unknown"
)

type Component string

const (
	LocalAgent      Component = "local-agent"
	LocalWorker     Component = "local-worker"
	RemoteExit      Component = "remote-exit"
	RemoteEngine    Component = "remote-engine"
	RemotePublisher Component = "remote-publisher"
)

type Action string

const (
	Reuse   Action = "reuse"
	Install Action = "install"
	Blocked Action = "blocked"
)

type Scope string

const (
	Local  Scope = "local"
	Router Scope = "router"
	Exit   Scope = "exit"
)

// Targets contain opaque, previously verified identity fingerprints, not
// commands, host aliases, credentials, or user-provided script text.
type Target struct {
	Scope    Scope  `json:"scope"`
	Identity string `json:"identity"`
}
type Inventory struct {
	Local      Target
	Router     Target
	Exit       Target
	Separate   bool
	Components map[Component]State
	// A remote change requires explicit capability to recover even when the
	// management SSH connection is lost. Unknown capability is false.
	RemoteRollback bool
}
type Step struct {
	Component Component `json:"component"`
	Target    Target    `json:"target"`
	Action    Action    `json:"action"`
}
type Plan struct {
	Schema int           `json:"schema"`
	TaskID string        `json:"taskId"`
	BaseID string        `json:"baseId"`
	UID    uint32        `json:"uid"`
	Role   contract.Role `json:"role"`
	Steps  []Step        `json:"steps"`
}

var generatedID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

func allowedRole(r contract.Role) bool {
	return r == contract.Administrator || r == contract.TeamMember || r == contract.SharedExit
}
func targetFor(c Component, inv Inventory) Target {
	switch c {
	case LocalAgent, LocalWorker:
		return inv.Local
	case RemoteExit:
		if inv.Separate {
			return inv.Exit
		}
		return inv.Router
	default:
		return inv.Router
	}
}
func BuildPlan(taskID, baseID string, uid uint32, role contract.Role, inv Inventory) (Plan, error) {
	p := Plan{Schema: Schema, TaskID: taskID, BaseID: baseID, UID: uid, Role: role}
	if !generatedID.MatchString(taskID) || !generatedID.MatchString(baseID) || uid < 501 || !allowedRole(role) {
		return Plan{}, errors.New("invalid task owner")
	}
	if inv.Local.Scope != Local || !fingerprint.MatchString(inv.Local.Identity) {
		return Plan{}, errors.New("unverified local identity")
	}
	components := []Component{LocalWorker, LocalAgent}
	if role == contract.Administrator {
		if inv.Router.Scope != Router || !fingerprint.MatchString(inv.Router.Identity) || inv.Separate && (inv.Exit.Scope != Exit || !fingerprint.MatchString(inv.Exit.Identity) || inv.Exit.Identity == inv.Router.Identity) {
			return Plan{}, errors.New("unverified management target")
		}
		components = append([]Component{RemoteEngine, RemoteExit, RemotePublisher}, components...)
	}
	for _, c := range components {
		t := targetFor(c, inv)
		action := Blocked
		switch inv.Components[c] {
		case Ready:
			action = Reuse
		case Missing:
			// Engine is an existing external dependency, not something
			// this version may install/replace from an unknown source.
			if c != RemoteEngine && (t.Scope == Local || inv.RemoteRollback) {
				action = Install
			}
		}
		p.Steps = append(p.Steps, Step{c, t, action})
	}
	return p, p.Validate()
}
func (p Plan) Validate() error {
	if p.Schema != Schema || !generatedID.MatchString(p.TaskID) || !generatedID.MatchString(p.BaseID) || p.UID < 501 || !allowedRole(p.Role) {
		return errors.New("invalid plan")
	}
	expected := []Component{LocalWorker, LocalAgent}
	if p.Role == contract.Administrator {
		expected = append([]Component{RemoteEngine, RemoteExit, RemotePublisher}, expected...)
	}
	if len(p.Steps) != len(expected) {
		return errors.New("unexpected steps")
	}
	var local, router, exit string
	for i, s := range p.Steps {
		if s.Component != expected[i] || !fingerprint.MatchString(s.Target.Identity) || (s.Action != Install && s.Action != Reuse && s.Action != Blocked) {
			return errors.New("invalid plan step")
		}
		switch s.Component {
		case LocalAgent, LocalWorker:
			if s.Target.Scope != Local || local != "" && local != s.Target.Identity {
				return errors.New("local target changed")
			}
			local = s.Target.Identity
		case RemoteEngine, RemotePublisher:
			if s.Target.Scope != Router || router != "" && router != s.Target.Identity {
				return errors.New("router target changed")
			}
			router = s.Target.Identity
			if s.Component == RemoteEngine && s.Action == Install {
				return errors.New("cannot install engine")
			}
		case RemoteExit:
			if s.Target.Scope == Router {
				if s.Target.Identity != router {
					return errors.New("same-host mismatch")
				}
			} else if s.Target.Scope == Exit && s.Target.Identity != router {
				exit = s.Target.Identity
			} else {
				return errors.New("exit target mismatch")
			}
		}
	}
	if local == router || local == exit {
		return errors.New("remote identity aliases local identity")
	}
	return nil
}
func (p Plan) Digest() (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:]), nil
}

// Approval must come from the actual local consent boundary. The engine
// checks its contents but cannot authenticate a plain caller-created value.
type Approval struct {
	TaskID     string
	UID        uint32
	PlanDigest string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

func (a Approval) valid(p Plan, now time.Time) bool {
	d, e := p.Digest()
	return e == nil && a.TaskID == p.TaskID && a.UID == p.UID && a.PlanDigest == d && !a.IssuedAt.After(now) && a.ExpiresAt.After(now) && a.ExpiresAt.Sub(a.IssuedAt) <= MaxApprovalAge
}
