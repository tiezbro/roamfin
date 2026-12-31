package deploy

import (
	"errors"
	"fmt"
	"time"
)

type Phase string

const (
	Pending     Phase = "pending"
	Prepared    Phase = "prepared"
	Applied     Phase = "applied"
	Verified    Phase = "verified"
	Reused      Phase = "reused"
	RolledBack  Phase = "rolled-back"
	NeedsReview Phase = "needs-review"
)

type Record struct {
	Component Component `json:"component"`
	Phase     Phase     `json:"phase"`
	Recovery  string    `json:"recovery,omitempty"`
}
type Journal struct {
	TaskID     string   `json:"taskId"`
	PlanDigest string   `json:"planDigest"`
	Records    []Record `json:"records"`
}

func NewJournal(p Plan) (Journal, error) {
	d, e := p.Digest()
	if e != nil {
		return Journal{}, e
	}
	j := Journal{TaskID: p.TaskID, PlanDigest: d}
	for _, s := range p.Steps {
		j.Records = append(j.Records, Record{Component: s.Component, Phase: Pending})
	}
	return j, nil
}
func (j Journal) Validate(p Plan) error {
	d, e := p.Digest()
	if e != nil || j.TaskID != p.TaskID || d != j.PlanDigest || len(j.Records) != len(p.Steps) {
		return errors.New("journal plan mismatch")
	}
	for i, r := range j.Records {
		if r.Component != p.Steps[i].Component {
			return errors.New("journal step mismatch")
		}
		switch r.Phase {
		case Pending, Reused:
			if r.Recovery != "" {
				return errors.New("unexpected recovery reference")
			}
		case Prepared, Applied, Verified, RolledBack, NeedsReview:
			if !generatedID.MatchString(r.Recovery) {
				return errors.New("invalid recovery reference")
			}
		default:
			return errors.New("unknown journal phase")
		}
		if p.Steps[i].Action != Install && r.Phase != Pending && r.Phase != Reused {
			return errors.New("non-install step mutated")
		}
	}
	return nil
}

// Adapter must validate the live target fingerprint, inspect exact component
// state, and prepare recovery independently of the connection. Recovery is
// a generated local record ID, never raw command text or credentials.
type Adapter interface {
	Identity(Target) (string, error)
	Inspect(Step) (State, error)
	Prepare(Step) (string, error)
	Apply(Step, string) error
	Verify(Step) error
	// Resolve returns Applied or RolledBack only with independent evidence
	// for an interrupted step; uncertainty must be NeedsReview.
	Resolve(Step, string) (Phase, error)
	Rollback(Step, string) error
}

// Persist must durably and atomically save the journal before returning.
// The caller must serialize one task (and conflicting target operations).
type Persist func(Journal) error

func persistRecord(j *Journal, i int, r Record, save Persist) error {
	next := *j
	next.Records = append([]Record(nil), j.Records...)
	next.Records[i] = r
	if e := save(next); e != nil {
		return e
	}
	*j = next
	return nil
}
func checkTarget(s Step, a Adapter) error {
	id, e := a.Identity(s.Target)
	if e != nil || id != s.Target.Identity {
		return errors.New("target identity changed")
	}
	return nil
}
func ApplyPlan(p Plan, authorization Approval, j *Journal, a Adapter, save Persist, clock func() time.Time) error {
	if j == nil || a == nil || save == nil || clock == nil || j.Validate(p) != nil {
		return errors.New("invalid execution context")
	}
	if !authorization.valid(p, clock()) {
		return errors.New("plan not authorized or expired")
	}
	for _, s := range p.Steps {
		if s.Action == Blocked {
			return errors.New("plan contains blocked step")
		}
	}
	for i, s := range p.Steps {
		if !authorization.valid(p, clock()) {
			return errors.New("approval expired")
		}
		if e := checkTarget(s, a); e != nil {
			return e
		}
		r := j.Records[i]
		if r.Phase == NeedsReview || r.Phase == RolledBack {
			return errors.New("repair or replan required")
		}
		if r.Phase == Verified || r.Phase == Reused {
			if e := a.Verify(s); e != nil {
				return fmt.Errorf("%s previously verified but now failed", s.Component)
			}
			continue
		}
		if s.Action == Reuse {
			if e := a.Verify(s); e != nil {
				return e
			}
			r.Phase = Reused
			if e := persistRecord(j, i, r, save); e != nil {
				return e
			}
			continue
		}
		if r.Phase == Pending {
			state, e := a.Inspect(s)
			if e != nil || state != Missing {
				return errors.New("inventory changed; replan required")
			}
			ref, e := a.Prepare(s)
			if e != nil || !generatedID.MatchString(ref) {
				return errors.New("recovery preparation failed")
			}
			r.Phase, r.Recovery = Prepared, ref
			if e = persistRecord(j, i, r, save); e != nil {
				return e
			}
			// Only run after the durable Prepared record exists.
			if !authorization.valid(p, clock()) || checkTarget(s, a) != nil {
				return errors.New("target or authorization changed")
			}
			if e = a.Apply(s, ref); e != nil {
				return errors.New("apply interrupted; recover before continuing")
			}
			r.Phase = Applied
			if e = persistRecord(j, i, r, save); e != nil {
				return e
			}
		} else if r.Phase == Prepared {
			// Never blindly repeat a mutation after an interruption.
			resolved, e := a.Resolve(s, r.Recovery)
			if e != nil || (resolved != Applied && resolved != RolledBack) {
				r.Phase = NeedsReview
			} else {
				r.Phase = resolved
			}
			if e = persistRecord(j, i, r, save); e != nil {
				return e
			}
			if r.Phase != Applied {
				return errors.New("interrupted step requires review or replan")
			}
		}
		if r.Phase != Applied {
			return errors.New("unexpected phase")
		}
		if e := a.Verify(s); e != nil {
			return errors.New("verification failed; rollback required")
		}
		r.Phase = Verified
		if e := persistRecord(j, i, r, save); e != nil {
			return e
		}
	}
	return nil
}

func RollbackPlan(p Plan, j *Journal, a Adapter, save Persist) error {
	if j == nil || a == nil || save == nil || j.Validate(p) != nil {
		return errors.New("invalid rollback context")
	}
	for i := len(j.Records) - 1; i >= 0; i-- {
		r, s := j.Records[i], p.Steps[i]
		if r.Phase == Pending || r.Phase == Reused || r.Phase == RolledBack {
			continue
		}
		if e := checkTarget(s, a); e != nil {
			return e
		}
		if e := a.Rollback(s, r.Recovery); e != nil {
			return errors.New("rollback unverified")
		}
		r.Phase = RolledBack
		if e := persistRecord(j, i, r, save); e != nil {
			return e
		}
	}
	return nil
}
