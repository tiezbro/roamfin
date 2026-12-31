package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

const maxLease = 16384

// DecodeLease is strict and bounded: unknown fields, duplicate fields and
// noncanonical encodings do not reach the privileged policy gate.
func DecodeLease(raw []byte) (Lease, error) {
	var l Lease
	if len(raw) == 0 || len(raw) > maxLease || json.Unmarshal(raw, &l) != nil {
		return l, errors.New("invalid lease")
	}
	b, e := json.Marshal(l)
	if e != nil || !bytes.Equal(raw, b) || l.Protocol != Protocol {
		return Lease{}, errors.New("invalid lease protocol")
	}
	return l, nil
}
func NewLease(epoch, sequence, generation uint64, baseID, deviceID, exitID string, revision uint64, digest string, now time.Time) Lease {
	return Lease{Protocol: Protocol, PolicyEpoch: epoch, Sequence: sequence, Generation: generation, BaseID: baseID, DeviceID: deviceID, ExitID: exitID, RulesRevision: revision, RulesDigest: digest, IssuedAt: now, ExpiresAt: now.Add(LeaseDuration)}
}
func (l Lease) Encode() ([]byte, error) {
	if l.Protocol != Protocol || l.PolicyEpoch == 0 || l.Sequence == 0 || l.Generation == 0 || l.BaseID == "" || l.DeviceID == "" || l.ExitID == "" || l.RulesRevision == 0 || l.RulesDigest == "" || !l.ExpiresAt.After(l.IssuedAt) || l.ExpiresAt.Sub(l.IssuedAt) > LeaseDuration {
		return nil, errors.New("invalid lease")
	}
	return json.Marshal(l)
}
