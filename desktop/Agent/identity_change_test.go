package main

import (
	"testing"

	"github.com/tiezbro/roamfin/internal/contract"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func TestIdentityUpgradeRequiresNewTakeoverConsent(t *testing.T) {
	f := roamingWithSamples(t, nil)
	consent(t, f)
	o, uid, st := f.session.Observation, uint32(f.a.u.UID), f.a.store
	p, e := st.Load(uid, o, f.now)
	if e != nil {
		t.Fatal(e)
	}
	q := p
	q.Base.Identity = &contract.NetworkIdentity{Version: 1, Revision: 1, Complete: true, ObservedAt: f.now.Unix()}
	q.Base.Samples = []contract.NetworkSample{{Gateway: "192.168.50.1", MAC: "02:00:00:00:50:01", CIDR: p.Base.LAN[0], Role: "lan", Source: "physical"}}
	a := rt.Attestation{Protocol: 1, PolicyEpoch: f.worker.Epoch, UID: uid, BaseID: p.Base.ID, DeviceID: o.DeviceID, TailnetID: o.TailnetID, Role: p.Binding.Role, PublisherKey: p.Binding.PublisherKey}
	a.BaseDigest, _ = rt.BaseDigest(p.Base)
	b := a
	b.PolicyEpoch++
	b.BaseDigest, _ = rt.BaseDigest(q.Base)
	digest, e := st.StageIdentity(uid, o, p, q, a.PolicyEpoch, f.now)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := st.PrepareIdentityCommit(a, b, o, digest, f.now)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.CommitPreparedIdentity(a, b, o, digest, pin, f.now); e != nil {
		t.Fatal(e)
	}
	f.worker.BindingFingerprint = rt.BindingFingerprint(b)
	f.worker.Epoch = b.PolicyEpoch
	f.a = v1Agent{u: f.a.u, store: st}
	// The new worker has a new Base digest. Consent from the old epoch
	// must not authorize this same manual selection under that digest.
	consent(t, f)
	f.poll()
	if !f.a.owned || f.a.sequence != 1 || len(f.changes) != 0 {
		t.Fatal("could not adopt confirmed selection after upgrade", f.a.lastAction)
	}
}
