package main

import (
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/identity"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

func TestAgentRequiresConsecutivePhysicalSamples(t *testing.T) {
	start := time.Unix(1000, 0)
	first := agentSample{path: identity.PhysicalPath{Interface: "en0", Source: "10.0.0.2"}, generation: 4, started: start}
	next := first
	next.started = start.Add(5 * time.Second)
	if !next.stableAfter(first, next.started) || next.stableAfter(agentSample{}, next.started) {
		t.Fatal("expected two matching observations")
	}
	for _, gap := range []time.Duration{-time.Second, rt.EvidenceLifetime + time.Nanosecond} {
		afterGap := next
		afterGap.started = start.Add(gap)
		if afterGap.stableAfter(first, afterGap.started) {
			t.Fatalf("reused prior path after gap %v", gap)
		}
	}
	if next.stableAfter(first, next.started.Add(time.Minute)) {
		t.Fatal("slept during observation")
	}
	next.epoch++
	if next.stableAfter(first, next.started) {
		t.Fatal("new worker epoch reused previous sample")
	}
	next.epoch--
	next.generation++
	if next.stableAfter(first, next.started) {
		t.Fatal("new worker generation reused previous sample")
	}
	next.generation--
	next.path.Source = "10.0.0.3"
	if next.stableAfter(first, next.started) {
		t.Fatal("changed DHCP address reused previous sample")
	}
}

func TestAgentRechecksWorkerBeforeExitOrLease(t *testing.T) {
	start := time.Unix(1000, 0)
	worker := rt.WorkerStatus{BindingFingerprint: "fixture", Epoch: 1, Generation: 4, State: "observing", ObservedAt: start}
	if !sameWorker(worker, worker, start, start.Add(time.Second)) {
		t.Fatal("matching worker rejected")
	}
	for _, change := range []func(*rt.WorkerStatus){
		func(w *rt.WorkerStatus) { w.Generation++ },
		func(w *rt.WorkerStatus) { w.Epoch++ },
		func(w *rt.WorkerStatus) { w.BindingFingerprint = "other" },
		func(w *rt.WorkerStatus) { w.State = "stopped" },
	} {
		latest := worker
		change(&latest)
		if sameWorker(worker, latest, start, start.Add(time.Second)) {
			t.Fatal("exit mutation still permitted", latest)
		}
	}
	if sameWorker(worker, worker, start, start.Add(rt.EvidenceLifetime+time.Nanosecond)) {
		t.Fatal("stale decision still permitted")
	}
}

func TestSampleCannotReuseSameInstant(t *testing.T) {
	start := time.Unix(1000, 0)
	s := agentSample{path: identity.PhysicalPath{Interface: "en0", Source: "10.0.0.2"}, generation: 4, started: start}
	if s.stableAfter(s, start) {
		t.Fatal("the same observation cannot establish two samples")
	}
}
