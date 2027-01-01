package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	rt "github.com/tiezbro/roamfin/internal/runtime"
)

type changingInspectionCache struct {
	reads int
}

func (c *changingInspectionCache) InspectionKey(string) string {
	if c.reads == 0 {
		return "prior"
	}
	return "successor"
}
func (c *changingInspectionCache) Current(time.Time) (contract.RuleSnapshot, error) {
	c.reads++
	return contract.RuleSnapshot{Revision: 7, Direct: []string{"1.1.1.0/24"}, Exceptions: []string{}}, nil
}

func TestHealthSkipsRuleReadsAndCannotReuseCrossGenerationRead(t *testing.T) {
	cache := &changingInspectionCache{}
	for range 20 {
		var health inspector
		health.inspectRules(cache, "fixture", false, true, time.Now())
		if cache.reads != 0 || health.RuleCacheKey != "prior" {
			t.Fatal("health opened signed rules")
		}
	}
	var full inspector
	full.inspectRules(cache, "fixture", true, false, time.Now())
	if cache.reads != 1 || len(full.DirectPrefixes) != 1 || full.RuleCacheKey != "" {
		t.Fatal("generation changed during full read")
	}
}

func TestInspectHealthUsesFreshWorkerAndStableCacheIdentity(t *testing.T) {
	f := newIdentityFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.init[slices.Index(f.init, "--publisher")+1] = hex.EncodeToString(pub)
	f.confirm(f.preview(f.init...), f.init...)
	f.authorize()
	reads := f.reads
	rule := contract.RuleSnapshot{Schema: 1, BaseID: exampleBase, Revision: 7, Source: "cidr-file", Issued: f.now.Unix() - 1, Expires: f.now.Unix() + 60,
		Direct: []string{"1.1.1.0/24"}, Exceptions: []string{"1.1.1.64/26"}}
	rule.Digest = rule.ContentDigest()
	cache := contract.Cache{Dir: f.store().Dir, BaseID: exampleBase, Publisher: pub}
	publish := func() {
		t.Helper()
		wire, err := contract.SignRules(rule, key, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cache.Accept(wire, f.now); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	f.worker.ActiveDigest, f.worker.ActiveRevision, f.worker.ActiveUntil = rule.Digest, rule.Revision, f.now.Unix()+10
	f.worker.State, f.worker.Coverage = "route-active", &rt.RouteCoverage{Covered: 2, Managed: 1}
	inspect := func(flag string) map[string]any {
		t.Helper()
		var v map[string]any
		if err := json.Unmarshal(f.invoke("inspect", flag), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	full := inspect("--include-rules")
	health := inspect("--health")
	cacheKey, _ := full["ruleCacheKey"].(string)
	if len(cacheKey) != 64 || health["ruleCacheKey"] != cacheKey || full["ruleDigest"] != rule.Digest || full["ruleIssued"] != float64(rule.Issued) || full["rulesApplied"] != true {
		t.Fatal("missing generation or verified snapshot", full, health)
	}
	if key := cache.InspectionKey("different binding"); key == cacheKey || key == "" {
		t.Fatal("cache key crossed authority")
	}
	if health["workerRuleDigest"] != rule.Digest || health["workerRuleRevision"] != float64(rule.Revision) || health["workerRulesApplied"] != true || health["routeCoverage"] == nil {
		t.Fatal("missing worker evidence", health)
	}
	for _, field := range []string{"rulesApplied", "directPrefixes", "ruleCount", "ruleSample", "ruleRevision", "ruleDigest", "ruleIssued", "ruleExpires"} {
		if _, ok := health[field]; ok {
			t.Fatalf("health asserted cached field %s", field)
		}
	}
	f.worker.Coverage = &rt.RouteCoverage{Covered: 1, Conflicts: 1}
	if v := inspect("--health"); v["runtimeState"] != "route-partial" || v["workerRulesApplied"] != nil || v["routeCoverage"] == nil {
		t.Fatal("lost partial coverage", v)
	}
	f.worker.Coverage = &rt.RouteCoverage{Covered: 2}
	f.worker.ActiveUntil = f.now.Unix()
	if v := inspect("--health"); v["workerRulesApplied"] != nil || v["runtimeState"] != "route-unconfirmed" {
		t.Fatal("expired worker", v)
	}
	f.worker.ActiveUntil = f.now.Unix() + 10
	f.worker.ActivePreferenceRevision = 42
	if v := inspect("--health"); v["workerRulesApplied"] != nil || v["runtimeState"] != "route-unconfirmed" {
		t.Fatal("stale preference", v)
	}
	f.worker.ActivePreferenceRevision = 0
	rule.Revision++
	publish()
	next := inspect("--health")
	if next["ruleCacheKey"] == cacheKey || next["ruleCacheKey"] == nil || next["ruleCacheKey"] != inspect("--include-rules")["ruleCacheKey"] {
		t.Fatal("missed atomic renewal")
	}
	path := filepath.Join(cache.Dir, "rules-cache.json")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate in-place corruption with an unchanged size and restored mtime.
	if err = os.WriteFile(path, make([]byte, fi.Size()), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if v := inspect("--health"); v["ruleCacheKey"] == nil || v["ruleCacheKey"] == next["ruleCacheKey"] {
		t.Fatal("missed in-place edit")
	}
	if v := inspect("--include-rules"); v["ruleCacheKey"] != nil || v["rulesApplied"] != nil {
		t.Fatal("invalid content reusable")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if v := inspect("--health"); v["ruleCacheKey"] != nil || v["workerRulesApplied"] != nil {
		t.Fatal("unsafe file reusable", v)
	}
	if f.reads != reads {
		t.Fatal("inspection performed remote work")
	}
	f.reject("inspect", "--health", "--include-rules")
}
