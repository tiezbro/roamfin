package rulesource

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

// ActiveOpenClash uses one bounded, atomic nft table observation. It only
// recognizes the supported positive China-IP return rule with explicit
// exception exclusion, reached from a prerouting hook. The rule shape is
// candidate evidence, not a measurement of real packet traversal.
// Reference: upstream OpenClash init script in vernesong/OpenClash.
func ActiveOpenClash(base string, rev uint64, now time.Time, ttl time.Duration, raw []byte) (contract.RuleSnapshot, error) {
	if len(raw) == 0 || len(raw) > MaxInput {
		return contract.RuleSnapshot{}, errors.New("invalid nft table size")
	}
	var root struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &root) != nil {
		return contract.RuleSnapshot{}, errors.New("invalid nft table JSON")
	}
	var direct, except json.RawMessage
	hooks := map[string]bool{}
	jumps := map[string][]string{}
	terminal := map[string]bool{}
	positive := map[string]bool{}
	reverse := map[string]bool{}
	for _, item := range root.NFTables {
		if len(item) != 1 {
			return contract.RuleSnapshot{}, errors.New("invalid nft table object")
		}
		if raw, ok := item["set"]; ok {
			var s nftSet
			if json.Unmarshal(raw, &s) != nil {
				return contract.RuleSnapshot{}, errors.New("invalid set")
			}
			if s.Family != "inet" || s.Table != "fw4" {
				continue
			}
			switch s.Name {
			case "china_ip_route":
				if direct != nil {
					return contract.RuleSnapshot{}, errors.New("duplicate direct set")
				}
				direct = raw
			case "china_ip_route_pass":
				if except != nil {
					return contract.RuleSnapshot{}, errors.New("duplicate exception set")
				}
				except = raw
			}
		}
		if raw, ok := item["chain"]; ok {
			var c struct{ Family, Table, Name, Hook string }
			if json.Unmarshal(raw, &c) != nil {
				return contract.RuleSnapshot{}, errors.New("invalid chain")
			}
			if c.Family == "inet" && c.Table == "fw4" && c.Hook == "prerouting" {
				hooks[c.Name] = true
			}
		}
		if raw, ok := item["rule"]; ok {
			var r struct {
				Family, Table, Chain string
				Expr                 []map[string]json.RawMessage
			}
			if json.Unmarshal(raw, &r) != nil {
				return contract.RuleSnapshot{}, errors.New("invalid rule")
			}
			if r.Family != "inet" || r.Table != "fw4" || terminal[r.Chain] {
				continue
			}
			// nft lists each chain in evaluation order. An unconditional
			// verdict (optionally counted) makes later jumps/rules dead.
			for _, v := range r.Expr {
				if _, ok := v["counter"]; ok {
					continue
				}
				for _, key := range []string{"return", "drop", "accept", "reject", "goto"} {
					if _, ok := v[key]; ok {
						terminal[r.Chain] = true
					}
				}
				break
			}
			hasDirect, hasExcept, returns, negDirect := false, false, false, false
			strict := true
			matchedTerms := 0
			for _, v := range r.Expr {
				if len(v) != 1 {
					strict = false
					continue
				}
				if x, ok := v["jump"]; ok {
					var target struct{ Target string }
					if json.Unmarshal(x, &target) == nil && target.Target != "" {
						jumps[r.Chain] = append(jumps[r.Chain], target.Target)
					}
				}
				if _, ok := v["return"]; ok {
					if returns {
						strict = false
					}
					returns = true
					continue
				}
				if _, ok := v["counter"]; ok {
					continue
				}
				x, ok := v["match"]
				if !ok {
					strict = false
					continue
				}
				var m struct {
					Op   string
					Left struct {
						Payload struct{ Protocol, Field string }
					}
					Right json.RawMessage
				}
				if json.Unmarshal(x, &m) != nil || m.Left.Payload.Protocol != "ip" || m.Left.Payload.Field != "daddr" {
					strict = false
					continue
				}
				var rhs string
				if json.Unmarshal(m.Right, &rhs) != nil {
					var set struct{ Set string }
					if json.Unmarshal(m.Right, &set) != nil {
						strict = false
						continue
					}
					rhs = set.Set
				}
				rhs = strings.TrimPrefix(rhs, "@")
				if rhs == "china_ip_route" && (m.Op == "==" || m.Op == "in") {
					hasDirect = true
					matchedTerms++
				}
				if rhs == "china_ip_route" && m.Op == "!=" {
					negDirect = true
				}
				if rhs == "china_ip_route_pass" && m.Op == "!=" {
					hasExcept = true
					matchedTerms++
				}
			}
			if strict && returns && hasDirect && hasExcept && !negDirect && matchedTerms == 2 && (len(r.Expr) == 3 || (len(r.Expr) == 4 && hasCounter(r.Expr))) {
				positive[r.Chain] = true
			}
			if returns && negDirect {
				reverse[r.Chain] = true
			}
		}
	}
	reachable := map[string]bool{}
	queue := []string{}
	for c := range hooks {
		reachable[c] = true
		queue = append(queue, c)
	}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		for _, n := range jumps[c] {
			if !reachable[n] {
				reachable[n] = true
				queue = append(queue, n)
			}
		}
	}
	matched := false
	for c := range reachable {
		if strings.HasPrefix(c, "openclash") && !strings.Contains(c, "output") {
			if reverse[c] {
				return contract.RuleSnapshot{}, errors.New("reverse OpenClash route mode is unsupported")
			}
			if positive[c] {
				matched = true
			}
		}
	}
	if !matched || direct == nil || except == nil {
		return contract.RuleSnapshot{}, errors.New("supported forwarded direct rule and exception sets not observed")
	}
	wrap := func(s json.RawMessage) []byte {
		b, _ := json.Marshal(map[string]any{"nftables": []any{map[string]json.RawMessage{"set": s}}})
		return b
	}
	return FromNFT(base, rev, now, ttl, wrap(direct), wrap(except), "inet", "fw4", "china_ip_route", "china_ip_route_pass")
}

func hasCounter(expr []map[string]json.RawMessage) bool {
	for _, value := range expr {
		if _, ok := value["counter"]; ok {
			return true
		}
	}
	return false
}
