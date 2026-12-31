// Package rulesource converts explicitly selected IPv4 data sources to
// canonical prefixes. A source that cannot be interpreted is rejected;
// parsing an nft set alone is not proof that OpenClash uses it for forwarding.
package rulesource

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
)

const MaxInput = 4 << 20

type span struct{ lo, hi uint64 }

func number(a netip.Addr) uint64 { b := a.As4(); return uint64(binary.BigEndian.Uint32(b[:])) }
func addr(n uint64) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b)
}
func prefixRange(p netip.Prefix) span {
	lo := number(p.Masked().Addr())
	return span{lo, lo + (uint64(1) << (32 - p.Bits())) - 1}
}
func prefix(s string) (span, error) {
	if !strings.Contains(s, "/") {
		s += "/32"
	}
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
		return span{}, errors.New("invalid IPv4 CIDR")
	}
	return prefixRange(p), nil
}
func merge(items []span) []span {
	sort.Slice(items, func(i, j int) bool { return items[i].lo < items[j].lo })
	out := make([]span, 0, len(items))
	for _, v := range items {
		if len(out) > 0 && v.lo <= out[len(out)-1].hi+1 {
			if v.hi > out[len(out)-1].hi {
				out[len(out)-1].hi = v.hi
			}
		} else {
			out = append(out, v)
		}
	}
	return out
}

var reserved = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}

func exclusions() []span {
	out := make([]span, 0, len(reserved))
	for _, v := range reserved {
		out = append(out, prefixRange(netip.MustParsePrefix(v)))
	}
	return merge(out)
}
func subtract(ranges, skip []span) []span {
	var out []span
	j := 0
	for _, r := range ranges {
		start := r.lo
		for j < len(skip) && skip[j].hi < start {
			j++
		}
		for i := j; i < len(skip) && skip[i].lo <= r.hi; i++ {
			s := skip[i]
			if s.lo > start {
				out = append(out, span{start, s.lo - 1})
			}
			if s.hi >= start {
				start = s.hi + 1
			}
			if start > r.hi {
				break
			}
		}
		if start <= r.hi {
			out = append(out, span{start, r.hi})
		}
	}
	return out
}
func canonical(items []span) ([]string, error) {
	items = subtract(merge(items), exclusions())
	result := []string{}
	for _, r := range items {
		for r.lo <= r.hi {
			// r.lo is never zero after reserved exclusion.
			size := r.lo & -r.lo
			for size > r.hi-r.lo+1 {
				size >>= 1
			}
			// Avoid overly broad CIDRs even if the source spans many /8s.
			for size > 1<<24 {
				size >>= 1
			}
			width := 32 - bits.TrailingZeros64(size)
			result = append(result, netip.PrefixFrom(addr(r.lo), width).String())
			if len(result) > 14000 {
				return nil, errors.New("canonical route list exceeds limit")
			}
			r.lo += size
		}
	}
	return result, nil
}
func CIDR(raw []byte) ([]span, error) {
	if len(raw) == 0 || len(raw) > MaxInput {
		return nil, errors.New("invalid CIDR source size")
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]span, 0, len(lines))
	for _, line := range lines {
		line, _, _ = strings.Cut(line, "#")
		for _, field := range strings.Fields(line) {
			p, e := prefix(field)
			if e != nil {
				return nil, e
			}
			out = append(out, p)
			if len(out) > 40000 {
				return nil, errors.New("too many source entries")
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty CIDR source")
	}
	return out, nil
}

type nftSet struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Elem   []json.RawMessage `json:"elem"`
	Flags  []string          `json:"flags"`
}

func nftElement(raw json.RawMessage) (span, error) {
	var simple string
	if json.Unmarshal(raw, &simple) == nil {
		return prefix(simple)
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != 1 {
		return span{}, errors.New("unsupported nft element")
	}
	if p, ok := object["prefix"]; ok {
		var v struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		}
		if json.Unmarshal(p, &v) != nil {
			return span{}, errors.New("invalid nft prefix")
		}
		ip, e := netip.ParseAddr(v.Addr)
		if e != nil || !ip.Is4() || v.Len < 8 || v.Len > 32 {
			return span{}, errors.New("invalid nft prefix")
		}
		n := netip.PrefixFrom(ip, v.Len)
		if n != n.Masked() {
			return span{}, errors.New("noncanonical nft prefix")
		}
		return prefixRange(n), nil
	}
	if r, ok := object["range"]; ok {
		var pair []string
		if json.Unmarshal(r, &pair) != nil || len(pair) != 2 {
			return span{}, errors.New("invalid nft range")
		}
		a, e := netip.ParseAddr(pair[0])
		b, f := netip.ParseAddr(pair[1])
		if e != nil || f != nil || !a.Is4() || !b.Is4() || a.Compare(b) > 0 {
			return span{}, errors.New("invalid nft range")
		}
		return span{number(a), number(b)}, nil
	}
	return span{}, errors.New("unsupported nft element")
}

// NFTSet consumes the bounded JSON output of an explicitly selected
// nft -j list set operation. Missing/multiple sets, unsupported types and
// element wrappers (e.g. dynamically expiring entries) fail closed.
func NFTSet(raw []byte, family, table, name string) ([]span, error) {
	if len(raw) == 0 || len(raw) > MaxInput {
		return nil, errors.New("invalid nft source size")
	}
	var root struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &root) != nil {
		return nil, errors.New("invalid nft JSON")
	}
	var set *nftSet
	for _, item := range root.NFTables {
		if len(item) != 1 {
			return nil, errors.New("invalid nft object")
		}
		if _, ok := item["metainfo"]; ok {
			continue
		}
		v, ok := item["set"]
		if !ok || set != nil {
			return nil, errors.New("ambiguous nft set")
		}
		var s nftSet
		if json.Unmarshal(v, &s) != nil || s.Family != family || s.Table != table || s.Name != name || s.Type != "ipv4_addr" || len(s.Elem) > 40000 {
			return nil, errors.New("unexpected nft set identity or type")
		}
		for _, flag := range s.Flags {
			if flag != "interval" && flag != "constant" {
				return nil, errors.New("unsupported dynamic nft set")
			}
		}
		set = &s
	}
	if set == nil {
		return nil, errors.New("nft set not found")
	}
	out := make([]span, 0, len(set.Elem))
	for _, raw := range set.Elem {
		v, e := nftElement(raw)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}

func Snapshot(base, source string, revision uint64, now time.Time, ttl time.Duration, direct, except []span) (contract.RuleSnapshot, error) {
	var s contract.RuleSnapshot
	p, e := canonical(direct)
	if e != nil {
		return s, e
	}
	x, e := canonical(except)
	if e != nil {
		return s, e
	}
	s = contract.RuleSnapshot{Schema: contract.Schema, BaseID: base, Revision: revision, Issued: now.Unix(), Expires: now.Add(ttl).Unix(), Source: source, Direct: p, Exceptions: x}
	s.Digest = s.ContentDigest()
	if e = s.Validate(now); e != nil {
		return contract.RuleSnapshot{}, e
	}
	return s, nil
}

func FromCIDR(base string, revision uint64, now time.Time, ttl time.Duration, direct, except []byte) (contract.RuleSnapshot, error) {
	p, e := CIDR(direct)
	if e != nil {
		return contract.RuleSnapshot{}, e
	}
	var x []span
	if len(strings.TrimSpace(string(except))) > 0 {
		x, e = CIDR(except)
		if e != nil {
			return contract.RuleSnapshot{}, e
		}
	}
	return Snapshot(base, "cidr-file", revision, now, ttl, p, x)
}
func FromNFT(base string, revision uint64, now time.Time, ttl time.Duration, direct, except []byte, family, table, directSet, exceptSet string) (contract.RuleSnapshot, error) {
	if directSet == exceptSet || directSet == "" || exceptSet == "" {
		return contract.RuleSnapshot{}, errors.New("distinct nft set names required")
	}
	p, e := NFTSet(direct, family, table, directSet)
	if e != nil {
		return contract.RuleSnapshot{}, e
	}
	x, e := NFTSet(except, family, table, exceptSet)
	if e != nil {
		return contract.RuleSnapshot{}, e
	}
	return Snapshot(base, "openclash", revision, now, ttl, p, x)
}
