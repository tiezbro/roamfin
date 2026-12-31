package contract

import (
	"errors"
	"net/netip"
	"sort"
)

// EffectiveDirect computes an install candidate from a validated signed snapshot.
// It never writes routes. Exceptions are exclusions, not extra routes.
// The local network's reserved/private addresses are already excluded.
func (s RuleSnapshot) EffectiveDirect() ([]string, error) {
	if err := prefixList(s.Direct, false); err != nil {
		return nil, err
	}
	if err := prefixList(s.Exceptions, true); err != nil {
		return nil, err
	}
	exceptions := make([]netip.Prefix, 0, len(s.Exceptions))
	for _, v := range s.Exceptions {
		exceptions = append(exceptions, netip.MustParsePrefix(v))
	}
	var result []netip.Prefix
	// Since the input lists are individually disjoint, binary search by
	// the last address of an exception bounds work even for large lists.
	var subtract func(netip.Prefix) error
	subtract = func(p netip.Prefix) error {
		i := sort.Search(len(exceptions), func(i int) bool { return last(exceptions[i]).Compare(p.Addr()) >= 0 })
		if i == len(exceptions) || !p.Overlaps(exceptions[i]) {
			if len(result) >= 14000 {
				return errors.New("effective list exceeds route limit")
			}
			result = append(result, p)
			return nil
		}
		if exceptions[i].Bits() <= p.Bits() && exceptions[i].Contains(p.Addr()) {
			return nil
		}
		if p.Bits() == 32 {
			return nil
		}
		left, right := splitPrefix(p)
		if e := subtract(left); e != nil {
			return e
		}
		return subtract(right)
	}
	for _, v := range s.Direct {
		if e := subtract(netip.MustParsePrefix(v)); e != nil {
			return nil, e
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no direct routes remain")
	}
	out := make([]string, len(result))
	for i, p := range result {
		out[i] = p.String()
	}
	return out, nil
}
func last(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= byte(1 << (7 - (i % 8)))
	}
	return netip.AddrFrom4(b)
}
func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	b := p.Addr().As4()
	i := p.Bits()
	b[i/8] |= byte(1 << (7 - (i % 8)))
	return netip.PrefixFrom(p.Addr(), i+1), netip.PrefixFrom(netip.AddrFrom4(b), i+1)
}
