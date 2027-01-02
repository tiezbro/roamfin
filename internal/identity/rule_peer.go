package identity

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
)

// A rules request does not require the default exit to be selected. Read the
// peer from the same fresh status document as the bound local account.
func ParseRulePeer(raw, prefs []byte, expected Observation, id, ip string) error {
	observed, err := ParseStatus(raw)
	if err != nil || ScopeControl(observed, prefs) != expected {
		return errors.New("local Tailnet identity changed")
	}
	address, err := netip.ParseAddr(ip)
	if err != nil || !address.Is4() || !netip.MustParsePrefix("100.64.0.0/10").Contains(address) || address == expected.IPv4 || !isNodeID(id) || id == expected.DeviceID {
		return errors.New("invalid rules peer")
	}
	var s struct {
		Peer map[string]struct {
			ID              string
			Online, Expired bool
			TailscaleIPs    []string
		}
	}
	if json.Unmarshal(raw, &s) != nil {
		return errors.New("invalid peer observation")
	}
	found := false
	for _, p := range s.Peer {
		hasIP := slices.Contains(p.TailscaleIPs, ip)
		if p.ID != id && !hasIP {
			continue
		}
		if found || p.ID != id || !hasIP || !p.Online || p.Expired {
			return errors.New("rules peer unavailable or ambiguous")
		}
		found = true
	}
	if !found {
		return errors.New("rules peer not connected")
	}
	return nil
}
