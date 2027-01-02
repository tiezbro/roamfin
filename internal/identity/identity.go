// Package identity derives a fail-closed observation from local Tailscale
// status. It never logs raw status or contacts a device.
package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const maxStatus = 8 << 20

type Observation struct {
	DeviceID     string
	TailnetID    string
	StableID     string
	ControlBound bool
	IPv4         netip.Addr
	Online       bool
}

// Legacy profiles retain the historical display-name hash. The team
// transport uses the authenticated account and immutable node identity.
func (o Observation) BindingID(team bool) string {
	if team {
		if !o.ControlBound {
			return ""
		}
		return o.StableID
	}
	return o.TailnetID
}

type status struct {
	BackendState string
	Self         *struct {
		ID           string
		UserID       uint64
		Online       bool
		TailscaleIPs []string
	}
	CurrentTailnet *struct {
		Name           string
		MagicDNSSuffix string
		StableID       string
	}
}

func isNodeID(s string) bool {
	if len(s) < 2 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// ParseStatus reads only known identity fields. The hashed local account and
// Tailnet observation is a binding key, not a Tailscale-issued immutable
// Tailnet identifier. For new team profiles, the separate immutable node /
// account / tailnet identity must also be scoped to the local control server.
func ParseStatus(raw []byte) (Observation, error) {
	var out Observation
	var s status
	if len(raw) == 0 || len(raw) > maxStatus || json.Unmarshal(raw, &s) != nil {
		return out, errors.New("invalid Tailscale status")
	}
	if s.BackendState != "Running" || s.Self == nil || !s.Self.Online || !isNodeID(s.Self.ID) || s.Self.UserID == 0 || s.CurrentTailnet == nil {
		return out, errors.New("Tailscale identity unavailable")
	}
	name, suffix := s.CurrentTailnet.Name, s.CurrentTailnet.MagicDNSSuffix
	if strings.TrimSpace(name) == "" || len(name) > 512 || len(suffix) > 253 || strings.ContainsRune(name, '\x00') || strings.ContainsRune(suffix, '\x00') {
		return out, errors.New("Tailnet identity unavailable")
	}
	tailRange := netip.MustParsePrefix("100.64.0.0/10")
	for _, v := range s.Self.TailscaleIPs {
		ip, e := netip.ParseAddr(v)
		if e != nil {
			return out, errors.New("invalid device address")
		}
		if ip.Is4() {
			if !tailRange.Contains(ip) || ip.String() == "100.100.100.100" || out.IPv4.IsValid() {
				return Observation{}, errors.New("ambiguous device IPv4")
			}
			out.IPv4 = ip
		}
	}
	if !out.IPv4.IsValid() {
		return Observation{}, errors.New("device IPv4 unavailable")
	}
	material, _ := json.Marshal([]string{name, suffix, strconv.FormatUint(s.Self.UserID, 10)})
	digest := sha256.Sum256(material)
	out.DeviceID = s.Self.ID
	out.TailnetID = hex.EncodeToString(digest[:])
	stableMaterial, _ := json.Marshal([]string{"tailscale-node-account-v2", s.CurrentTailnet.StableID, s.Self.ID, strconv.FormatUint(s.Self.UserID, 10)})
	stableDigest := sha256.Sum256(stableMaterial)
	if isNodeID(s.CurrentTailnet.StableID) {
		out.StableID = hex.EncodeToString(stableDigest[:])
	}
	out.Online = true
	return out, nil
}

// ScopeControl uses the actual local Tailscale preference, not a hostname
// supplied by a profile or a peer. Missing stable ID or control URL never
// grants new team authority; legacy status remains usable for migration.
func ScopeControl(o Observation, prefs []byte) Observation {
	var p struct{ ControlURL string }
	if o.StableID == "" || len(prefs) > maxStatus || json.Unmarshal(prefs, &p) != nil {
		return o
	}
	u, e := url.Parse(p.ControlURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return o
	}
	material, _ := json.Marshal([]string{"tailscale-control-v1", strings.TrimSuffix(p.ControlURL, "/"), o.StableID})
	digest := sha256.Sum256(material)
	o.StableID, o.ControlBound = hex.EncodeToString(digest[:]), true
	return o
}

// ExitObservation is independent selected-peer evidence from status JSON.
// It does not prove that the system default route actually uses the tunnel.
type ExitObservation struct {
	ID, IPv4 string
	Online   bool
}

func ParseSelectedExit(raw []byte) (ExitObservation, error) {
	return selectedPeer(raw, true)
}

// A release needs independent status and peer identity even when the peer
// has gone offline. Workers and new selections still require live service.
func selectedPeer(raw []byte, requireLive bool) (ExitObservation, error) {
	if len(raw) == 0 || len(raw) > maxStatus {
		return ExitObservation{}, errors.New("status unavailable")
	}
	var s struct {
		BackendState   string
		ExitNodeStatus *struct {
			ID     string
			Online bool
		}
		Peer map[string]struct {
			ID                     string
			Online, ExitNodeOption bool
			TailscaleIPs           []string
		}
	}
	if json.Unmarshal(raw, &s) != nil || s.BackendState != "Running" || s.ExitNodeStatus == nil || requireLive && !s.ExitNodeStatus.Online || !isNodeID(s.ExitNodeStatus.ID) {
		return ExitObservation{}, errors.New("selected exit not observed")
	}
	var result ExitObservation
	for _, p := range s.Peer {
		if p.ID != s.ExitNodeStatus.ID {
			continue
		}
		if result.ID != "" || requireLive && (!p.Online || !p.ExitNodeOption) {
			return ExitObservation{}, errors.New("ambiguous selected peer")
		}
		result.ID = p.ID
		result.Online = p.Online && s.ExitNodeStatus.Online && p.ExitNodeOption
		for _, v := range p.TailscaleIPs {
			ip, e := netip.ParseAddr(v)
			if e != nil {
				return ExitObservation{}, errors.New("invalid selected peer address")
			}
			if ip.Is4() {
				if !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || ip.String() == "100.100.100.100" || result.IPv4 != "" {
					return ExitObservation{}, errors.New("ambiguous selected peer address")
				}
				result.IPv4 = ip.String()
			}
		}
	}
	if result.ID == "" || result.IPv4 == "" {
		return ExitObservation{}, errors.New("selected peer unavailable")
	}
	return result, nil
}
