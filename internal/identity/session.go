package identity

import (
	"encoding/json"
	"errors"
	"slices"
)

type Session struct {
	Observation   Observation
	SelectedID    string
	TargetOffered bool
	TargetOnline  bool
	DNSReady      bool
}

func ParseSession(statusRaw, prefsRaw []byte, targetID, targetIP string) (Session, error) {
	var out Session
	o, e := ParseStatus(statusRaw)
	if e != nil {
		return out, e
	}
	out.Observation = o
	var prefs struct {
		WantRunning, CorpDNS   bool
		ExitNodeID, ExitNodeIP string
	}
	if len(prefsRaw) == 0 || len(prefsRaw) > maxStatus || json.Unmarshal(prefsRaw, &prefs) != nil || !prefs.WantRunning {
		return Session{}, errors.New("Tailscale preferences unavailable")
	}
	var status struct {
		ExitNodeStatus *struct{ ID string }
		Peer           map[string]struct {
			ID                     string
			Online, ExitNodeOption bool
			TailscaleIPs           []string
		}
	}
	if json.Unmarshal(statusRaw, &status) != nil {
		return Session{}, errors.New("invalid peer status")
	}
	out.DNSReady = prefs.CorpDNS
	// Preferences are selection intent; status is independent confirmation.
	// A selected unknown peer is treated as manual/other, never target.
	out.SelectedID = prefs.ExitNodeID
	if out.SelectedID == "" && prefs.ExitNodeIP != "" {
		for _, p := range status.Peer {
			if slices.Contains(p.TailscaleIPs, prefs.ExitNodeIP) {
				if out.SelectedID != "" {
					return Session{}, errors.New("ambiguous selected peer")
				}
				out.SelectedID = p.ID
			}
		}
		if out.SelectedID == "" {
			out.SelectedID = "unknown-selection"
		}
	}
	if status.ExitNodeStatus != nil && status.ExitNodeStatus.ID != "" {
		if out.SelectedID == "" {
			out.SelectedID = "unknown-selection"
		} else if out.SelectedID != status.ExitNodeStatus.ID {
			return Session{}, errors.New("selection changing")
		}
	}
	for _, p := range status.Peer {
		if p.ID == targetID && slices.Contains(p.TailscaleIPs, targetIP) {
			if out.TargetOffered {
				return Session{}, errors.New("ambiguous exit identity")
			}
			out.TargetOffered = p.ExitNodeOption
			out.TargetOnline = p.Online
		}
	}
	return out, nil
}
