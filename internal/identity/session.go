package identity

import (
	"encoding/json"
	"errors"
	"slices"
)

type Session struct {
	Observation     Observation
	SelectedID      string
	TargetConfirmed bool
	TargetDualStack bool
	TargetOffered   bool
	TargetOnline    bool
	DNSReady        bool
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
			ID                               string
			Online, ExitNodeOption, ExitNode bool
			TailscaleIPs, AllowedIPs         []string
		}
	}
	if json.Unmarshal(statusRaw, &status) != nil {
		return Session{}, errors.New("invalid peer status")
	}
	out.DNSReady = prefs.CorpDNS
	// Preferences are selection intent; status is independent confirmation.
	// A selected unknown peer is treated as manual/other, never target.
	out.SelectedID = prefs.ExitNodeID
	if out.SelectedID == targetID && prefs.ExitNodeIP != "" && prefs.ExitNodeIP != targetIP {
		return Session{}, errors.New("conflicting exit preferences")
	}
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
	if status.ExitNodeStatus != nil {
		if status.ExitNodeStatus.ID == "" {
			return Session{}, errors.New("incomplete exit status")
		}
		if out.SelectedID == "" {
			return Session{}, errors.New("exit release still settling")
		} else if out.SelectedID != status.ExitNodeStatus.ID {
			return Session{}, errors.New("selection changing")
		}
	}
	if exit, err := ParseSelectedExit(statusRaw); err == nil && exit.ID == targetID && exit.IPv4 == targetIP && out.SelectedID == targetID {
		out.TargetConfirmed = true
	}
	found := false
	for _, p := range status.Peer {
		if p.ExitNode && (out.SelectedID == "" || p.ID != out.SelectedID) {
			return Session{}, errors.New("peer selection still settling")
		}
		matchesIP := slices.Contains(p.TailscaleIPs, targetIP)
		if p.ID != targetID && !matchesIP {
			continue
		}
		if found || p.ID != targetID || !matchesIP {
			return Session{}, errors.New("ambiguous exit identity")
		}
		found = true
		out.TargetOffered = p.ExitNodeOption
		out.TargetDualStack = slices.Contains(p.AllowedIPs, "0.0.0.0/0") && slices.Contains(p.AllowedIPs, "::/0")
		out.TargetOnline = p.Online
	}
	return out, nil
}
