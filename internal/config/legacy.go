package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"

	"github.com/tiezbro/roamfin/internal/contract"
)

type LegacyPreview struct {
	Status        string                 `json:"status"`
	NetworkSample contract.NetworkSample `json:"networkSample"`
	LAN           string                 `json:"lan"`
	ExitID        string                 `json:"exitId"`
	ExitIPv4      string                 `json:"exitIPv4"`
	PreviousMode  string                 `json:"previousMode"`
	SuggestedMode string                 `json:"suggestedMode"`
	Requires      []string               `json:"requires"`
}

// PreviewLegacy reads only the known old user settings shape. It imports
// neither ownership state, credentials nor actual runtime authorization.
func PreviewLegacy(raw []byte) (LegacyPreview, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return LegacyPreview{}, errors.New("invalid legacy settings size")
	}
	var p struct {
		Mode          string
		OfficeGateway string
		OfficeMAC     string
		OfficeCIDR    string
		ExitIP        string
		ExitID        string
		AutoSync      bool
		SyncHours     int
		Fallback      bool
		Failures      int
		RetrySeconds  int
		LANEnabled    bool
		ViaOffice     []string
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, e := dec.Token()
	if e != nil || tok != json.Delim('{') {
		return LegacyPreview{}, errors.New("invalid legacy object")
	}
	// Preserve the legacy strict duplicate/unknown-field boundary.
	fields := map[string]any{"mode": &p.Mode, "officeGateway": &p.OfficeGateway, "officeMAC": &p.OfficeMAC, "officeCIDR": &p.OfficeCIDR, "exitIP": &p.ExitIP, "exitID": &p.ExitID, "autoSync": &p.AutoSync, "syncHours": &p.SyncHours, "fallback": &p.Fallback, "failures": &p.Failures, "retrySeconds": &p.RetrySeconds, "lanEnabled": &p.LANEnabled, "viaOffice": &p.ViaOffice}
	for dec.More() {
		key, e := dec.Token()
		k, ok := key.(string)
		if e != nil || !ok || fields[k] == nil {
			return LegacyPreview{}, errors.New("unknown or duplicate legacy field")
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil || string(v) == "null" || json.Unmarshal(v, fields[k]) != nil {
			return LegacyPreview{}, errors.New("legacy field invalid")
		}
		delete(fields, k)
	}
	if _, e = dec.Token(); e != nil {
		return LegacyPreview{}, e
	}
	if _, e = dec.Token(); e != io.EOF {
		return LegacyPreview{}, errors.New("trailing legacy data")
	}
	switch p.Mode {
	case "auto", "direct", "split", "full":
	default:
		return LegacyPreview{}, errors.New("unknown old mode")
	}
	m, e := net.ParseMAC(p.OfficeMAC)
	if e != nil || len(m) != 6 {
		return LegacyPreview{}, errors.New("invalid old MAC")
	}
	sample := contract.NetworkSample{Gateway: p.OfficeGateway, MAC: m.String()}
	base := contract.BaseNetwork{Schema: 1, ID: "00000000000000000000000000000001", Name: "Migration preview", Engine: "openclash", ExitID: p.ExitID, ExitIPv4: p.ExitIP, LAN: []string{p.OfficeCIDR}, Samples: []contract.NetworkSample{sample}}
	if base.Validate() != nil {
		return LegacyPreview{}, errors.New("old network values need manual review")
	}
	ip, e := netip.ParseAddr(sample.Gateway)
	n, ne := netip.ParsePrefix(p.OfficeCIDR)
	if e != nil || ne != nil || !n.Contains(ip) {
		return LegacyPreview{}, errors.New("old gateway not in old LAN")
	}
	return LegacyPreview{Status: "preview-only", NetworkSample: sample, LAN: p.OfficeCIDR, ExitID: p.ExitID, ExitIPv4: p.ExitIP, PreviousMode: p.Mode, SuggestedMode: "direct", Requires: []string{"reconfirm trusted network entrance", "verify current Tailscale identity", "pin independent publisher key", "review LAN and exit permissions", "prepare authorized replacement and rollback"}}, nil
}
