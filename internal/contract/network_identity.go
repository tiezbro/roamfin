package contract

import (
	"errors"
	"net/netip"
	"regexp"
)

// NetworkIdentity describes the provenance of BaseNetwork.LAN and Samples.
// The complete flag covers the reviewed LAN scope, even if an entrance still
// needs confirmation. Observation time is historical evidence, never a TTL.
type NetworkIdentity struct {
	Version    int    `json:"version"`
	Revision   uint64 `json:"revision"`
	ObservedAt int64  `json:"observedAt"`
	RouterPin  string `json:"routerPin,omitempty"`
	ExitPin    string `json:"exitPin,omitempty"`
	Complete   bool   `json:"complete"`
	// A measurement target grants no entrance or access. A missing scope
	// retains the original pinned SSH sample validation for old documents.
	ProbeRouter string `json:"probeRouter,omitempty"`
	ProbeLAN    string `json:"probeLan,omitempty"`
}

var hostPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TeamTemplate is the only projection of an administrator's Base for
// publication. The publisher supplies grant revision and lifetime separately.
func (b BaseNetwork) TeamTemplate(role Role) (TeamProfile, error) {
	if b.Validate() != nil || b.RuleEndpoint == "" || role != TeamMember && role != SharedExit {
		return TeamProfile{}, errors.New("valid Base and member role required")
	}
	t := TeamProfile{Schema: Schema, BaseID: b.ID, Name: b.Name, Role: role, ExitID: b.ExitID,
		ExitIPv4: b.ExitIPv4, RuleEndpoint: b.RuleEndpoint, LAN: []string{}}
	if role == TeamMember {
		t.LAN = append(t.LAN, b.LAN...)
		t.Samples = append([]NetworkSample(nil), b.Samples...)
		if b.Identity != nil {
			id := *b.Identity
			t.Identity = &id
		}
	}
	return t, nil
}

// DecodeBase checks the exact bytes reviewed for export and re-signing.
func DecodeBase(raw []byte) (BaseNetwork, error) {
	var b BaseNetwork
	if err := decodeCanonical(raw, &b); err != nil {
		return BaseNetwork{}, err
	}
	if err := b.Validate(); err != nil {
		return BaseNetwork{}, err
	}
	return b, nil
}

// Called after LAN, IP and MAC syntax validation. Legacy pairs keep their
// exact wire shape. Evidence fields always travel with their version.
func (b BaseNetwork) validateIdentity() error {
	id := b.Identity
	if id == nil {
		for _, s := range b.Samples {
			if s.CIDR != "" || s.Role != "" || s.Source != "" {
				return errors.New("entrance evidence requires a network identity")
			}
		}
		return nil
	}
	if id.Version != 1 || id.Revision == 0 || id.ObservedAt <= 0 ||
		id.RouterPin != "" && !hostPin.MatchString(id.RouterPin) ||
		id.ExitPin != "" && (!hostPin.MatchString(id.ExitPin) || id.RouterPin == "" || id.ExitPin == id.RouterPin) {
		return errors.New("invalid network identity version, revision, time or SSH pin")
	}
	lan := make(map[string]netip.Prefix, len(b.LAN))
	for _, cidr := range b.LAN {
		p := netip.MustParsePrefix(cidr)
		if p.Bits() > 30 {
			continue // Host and point-to-point grants cannot establish a LAN.
		}
		for _, other := range lan {
			if other.Overlaps(p) {
				return errors.New("ambiguous Base LAN scope")
			}
		}
		lan[cidr] = p
	}
	if id.Complete && len(lan) == 0 {
		return errors.New("complete network identity requires a LAN")
	}
	confirmed := id.ProbeRouter == ""
	if id.ProbeLAN != "" {
		p, ok := lan[id.ProbeLAN]
		ip, err := netip.ParseAddr(id.ProbeRouter)
		if !ok || err != nil || !ip.Is4() || !ip.IsPrivate() || !p.Contains(ip) || ip == p.Addr() || !p.Contains(ip.Next()) || id.ProbeRouter == b.ExitIPv4 || !id.Complete {
			return errors.New("probe router must be a usable private host on the exact approved LAN")
		}
		confirmed = true
	}
	last := ""
	for _, s := range b.Samples {
		ip := netip.MustParseAddr(s.Gateway)
		p, ok := lan[s.CIDR]
		if !ok || s.Role != "lan" || s.Gateway <= last || !p.Contains(ip) || ip == p.Addr() || !p.Contains(ip.Next()) {
			return errors.New("entrances must be distinct, sorted LAN hosts in the authorized scope")
		}
		last = s.Gateway
		switch s.Source {
		case "dhcp", "interface":
			confirmed = confirmed || s.Gateway == id.ProbeRouter
			if id.RouterPin == "" {
				return errors.New("SSH entrance requires a pinned router")
			}
		case "physical", "legacy":
		default:
			return errors.New("unknown entrance source")
		}
	}
	if !confirmed {
		return errors.New("remote probe requires an explicitly confirmed SSH LAN router")
	}
	return nil
}
