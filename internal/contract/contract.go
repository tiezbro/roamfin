// Package contract defines the v1 on-disk and signed interchange boundary.
// It performs no network operations and does not grant access or start services.
package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const Schema = 1
const MaxWire = 1 << 20
const MaxProfileAge = 7 * 24 * time.Hour
const MaxSnapshotAge = 24 * time.Hour

type Role string

const (
	Administrator Role = "administrator"
	TeamMember    Role = "team-member"
	SharedExit    Role = "shared-exit"
)

type NetworkSample struct {
	Gateway      string `json:"gateway"`
	MAC          string `json:"mac"`
	CIDR         string `json:"cidr,omitempty"`
	Role         string `json:"role,omitempty"`
	Source       string `json:"source,omitempty"`
	TCPProbePort uint16 `json:"tcpProbePort,omitempty"`
}

type BaseNetwork struct {
	Schema          int              `json:"schema"`
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Samples         []NetworkSample  `json:"samples"`
	ExitID          string           `json:"exitId"`
	ExitIPv4        string           `json:"exitIPv4"`
	Engine          string           `json:"engine"`
	RuleEndpoint    string           `json:"ruleEndpoint"`
	ProfileEndpoint string           `json:"profileEndpoint,omitempty"`
	LAN             []string         `json:"lan"`
	Identity        *NetworkIdentity `json:"identity,omitempty"`
}

type LocalBinding struct {
	Schema       int    `json:"schema"`
	BaseID       string `json:"baseId"`
	UID          uint32 `json:"uid"`
	DeviceID     string `json:"deviceId"`
	TailnetID    string `json:"tailnetId"`
	Role         Role   `json:"role"`
	SSHRouter    string `json:"sshRouter,omitempty"`
	SSHExit      string `json:"sshExit,omitempty"`
	PublisherKey []byte `json:"publisherKey"`
}

type TeamProfile struct {
	Schema          int              `json:"schema"`
	BaseID          string           `json:"baseId"`
	Name            string           `json:"name"`
	Role            Role             `json:"role"`
	Revision        uint64           `json:"revision"`
	Issued          int64            `json:"issued"`
	Expires         int64            `json:"expires"`
	ExitID          string           `json:"exitId"`
	ExitIPv4        string           `json:"exitIPv4"`
	RuleEndpoint    string           `json:"ruleEndpoint"`
	ProfileEndpoint string           `json:"profileEndpoint,omitempty"`
	LAN             []string         `json:"lan"`
	Samples         []NetworkSample  `json:"samples,omitempty"`
	Identity        *NetworkIdentity `json:"identity,omitempty"`
}

type RuleSnapshot struct {
	Schema     int      `json:"schema"`
	BaseID     string   `json:"baseId"`
	Revision   uint64   `json:"revision"`
	Issued     int64    `json:"issued"`
	Expires    int64    `json:"expires"`
	Source     string   `json:"source"`
	Direct     []string `json:"direct"`
	Exceptions []string `json:"exceptions"`
	Digest     string   `json:"digest"`
}

type Signed struct {
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"`
}

var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var nodePattern = regexp.MustCompile(`^n[A-Za-z0-9_-]{3,63}$`)
var atomPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var sshPattern = regexp.MustCompile(`^[A-Za-z0-9_][-A-Za-z0-9_.]{0,252}$`)
var tailPrefix = netip.MustParsePrefix("100.64.0.0/10")
var privateRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	tailPrefix, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func NewID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func validName(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 48 && len(s) <= 192 && strings.TrimSpace(s) == s && s != "" && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}
func validRole(r Role) bool { return r == Administrator || r == TeamMember || r == SharedExit }
func validExit(id, ip string) bool {
	addr, e := netip.ParseAddr(ip)
	return nodePattern.MatchString(id) && e == nil && tailPrefix.Contains(addr) && ip != "100.100.100.100"
}

// PrivatePrefix accepts canonical IPv4 networks entirely within RFC 1918.
func PrivatePrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() {
		return false
	}
	for _, r := range privateRanges {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return true
		}
	}
	return false
}
func validLAN(list []string) bool {
	if list == nil || len(list) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, s := range list {
		p, e := netip.ParsePrefix(s)
		if e != nil || !PrivatePrefix(p) || p.String() != s || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

// Member endpoints must be explicit HTTPS addresses of a Tailscale IP. A
// separate verified TLS identity and service-side authorization are still required.
// Hostnames, redirects and arbitrary URLs are not accepted by this wire version.
func ValidateRuleEndpoint(raw string) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Path != "/v1/rules" || u.Hostname() == "" || u.Opaque != "" {
		return errors.New("invalid rule endpoint")
	}
	ip, e := netip.ParseAddr(u.Hostname())
	if e != nil || !tailPrefix.Contains(ip) || ip.String() == "100.100.100.100" {
		return errors.New("rule endpoint must use a Tailscale address")
	}
	if port := u.Port(); port != "" {
		p, e := strconv.Atoi(port)
		if e != nil || p < 1 || p > 65535 || fmt.Sprint(p) != port {
			return errors.New("invalid port")
		}
	}
	return nil
}

// TeamRuleAddress accepts the certificate-free protocol only on the exact
// bound Tailscale peer and an explicit private proxy port. It does not by
// itself establish that the peer is authenticated; the transport must do so.
func TeamRuleAddress(raw, exitIP string) (string, error) {
	return teamArtifactAddress(raw, exitIP, "/v1/rules")
}
func TeamProfileAddress(raw, exitIP string) (string, error) {
	return teamArtifactAddress(raw, exitIP, "/v1/profile")
}
func teamArtifactAddress(raw, exitIP, path string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Path != path || u.Opaque != "" || u.Hostname() != exitIP {
		return "", errors.New("invalid team rule endpoint")
	}
	ip, err := netip.ParseAddr(exitIP)
	if err != nil || !ip.Is4() || !tailPrefix.Contains(ip) || ip.String() == "100.100.100.100" {
		return "", errors.New("invalid Tailnet peer")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1024 || port > 65535 || strconv.Itoa(port) != u.Port() || u.Host != net.JoinHostPort(exitIP, u.Port()) {
		return "", errors.New("invalid private rule port")
	}
	return u.Host, nil
}
func (b BaseNetwork) UsesTeamTransport() bool {
	_, e := TeamRuleAddress(b.RuleEndpoint, b.ExitIPv4)
	return e == nil
}

func (b BaseNetwork) Validate() error {
	if b.Schema != Schema || !idPattern.MatchString(b.ID) || !validName(b.Name) || !validExit(b.ExitID, b.ExitIPv4) || !validLAN(b.LAN) || len(b.Samples) > 16 {
		return errors.New("invalid base network")
	}
	if b.Engine != "openclash" && b.Engine != "cidr-file" && b.Engine != "cidr-https" {
		return errors.New("unsupported engine")
	}
	seen := map[NetworkSample]bool{}
	for _, s := range b.Samples {
		ip, e := netip.ParseAddr(s.Gateway)
		mac, m := net.ParseMAC(s.MAC)
		if e != nil || !ip.Is4() || !ip.IsPrivate() || m != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || mac.String() != s.MAC || seen[s] {
			return errors.New("invalid trusted network sample")
		}
		seen[s] = true
	}
	if e := b.validateIdentity(); e != nil {
		return e
	}
	if b.ProfileEndpoint != "" {
		if !b.UsesTeamTransport() {
			return errors.New("legacy Base cannot use team profile endpoint")
		}
		if _, e := TeamProfileAddress(b.ProfileEndpoint, b.ExitIPv4); e != nil {
			return e
		}
	}
	if b.RuleEndpoint != "" && !b.UsesTeamTransport() {
		return ValidateRuleEndpoint(b.RuleEndpoint)
	}
	return nil
}
func (b LocalBinding) Validate(uid uint32, device, tailnet string) error {
	if b.Schema != Schema || !idPattern.MatchString(b.BaseID) || uid < 501 || b.UID != uid || !atomPattern.MatchString(device) || device != b.DeviceID || !atomPattern.MatchString(tailnet) || tailnet != b.TailnetID || !validRole(b.Role) || len(b.PublisherKey) != ed25519.PublicKeySize {
		return errors.New("binding identity mismatch")
	}
	for _, v := range []string{b.SSHRouter, b.SSHExit} {
		if v != "" && (b.Role != Administrator || !sshPattern.MatchString(v)) {
			return errors.New("invalid management reference")
		}
	}
	return nil
}
func validTimes(issued, expires int64, now time.Time, limit time.Duration) bool {
	return issued > 0 && expires > issued && expires-issued <= int64(limit/time.Second) && issued <= now.Unix() && expires > now.Unix()
}

// MemberBase maps the signed scope to the local representation. Callers
// accepting a document must authenticate it with VerifyTeam first.
func (p TeamProfile) MemberBase() BaseNetwork {
	return BaseNetwork{Schema: p.Schema, ID: p.BaseID, Name: p.Name, Samples: p.Samples, ExitID: p.ExitID, ExitIPv4: p.ExitIPv4,
		Engine: "cidr-https", RuleEndpoint: p.RuleEndpoint, ProfileEndpoint: p.ProfileEndpoint, LAN: p.LAN, Identity: p.Identity}
}

func (p TeamProfile) Validate(now time.Time) error {
	if (p.Role != TeamMember && p.Role != SharedExit) || p.Revision == 0 || !validTimes(p.Issued, p.Expires, now, MaxProfileAge) ||
		p.RuleEndpoint == "" || (p.Role == SharedExit && (len(p.LAN) != 0 || len(p.Samples) != 0)) {
		return errors.New("invalid team profile")
	}
	if p.Identity != nil && (p.Role != TeamMember || p.Identity.ObservedAt > p.Issued) {
		return errors.New("invalid signed network identity")
	}
	base := p.MemberBase()
	if err := base.Validate(); err != nil {
		return err
	}
	if base.UsesTeamTransport() {
		rules, _ := TeamRuleAddress(p.RuleEndpoint, p.ExitIPv4)
		profile, e := TeamProfileAddress(p.ProfileEndpoint, p.ExitIPv4)
		if e != nil || (p.Role == SharedExit && profile != rules) || (p.Role == TeamMember && profile == rules) {
			return errors.New("team profile must use its authorized role endpoint")
		}
	}
	return nil
}
func prefixList(list []string, emptyOK bool) error {
	if list == nil || len(list) > 14000 || (!emptyOK && len(list) == 0) {
		return errors.New("invalid prefix count")
	}
	var prior netip.Prefix
	for _, s := range list {
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 || p.String() != s {
			return errors.New("invalid IPv4 prefix")
		}
		for _, f := range forbidden {
			if p.Overlaps(f) {
				return errors.New("reserved IPv4 prefix")
			}
		}
		if prior.IsValid() && (p.Addr().Compare(prior.Addr()) <= 0 || p.Overlaps(prior)) {
			return errors.New("prefixes must be sorted and disjoint")
		}
		prior = p
	}
	return nil
}

// Digest binds the exact ordered direct and exception lists.
func (s RuleSnapshot) ContentDigest() string {
	b, _ := json.Marshal(struct {
		Direct     []string `json:"direct"`
		Exceptions []string `json:"exceptions"`
	}{s.Direct, s.Exceptions})
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}
func (s RuleSnapshot) Validate(now time.Time) error {
	if s.Schema != Schema || !idPattern.MatchString(s.BaseID) || s.Revision == 0 || !validTimes(s.Issued, s.Expires, now, MaxSnapshotAge) || s.Digest != s.ContentDigest() {
		return errors.New("invalid rule snapshot")
	}
	switch s.Source {
	case "openclash", "cidr-file", "cidr-https":
	default:
		return errors.New("unknown rule source")
	}
	if err := prefixList(s.Direct, false); err != nil {
		return err
	}
	if err := prefixList(s.Exceptions, true); err != nil {
		return err
	}
	// OpenClash retains the existing coverage floor/ceiling. Explicit custom
	// CIDR sources are allowed to be small, but still cannot include reserved IPs.
	var addresses uint64
	for _, v := range s.Direct {
		p, _ := netip.ParsePrefix(v)
		addresses += uint64(1) << (32 - p.Bits())
	}
	if s.Source == "openclash" && (len(s.Direct) < 3000 || addresses < 200000000 || addresses > 450000000) {
		return errors.New("unexpected OpenClash coverage")
	}
	if addresses > 450000000 {
		return errors.New("unexpected direct coverage")
	}
	_, err := s.EffectiveDirect()
	return err
}

// decodeCanonical rejects unknown/duplicate fields, noncanonical encodings,
// and trailing data. Both signer and verifier use the same encoding.
func decodeCanonical(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > MaxWire {
		return errors.New("invalid encoded size")
	}
	if e := json.Unmarshal(raw, dst); e != nil {
		return errors.New("invalid encoded document")
	}
	reencoded, e := json.Marshal(dst)
	if e != nil || !bytes.Equal(reencoded, raw) {
		return errors.New("noncanonical document")
	}
	return nil
}
func signingBytes(kind string, payload []byte) []byte {
	return append([]byte("roamfin/v1/"+kind+"\x00"), payload...)
}
func sign(kind string, payload any, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	raw, e := json.Marshal(payload)
	if e != nil {
		return nil, e
	}
	out, e := json.Marshal(Signed{Kind: kind, Payload: raw, Signature: ed25519.Sign(key, signingBytes(kind, raw))})
	if e != nil || len(out) > MaxWire {
		return nil, errors.New("encoded document exceeds limit")
	}
	return out, nil
}
func verify(raw []byte, kind string, pinned ed25519.PublicKey, dst any) error {
	if len(pinned) != ed25519.PublicKeySize {
		return errors.New("publisher not pinned")
	}
	var env Signed
	if err := decodeCanonical(raw, &env); err != nil {
		return err
	}
	if env.Kind != kind || !ed25519.Verify(pinned, signingBytes(kind, env.Payload), env.Signature) {
		return errors.New("publisher or signature mismatch")
	}
	return decodeCanonical(env.Payload, dst)
}
func SignTeam(p TeamProfile, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if err := p.Validate(now); err != nil {
		return nil, err
	}
	return sign("team", p, key)
}

// HistoricalTeam is only for the publisher's previously signed configuration
// and the renewal path; an expired document is never an active grant.
func HistoricalTeam(raw []byte, pinned ed25519.PublicKey, baseID string, now time.Time) (TeamProfile, error) {
	var p TeamProfile
	if e := verify(raw, "team", pinned, &p); e != nil {
		return TeamProfile{}, e
	}
	if p.BaseID != baseID || p.Issued > now.Unix() || p.Validate(time.Unix(p.Issued, 0)) != nil {
		return TeamProfile{}, errors.New("invalid historical team profile")
	}
	return p, nil
}
func VerifyTeam(raw []byte, pinned ed25519.PublicKey, baseID string, after uint64, now time.Time) (TeamProfile, error) {
	var p TeamProfile
	if err := verify(raw, "team", pinned, &p); err != nil {
		return TeamProfile{}, err
	}
	if err := p.Validate(now); err != nil {
		return TeamProfile{}, err
	}
	if (baseID != "" && p.BaseID != baseID) || p.Revision <= after {
		return TeamProfile{}, errors.New("base or revision mismatch")
	}
	return p, nil
}
func SignRules(s RuleSnapshot, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if err := s.Validate(now); err != nil {
		return nil, err
	}
	return sign("rules", s, key)
}
func VerifyRules(raw []byte, pinned ed25519.PublicKey, baseID string, after uint64, now time.Time) (RuleSnapshot, error) {
	var s RuleSnapshot
	if err := verify(raw, "rules", pinned, &s); err != nil {
		return RuleSnapshot{}, err
	}
	if err := s.Validate(now); err != nil {
		return RuleSnapshot{}, err
	}
	if s.BaseID != baseID || s.Revision <= after {
		return RuleSnapshot{}, errors.New("base or revision mismatch")
	}
	return s, nil
}

// VerifyHistoricalRules authenticates a previously published snapshot to
// recover its revision floor. Its return value must never be used to serve
// or install routes without a separate fresh VerifyRules call.
func VerifyHistoricalRules(raw []byte, pinned ed25519.PublicKey, baseID string) (RuleSnapshot, error) {
	var s RuleSnapshot
	if err := verify(raw, "rules", pinned, &s); err != nil {
		return RuleSnapshot{}, err
	}
	if s.BaseID != baseID || s.Validate(time.Unix(s.Issued, 0)) != nil {
		return RuleSnapshot{}, errors.New("invalid historical snapshot")
	}
	return s, nil
}
