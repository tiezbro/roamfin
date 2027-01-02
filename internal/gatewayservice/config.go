// Package gatewayservice describes the clean, independently supervised
// gateway services. It neither installs services nor changes networking.
package gatewayservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/rulesource"
)

const (
	Binary      = "/usr/lib/roamfin-gateway/roamfin-rules"
	ConfigPath  = "/etc/roamfin-gateway/config.json"
	StateDir    = "/etc/roamfin-gateway/state"
	CaptureDir  = "/var/run/roamfin-gateway-capture"
	ServiceUser = "roamfin"
)

var basePattern = regexp.MustCompile("^[0-9a-f]{32}$")

type Config struct {
	Schema          int    `json:"schema"`
	Base            string `json:"baseId"`
	Endpoint        string `json:"endpoint"`
	ProfileEndpoint string `json:"profileEndpoint,omitempty"`
	Source          string `json:"source"`
	Direct          string `json:"direct,omitempty"`
	Exceptions      string `json:"exceptions,omitempty"`
	Pin             string `json:"pin,omitempty"`
	ExceptionsPin   string `json:"exceptionsPin,omitempty"`
	TTLSeconds      int    `json:"ttlSeconds"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

func (c Config) TeamTransport() bool {
	u, e := url.Parse(c.Endpoint)
	if e != nil {
		return false
	}
	_, e = contract.TeamRuleAddress(c.Endpoint, u.Hostname())
	return e == nil
}
func (c Config) Bind() (string, error) {
	if c.TeamTransport() {
		u, _ := url.Parse(c.Endpoint)
		address, e := contract.TeamRuleAddress(c.Endpoint, u.Hostname())
		if e == nil && c.ProfileEndpoint == "" {
			return address, nil
		}
		member, m := contract.TeamProfileAddress(c.ProfileEndpoint, u.Hostname())
		if e != nil || m != nil || address == member {
			return "", errors.New("required separate team metadata grant port")
		}
		return address, nil
	}
	if c.ProfileEndpoint != "" {
		return "", errors.New("unexpected legacy profile endpoint")
	}
	if e := contract.ValidateRuleEndpoint(c.Endpoint); e != nil {
		return "", e
	}
	u, _ := url.Parse(c.Endpoint)
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1024 || port > 65535 {
		return "", errors.New("gateway service requires explicit unprivileged Tailnet port")
	}
	return net.JoinHostPort(u.Hostname(), strconv.Itoa(port)), nil
}
func (c Config) Validate() error {
	if c.Schema != 1 || !basePattern.MatchString(c.Base) || c.TTLSeconds < 60 || c.TTLSeconds > int(contract.MaxSnapshotAge/time.Second) || c.IntervalSeconds < 10 || c.IntervalSeconds >= c.TTLSeconds/2 || c.IntervalSeconds > 3600 {
		return errors.New("invalid gateway configuration or intervals")
	}
	if _, e := c.Bind(); e != nil {
		return e
	}
	switch c.Source {
	case "openclash":
		if c.Direct != "" || c.Exceptions != "" || c.Pin != "" || c.ExceptionsPin != "" {
			return errors.New("unexpected OpenClash arguments")
		}
	case "cidr-file":
		if !filepath.IsAbs(c.Direct) || c.Exceptions != "" && !filepath.IsAbs(c.Exceptions) || c.Pin != "" || c.ExceptionsPin != "" {
			return errors.New("invalid CIDR file source")
		}
	case "cidr-https":
		if (c.Exceptions == "") != (c.ExceptionsPin == "") {
			return errors.New("HTTPS exception pin mismatch")
		}
		f, e := rulesource.NewHTTPSFetcher(c.Direct, c.Pin)
		if e != nil {
			return e
		}
		f.Close()
		if c.Exceptions != "" {
			f, e = rulesource.NewHTTPSFetcher(c.Exceptions, c.ExceptionsPin)
			if e != nil {
				return e
			}
			f.Close()
		}
	default:
		return errors.New("unsupported gateway source")
	}
	return nil
}
func Decode(raw []byte) (Config, error) {
	var c Config
	if len(raw) == 0 || len(raw) > 16384 || json.Unmarshal(raw, &c) != nil {
		return c, errors.New("invalid gateway config")
	}
	b, e := json.Marshal(c)
	if e != nil || !bytes.Equal(raw, b) {
		return Config{}, errors.New("gateway config must be canonical")
	}
	return c, c.Validate()
}
func (c Config) WatchArgs() []string {
	args := []string{"--state", StateDir, "--base", c.Base, "--source", c.Source, "--ttl", strconv.Itoa(c.TTLSeconds) + "s", "--interval", strconv.Itoa(c.IntervalSeconds) + "s"}
	if c.Source == "openclash" {
		return append(args, "--capture-dir", CaptureDir)
	}
	args = append(args, "--direct", c.Direct)
	if c.Exceptions != "" {
		args = append(args, "--exceptions", c.Exceptions)
	}
	if c.Pin != "" {
		args = append(args, "--pin", c.Pin)
	}
	if c.ExceptionsPin != "" {
		args = append(args, "--exceptions-pin", c.ExceptionsPin)
	}
	return args
}
func (c Config) CaptureArgs() []string {
	return []string{"--capture-dir", CaptureDir, "--interval", strconv.Itoa(c.IntervalSeconds) + "s"}
}

type ServiceFile struct {
	Name, Contents string
	Mode           uint32
}

func ServiceFiles(manager, source string) ([]ServiceFile, error) {
	if source != "openclash" && source != "cidr-file" && source != "cidr-https" {
		return nil, errors.New("unsupported source")
	}
	switch manager {
	case "systemd":
		unit := func(component, user, write, cap string) ServiceFile {
			extra := ""
			if component == "capture" {
				extra = "RuntimeDirectory=roamfin-gateway-capture\nRuntimeDirectoryMode=0750\n"
			}
			return ServiceFile{"roamfin-gateway-" + component + ".service", "[Unit]\nDescription=Roamfin gateway " + component + "\nAfter=network-online.target\n[Service]\nType=simple\nUser=" + user + "\nGroup=" + ServiceUser + "\nExecStart=" + Binary + " service --component " + component + "\nRestart=on-failure\nRestartSec=5\nUMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=" + write + "\nCapabilityBoundingSet=" + cap + "\n" + extra + "[Install]\nWantedBy=multi-user.target\n", 0644}
		}
		files := []ServiceFile{unit("serve", ServiceUser, StateDir, ""), unit("watch", ServiceUser, StateDir, "")}
		if source == "openclash" {
			files = append(files, unit("capture", "root", CaptureDir, "CAP_NET_ADMIN"))
		}
		return files, nil
	case "procd":
		script := `#!/bin/sh /etc/rc.common
USE_PROCD=1
START=95
STOP=10
start_service() {
 procd_open_instance serve
 procd_set_param command /usr/lib/roamfin-gateway/roamfin-rules service --component serve
 procd_set_param user roamfin
 procd_set_param group roamfin
 procd_set_param respawn 3600 5 0
 procd_close_instance
 procd_open_instance watch
 procd_set_param command /usr/lib/roamfin-gateway/roamfin-rules service --component watch
 procd_set_param user roamfin
 procd_set_param group roamfin
 procd_set_param respawn 3600 5 0
 procd_close_instance
`
		if source == "openclash" {
			script += ` procd_open_instance capture
 procd_set_param command /usr/lib/roamfin-gateway/roamfin-rules service --component capture
 procd_set_param respawn 3600 5 0
 procd_close_instance
`
		}
		return []ServiceFile{{"roamfin-gateway", script + "}\n", 0755}}, nil
	default:
		return nil, errors.New("unsupported service manager")
	}
}
