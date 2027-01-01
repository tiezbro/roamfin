package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const (
	state       = "/Users/roamfin-example/.local/state/roamfin/auto"
	self        = "100.101.102.10"
	ts          = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
	defaultID   = "nExampleGateway"
	maxSettings = 65536
)

type settings struct {
	Mode          string   `json:"mode"`
	OfficeGateway string   `json:"officeGateway"`
	OfficeMAC     string   `json:"officeMAC"`
	OfficeCIDR    string   `json:"officeCIDR"`
	ExitIP        string   `json:"exitIP"`
	ExitID        string   `json:"exitID"`
	AutoSync      bool     `json:"autoSync"`
	SyncHours     int      `json:"syncHours"`
	Fallback      bool     `json:"fallback"`
	Failures      int      `json:"failures"`
	RetrySeconds  int      `json:"retrySeconds"`
	LANEnabled    bool     `json:"lanEnabled"`
	ViaOffice     []string `json:"viaOffice"`
}

func defaults() settings {
	return settings{Mode: "auto", OfficeGateway: "192.168.50.2", OfficeMAC: "02:00:00:00:50:01", OfficeCIDR: "192.168.50.0/24", ExitIP: "100.101.102.1", ExitID: defaultID, AutoSync: true, SyncHours: 6, Fallback: false, Failures: 3, RetrySeconds: 90, LANEnabled: true, ViaOffice: []string{}}
}

var idPattern = regexp.MustCompile(`^n[A-Za-z0-9_-]{3,63}$`)

func decode(raw []byte) (settings, error) {
	s := defaults()
	if len(raw) > maxSettings {
		return s, errors.New("配置文件过大")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	obj, err := dec.Token()
	if err != nil || obj != json.Delim('{') {
		return s, errors.New("需要 JSON 配置对象")
	}
	fields := map[string]any{
		"mode": &s.Mode, "officeGateway": &s.OfficeGateway, "officeMAC": &s.OfficeMAC, "officeCIDR": &s.OfficeCIDR, "exitIP": &s.ExitIP, "exitID": &s.ExitID, "autoSync": &s.AutoSync, "syncHours": &s.SyncHours, "fallback": &s.Fallback, "failures": &s.Failures, "retrySeconds": &s.RetrySeconds, "lanEnabled": &s.LANEnabled, "viaOffice": &s.ViaOffice,
	}
	for dec.More() {
		key, err := dec.Token()
		k, ok := key.(string)
		if err != nil || !ok || fields[k] == nil {
			return s, errors.New("配置项未知或重复")
		}
		var val json.RawMessage
		if dec.Decode(&val) != nil || string(val) == "null" || json.Unmarshal(val, fields[k]) != nil {
			return s, fmt.Errorf("配置项 %s 类型不正确", k)
		}
		delete(fields, k)
	}
	if _, err = dec.Token(); err != nil {
		return s, errors.New("配置格式错误")
	}
	if _, err = dec.Token(); err != io.EOF {
		return s, errors.New("配置尾部存在无效内容")
	}
	return s, s.validate()
}
func (s *settings) validate() error {
	switch s.Mode {
	case "auto", "direct", "split", "full":
	default:
		return errors.New("网络模式无效")
	}
	lan, e := netip.ParsePrefix(s.OfficeCIDR)
	if e != nil || !lan.Addr().Is4() || !lan.Addr().IsPrivate() || lan != lan.Masked() || lan.Bits() < 8 || lan.Bits() > 30 || !fromNum(block(lan).hi).IsPrivate() {
		return errors.New("办公室子网应为私有 IPv4 CIDR，前缀长度为 8 至 30")
	}
	gw, e := netip.ParseAddr(s.OfficeGateway)
	if e != nil || !lan.Contains(gw) || gw == lan.Addr() || number(gw) == block(lan).hi {
		return errors.New("办公室网关必须是子网内可用的 IPv4 地址")
	}
	mac, e := net.ParseMAC(s.OfficeMAC)
	if e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return errors.New("请输入 6 字节单播 MAC 地址")
	}
	s.OfficeMAC = mac.String()
	ip, e := netip.ParseAddr(s.ExitIP)
	if e != nil || !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || s.ExitIP == self || s.ExitIP == "100.100.100.100" {
		return errors.New("请选择有效的 Tailscale 出口 IPv4 地址")
	}
	if !idPattern.MatchString(s.ExitID) {
		return errors.New("出口节点 ID 无效")
	}
	if s.SyncHours < 1 || s.SyncHours > 168 {
		return errors.New("同步间隔应在 1 至 168 小时之间")
	}
	if s.Failures < 1 || s.Failures > 10 {
		return errors.New("连续失败次数应在 1 至 10 次之间")
	}
	if s.RetrySeconds < 15 || s.RetrySeconds > 3600 {
		return errors.New("重试间隔应在 15 至 3600 秒之间")
	}
	if len(s.ViaOffice) > 256 {
		return errors.New("最多支持 256 条分流例外")
	}
	seen := map[string]bool{}
	for i, text := range s.ViaOffice {
		if !strings.Contains(text, "/") {
			text += "/32"
		}
		p, e := netip.ParsePrefix(text)
		if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
			return fmt.Errorf("第 %d 条例外需要有效的 IPv4 地址或公网网段", i+1)
		}
		for _, skip := range forbidden {
			if p.Overlaps(netip.MustParsePrefix(skip)) {
				return fmt.Errorf("第 %d 条例外包含私网或保留地址", i+1)
			}
		}
		if seen[p.String()] {
			return fmt.Errorf("第 %d 条例外重复", i+1)
		}
		seen[p.String()] = true
		s.ViaOffice[i] = p.String()
	}
	return nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("文件类型或大小不正确")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("读取文件失败")
	}
	return raw, nil
}
func readSettings(dir string) (settings, error) {
	raw, e := readLimited(filepath.Join(dir, "settings.json"), maxSettings)
	if os.IsNotExist(e) {
		return defaults(), nil
	}
	if e != nil {
		return settings{}, e
	}
	return decode(raw)
}
func atomic(path, s string) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(s)
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func exists(path string) bool { _, e := os.Stat(path); return e == nil }
