package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

type span struct{ lo, hi uint64 }

func number(a netip.Addr) uint64 { v := a.As4(); return uint64(binary.BigEndian.Uint32(v[:])) }
func fromNum(n uint64) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b)
}
func block(p netip.Prefix) span {
	lo := number(p.Addr())
	return span{lo, lo + (1 << (32 - p.Bits())) - 1}
}

var forbidden = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}

func valid(text string) ([]span, error) {
	vals := strings.Fields(text)
	if len(vals) < 3000 || len(vals) > 14000 {
		return nil, errors.New("unexpected number of prefixes")
	}
	reserved := []netip.Prefix{}
	for _, r := range forbidden {
		reserved = append(reserved, netip.MustParsePrefix(r))
	}
	var total uint64
	ranges := make([]span, 0, len(vals))
	for _, word := range vals {
		p, err := netip.ParsePrefix(word)
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() {
			return nil, errors.New("invalid IPv4 prefix")
		}
		for _, skip := range reserved {
			if p.Overlaps(skip) {
				return nil, errors.New("reserved prefix")
			}
		}
		s := block(p)
		total += s.hi - s.lo + 1
		ranges = append(ranges, s)
	}
	if total < 200000000 || total > 450000000 {
		return nil, errors.New("unexpected address coverage")
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].lo < ranges[j].lo })
	for i := 1; i < len(ranges); i++ {
		if ranges[i].lo <= ranges[i-1].hi {
			return nil, errors.New("overlapping networks")
		}
	}
	return ranges, nil
}
func splitRange(lo, hi uint64, dst *[]string) {
	for lo <= hi {
		size := lo & -lo
		if size == 0 {
			return
		}
		for size > hi-lo+1 {
			size /= 2
		}
		bits := 32
		for s := size; s > 1; s /= 2 {
			bits--
		}
		*dst = append(*dst, netip.PrefixFrom(fromNum(lo), bits).String())
		lo += size
	}
}

var elements = regexp.MustCompile("(?s)elements[[:space:]]*=[[:space:]]*[{]([^}]*)[}]")

func feed(input string) ([]string, error) {
	main, exclude, ok := strings.Cut(input, "\nEXCEPTIONS\n")
	if !ok || !strings.HasPrefix(strings.TrimSpace(main), "define china_ip_route = {") || !strings.Contains(exclude, "set ") {
		return nil, errors.New("incomplete OpenClash source")
	}
	_, body, _ := strings.Cut(main, "{")
	body, _, ok = strings.Cut(body, "}")
	if !ok {
		return nil, errors.New("missing end of address set")
	}
	ranges, err := valid(strings.ReplaceAll(body, ",", " "))
	if err != nil {
		return nil, err
	}
	var exceptions []span
	if m := elements.FindStringSubmatch(exclude); m != nil {
		for _, word := range strings.Fields(strings.ReplaceAll(m[1], ",", " ")) {
			if p, e := netip.ParsePrefix(word); e == nil && p.Addr().Is4() {
				exceptions = append(exceptions, block(p.Masked()))
				continue
			}
			l, h, r := strings.Cut(word, "-")
			if !r {
				h = l
			}
			a, ea := netip.ParseAddr(l)
			b, eb := netip.ParseAddr(h)
			if ea != nil || eb != nil || !a.Is4() || !b.Is4() || a.Compare(b) > 0 {
				return nil, fmt.Errorf("invalid exception")
			}
			exceptions = append(exceptions, span{number(a), number(b)})
		}
	} else if strings.Contains(exclude, "elements") {
		return nil, errors.New("invalid exception set")
	}
	return subtract(ranges, exceptions)
}
func subtract(ranges, exceptions []span) ([]string, error) {
	sort.Slice(exceptions, func(i, j int) bool { return exceptions[i].lo < exceptions[j].lo })
	var out []string
	i := 0
	for _, b := range ranges {
		lo := b.lo
		for i < len(exceptions) && exceptions[i].hi < lo {
			i++
		}
		for j := i; j < len(exceptions) && exceptions[j].lo <= b.hi; j++ {
			x := exceptions[j]
			if lo < x.lo {
				splitRange(lo, x.lo-1, &out)
			}
			if x.hi >= lo {
				lo = x.hi + 1
			}
		}
		if lo <= b.hi {
			splitRange(lo, b.hi, &out)
		}
	}
	if _, e := valid(strings.Join(out, "\n")); e != nil {
		return nil, e
	}
	return out, nil
}

// Keep the gateway's original result (including its own dynamic exceptions)
// separate from user overrides. Never try to reconstruct it from a reduced list.
func updateFeed(dir string, s settings, source []string) (int, error) {
	path := filepath.Join(dir, "cn4.txt")
	original := filepath.Join(dir, "cn4.source.txt")
	fd, err := os.OpenFile(filepath.Join(dir, "desktop-feed.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return 0, err
	}
	defer fd.Close()
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return 0, err
	}
	var data string
	replace := source != nil
	if replace {
		data = strings.Join(source, "\n") + "\n"
	} else {
		raw, e := readLimited(original, 400000)
		if os.IsNotExist(e) {
			raw, e = readLimited(path, 400000)
			replace = true
		}
		if e != nil {
			return 0, e
		}
		data = string(raw)
	}
	ranges, e := valid(data)
	if e != nil {
		return 0, e
	}
	var skip []span
	for _, v := range s.ViaOffice {
		p, e := netip.ParsePrefix(v)
		if e != nil || !p.Addr().Is4() {
			return 0, errors.New("分流例外格式错误")
		}
		skip = append(skip, block(p))
	}
	result, e := subtract(ranges, skip)
	if e != nil {
		return 0, e
	}
	text := strings.Join(result, "\n") + "\n"
	if len(text) > 400000 || len(data) > 400000 {
		return 0, errors.New("地址库超过路由服务限制")
	}
	if replace {
		if e = atomic(original, data); e != nil {
			return 0, e
		}
	}
	old, e := readLimited(path, 400000)
	if source != nil || e != nil || string(old) != text {
		if e = atomic(path, text); e != nil {
			return 0, e
		}
		// The existing route worker refreshes a retained batch after 90 seconds.
		// Let it do so without tearing down unrelated live connections here.
	}
	return len(result), nil
}
