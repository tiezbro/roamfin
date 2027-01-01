package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	"github.com/tiezbro/roamfin/internal/rulesource"
)

const captureName = "nft-table.json"

// Capture is supplied by a separate privileged process. The directory is
// root-owned, group-readable/traversable, and not modifiable by the publisher.
func captureDirectory(dir string, owner uint32) (*os.File, *syscall.Stat_t, error) {
	if !filepath.IsAbs(dir) {
		return nil, nil, errors.New("capture directory must be absolute")
	}
	f, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, errors.New("capture directory unavailable")
	}
	st, e := f.Stat()
	if e != nil || !st.IsDir() || st.Mode().Perm()&0027 != 0 {
		f.Close()
		return nil, nil, errors.New("unsafe capture directory mode")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != owner {
		f.Close()
		return nil, nil, errors.New("capture directory owner mismatch")
	}
	return f, sys, nil
}

func captureWrite(dir string, owner uint32, raw []byte) error {
	if len(raw) == 0 || len(raw) > rulesource.MaxInput {
		return errors.New("invalid capture size")
	}
	d, stat, e := captureDirectory(dir, owner)
	if e != nil {
		return e
	}
	defer d.Close()
	f, e := os.CreateTemp(dir, ".nft-pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chown(int(owner), int(stat.Gid)); e != nil {
		return e
	}
	if e = f.Chmod(0640); e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, captureName)); e != nil {
		return e
	}
	return d.Sync()
}
func readCapture(dir string, owner uint32, now time.Time, ttl time.Duration) ([]byte, time.Duration, error) {
	d, stat, e := captureDirectory(dir, owner)
	if e != nil {
		return nil, 0, e
	}
	defer d.Close()
	f, e := os.OpenFile(filepath.Join(dir, captureName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, 0, errors.New("capture unavailable")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 || st.Size() > rulesource.MaxInput || st.Size() < 1 {
		return nil, 0, errors.New("unsafe capture file")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != owner || sys.Gid != stat.Gid || sys.Nlink != 1 {
		return nil, 0, errors.New("capture owner or link mismatch")
	}
	age := now.Sub(st.ModTime())
	if age < 0 || age >= ttl-time.Second {
		return nil, 0, errors.New("stale or future capture")
	}
	b, e := io.ReadAll(io.LimitReader(f, rulesource.MaxInput+1))
	if e != nil || len(b) > rulesource.MaxInput {
		return nil, 0, errors.New("capture read failed")
	}
	// Expiry cannot move beyond the original observation time + TTL even
	// when a capture loop breaks, or the publisher restarts and rereads it.
	return b, ttl - age, nil
}
func captureCommand(args []string, out io.Writer, observe func() ([]byte, error)) error {
	f := flag.NewFlagSet("capture-openclash", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("capture-dir", "", "pre-created root-owned capture directory")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || os.Getuid() != 0 {
		return errors.New("capture requires root and dedicated directory")
	}
	raw, e := observe()
	if e != nil {
		return e
	}
	if e = captureWrite(*dir, 0, raw); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "capture-replaced"})
}

type observation struct {
	direct, except []byte
	ttl            time.Duration
}
type observeRules func(context.Context, time.Time) (observation, error)
type watchConfig struct {
	dir, base, source string
	interval, ttl     time.Duration
}

func publishObservation(ctx context.Context, c watchConfig, at time.Time, read observeRules) (contract.RuleSnapshot, error) {
	data, e := read(ctx, at)
	if e != nil {
		return contract.RuleSnapshot{}, e
	}
	if data.ttl <= time.Second || data.ttl > c.ttl {
		return contract.RuleSnapshot{}, errors.New("invalid observation expiry")
	}
	renewBefore := max(c.ttl/3, c.interval+publisherPoll(c.ttl, c.interval))
	return ruleservice.SignCandidateIfNeeded(c.dir, c.base, at, renewBefore, func(rev uint64) (contract.RuleSnapshot, error) {
		switch c.source {
		case "openclash":
			return rulesource.ActiveOpenClash(c.base, rev, at, data.ttl, data.direct)
		case "cidr-file":
			return rulesource.FromCIDR(c.base, rev, at, data.ttl, data.direct, data.except)
		case "cidr-https":
			return rulesource.FromHTTPS(c.base, rev, at, data.ttl, data.direct, data.except)
		default:
			return contract.RuleSnapshot{}, errors.New("unknown source")
		}
	})
}
func runWatch(ctx context.Context, cfg watchConfig, read observeRules, out io.Writer, once bool) error {
	if cfg.interval < time.Second || cfg.interval >= cfg.ttl/2 {
		return errors.New("watch interval must be shorter than half the TTL")
	}
	var lastRevision uint64
	for {
		if ctx.Err() != nil {
			return nil
		}
		v, e := publishObservation(ctx, cfg, time.Now(), read)
		if e != nil {
			if once {
				return e
			}
			log.Print("rule observation failed; retaining last verified candidate")
		} else if once || v.Revision != lastRevision {
			lastRevision = v.Revision
			if e = json.NewEncoder(out).Encode(map[string]any{"status": "candidate-signed", "revision": v.Revision, "expires": v.Expires, "source": cfg.source}); e != nil {
				return e
			}
		}
		if once {
			return nil
		}
		timer := time.NewTimer(cfg.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
func watchCommand(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("watch", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	state := f.String("state", "", "private publisher state")
	base := f.String("base", "", "base ID")
	source := f.String("source", "", "openclash, cidr-file or cidr-https")
	capture := f.String("capture-dir", "", "root capture directory")
	direct := f.String("direct", "", "CIDR source file or HTTPS URL")
	except := f.String("exceptions", "", "optional exception file or URL")
	pin := f.String("pin", "", "HTTPS direct SPKI SHA-256 hex")
	exceptPin := f.String("exceptions-pin", "", "HTTPS exception SPKI SHA-256 hex")
	ttl := f.Duration("ttl", time.Hour, "snapshot lifetime")
	interval := f.Duration("interval", time.Minute, "observation interval")
	once := f.Bool("once", false, "one observation only")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *state == "" || *base == "" || *ttl < time.Minute || *ttl > contract.MaxSnapshotAge || *interval < time.Second || *interval >= *ttl/2 {
		return errors.New("invalid watcher configuration")
	}
	cfg := watchConfig{*state, *base, *source, *interval, *ttl}
	if os.Getuid() == 0 {
		return errors.New("rule watcher must run under a dedicated non-root account")
	}
	var read observeRules
	switch *source {
	case "openclash":
		if *capture == "" || *direct != "" || *except != "" || *pin != "" || *exceptPin != "" {
			return errors.New("openclash watch requires only capture-dir")
		}
		read = func(_ context.Context, now time.Time) (observation, error) {
			b, left, e := readCapture(*capture, 0, now, *ttl)
			return observation{direct: b, ttl: left}, e
		}
	case "cidr-file":
		if *capture != "" || *direct == "" || *pin != "" || *exceptPin != "" {
			return errors.New("CIDR file watch requires local input")
		}
		read = func(_ context.Context, _ time.Time) (observation, error) {
			a, e := sourceFile(*direct)
			if e != nil {
				return observation{}, e
			}
			var b []byte
			if *except != "" {
				b, e = sourceFile(*except)
			}
			return observation{a, b, *ttl}, e
		}
	case "cidr-https":
		if *capture != "" || *direct == "" || (*except == "") != (*exceptPin == "") {
			return errors.New("HTTPS watch requires matching source pins")
		}
		a, e := rulesource.NewHTTPSFetcher(*direct, *pin)
		if e != nil {
			return e
		}
		defer a.Close()
		var b *rulesource.HTTPSFetcher
		if *except != "" {
			b, e = rulesource.NewHTTPSFetcher(*except, *exceptPin)
			if e != nil {
				return e
			}
			defer b.Close()
		}
		read = func(ctx context.Context, _ time.Time) (observation, error) {
			raw, e := a.Fetch(ctx)
			if e != nil {
				return observation{}, e
			}
			var x []byte
			if b != nil {
				x, e = b.Fetch(ctx)
			}
			return observation{raw, x, *ttl}, e
		}
	default:
		return errors.New("unsupported watcher source")
	}
	return runWatch(ctx, cfg, read, out, *once)
}

// captureLoop runs under the privileged service separately from the
// unprivileged rule publisher. It never opens a TCP listener.
func captureLoop(ctx context.Context, args []string, out io.Writer, observe func() ([]byte, error)) error {
	f := flag.NewFlagSet("capture-watch", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("capture-dir", "", "root-owned capture directory")
	interval := f.Duration("interval", time.Minute, "capture interval")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || *interval < 10*time.Second || *interval > time.Hour || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("invalid privileged capture service configuration")
	}
	d, _, e := captureDirectory(*dir, 0)
	if e != nil {
		return e
	}
	d.Close()
	for {
		if ctx.Err() != nil {
			return nil
		}
		raw, e := observe()
		if e == nil {
			e = captureWrite(*dir, 0, raw)
		}
		if e != nil {
			log.Print("capture failed; retaining previous observation")
		} else if e = json.NewEncoder(out).Encode(map[string]string{"status": "capture-replaced"}); e != nil {
			return e
		}
		timer := time.NewTimer(*interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
