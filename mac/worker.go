package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"syscall"
	"time"
)

const cidrFile = db + "/cn4.txt"
const ledger = db + "/msroute.ledger"

// Read only small, owner-only regular files. Never run user-supplied commands
// or pass a path in the login user's home to the privileged route binary.
func input(file string, max int64, ttl time.Duration) (string, error) {
	return readOwned(file, max, ttl, 60501)
}

func readOwned(file string, max int64, ttl time.Duration, owner uint32) (string, error) {
	f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() > max || s.Sys().(*syscall.Stat_t).Uid != owner || s.Mode().Perm()&077 != 0 {
		return "", errors.New("bad user input")
	}
	if t := time.Since(s.ModTime()); ttl > 0 && (t > ttl || t < -5*time.Second) {
		return "", errors.New("request expired")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return "", errors.New("request unreadable")
	}
	return strings.TrimSpace(string(b)), nil
}
func clear() error {
	if !exists(ledger) {
		return nil
	}
	_, e := run(25, admin+"/msroute", "clear")
	if e == nil {
		log.Println("cleared managed routes")
	}
	return e
}
func desired() string {
	gw, err := input(active, 64, 35*time.Second)
	if err != nil || gw == "" || !defaultTS() {
		return ""
	}
	link := physical()
	if gw != link.Gateway {
		return ""
	}
	// Installer-only proof on office Wi-Fi, limited to a root-owned window.
	if link.Mode == "office" && installationWindow() {
		return gw
	}
	if link.Mode != "away" {
		return ""
	}
	return gw
}
func installationWindow() bool {
	fi, err := os.Lstat(db + "/installing")
	if err != nil {
		return false
	}
	age := time.Since(fi.ModTime())
	return fi.Mode().IsRegular() && fi.Sys().(*syscall.Stat_t).Uid == 0 && age >= 0 && age < 120*time.Second
}
func apply(gw string) error {
	raw, e := input(state+"/cn4.txt", 400000, 0)
	if e != nil {
		return e
	}
	ranges, e := valid(raw)
	if e != nil {
		return e
	}
	var b strings.Builder
	for _, r := range ranges {
		var line []string
		splitRange(r.lo, r.hi, &line)
		for _, p := range line {
			b.WriteString(p)
			b.WriteByte('\n')
		}
	}
	if e = atomic(cidrFile, b.String()); e != nil {
		return e
	}
	if desired() != gw {
		return errors.New("request changed")
	}
	if installationWindow() && !exists(ledger) {
		if err := atomic(db+"/one.txt", "180.101.49.44/32\n"); err != nil {
			return err
		}
		if _, e := run(7, admin+"/msroute", "apply", db+"/one.txt", gw); e != nil {
			return e
		}
		if !exists(ledger) {
			return errors.New("canary was not installed")
		}
		if e := clear(); e != nil {
			return e
		}
		log.Print("single-route apply and cleanup verified")
		if desired() != gw {
			return errors.New("request expired after canary")
		}
	}
	out, err := run(35, admin+"/msroute", "apply", cidrFile, gw)
	if err != nil {
		return err
	}
	if !exists(ledger) {
		return fmt.Errorf("no managed routes")
	}
	log.Printf("route update %s", strings.ReplaceAll(out, "\n", " "))
	return nil
}
func worker() {
	// The user-side lease expires even when the user agent is killed or logs out.
	var applied string
	var next time.Time
	loop(func() {
		gw := desired()
		if gw == "" {
			if err := clear(); err != nil {
				log.Print(err)
			}
			applied = ""
			return
		}
		if applied == gw && exists(ledger) && time.Now().Before(next) {
			return
		}
		if err := apply(gw); err != nil {
			log.Print("apply: ", err)
			if e := clear(); e != nil {
				log.Print(e)
			}
			applied = ""
			return
		}
		applied = gw
		next = time.Now().Add(90 * time.Second)
	}, func() {
		if err := clear(); err != nil {
			log.Print(err)
		}
	})
}
