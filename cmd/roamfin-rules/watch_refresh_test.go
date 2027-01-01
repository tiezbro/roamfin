package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func TestWatchRenewsBeforeIndependentPublisherPoll(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ruleservice.InitPublisherKey(dir); err != nil {
		t.Fatal(err)
	}
	key, err := ruleservice.PublisherPublicKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := watchConfig{dir, "00000000000000000000000000000001", "cidr-file", 10 * time.Second, time.Minute}
	p, err := ruleservice.OpenPublisher(dir, cfg.base, key)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	read := func(context.Context, time.Time) (observation, error) {
		return observation{direct: []byte("1.1.1.0/24"), ttl: cfg.ttl}, nil
	}
	start := time.Unix(1000000, 0)
	var first []byte
	current := filepath.Join(dir, "current.json")
	poll := publisherPoll(cfg.ttl, cfg.interval)
	// The independently started publisher polls five seconds after the watcher.
	for elapsed := time.Duration(0); elapsed <= time.Minute; elapsed += time.Second {
		now := start.Add(elapsed)
		if elapsed%cfg.interval == 0 {
			if _, err = publishObservation(context.Background(), cfg, now, read); err != nil {
				t.Fatal(err)
			}
		}
		if elapsed%poll == 5*time.Second {
			if _, err = p.Refresh(now); err != nil {
				t.Fatal(err)
			}
			if first == nil {
				if first, err = os.ReadFile(current); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	raw, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = contract.VerifyRules(raw, key, cfg.base, 1, start.Add(cfg.ttl)); err != nil {
		t.Fatal("continuous valid observations left the publisher with expired rules", err)
	}
	t.Run("member cache", func(t *testing.T) {
		if os.Getuid() < 501 {
			t.Skip("ordinary user only")
		}
		cache := contract.Cache{Dir: t.TempDir(), BaseID: cfg.base, Publisher: key}
		if err := os.Chmod(cache.Dir, 0700); err != nil {
			t.Fatal(err)
		}
		if v, err := cache.Accept(first, start.Add(5*time.Second)); err != nil || v.Revision != 1 {
			t.Fatal("first publication", v, err)
		}
		next, err := cache.Accept(raw, start.Add(cfg.ttl))
		if err != nil || next.Revision <= 1 {
			t.Fatal("renewed publication", next, err)
		}
		expiry := time.Unix(next.Expires, 0)
		if _, err := cache.Current(expiry.Add(-time.Second)); err != nil {
			t.Fatal("premature cache expiry", err)
		}
		if _, err := cache.Current(expiry); err == nil {
			t.Fatal("expired rules remained usable")
		}
	})
}
