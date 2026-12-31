package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tiezbro/roamfin/internal/ruleservice"
)

func TestCaptureExpiryAndAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0750); e != nil {
		t.Fatal(e)
	}
	uid := uint32(os.Getuid())
	data := []byte("generated-data")
	if e := captureWrite(dir, uid, data); e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(dir, captureName)
	when := time.Now().Add(-45 * time.Second).Truncate(time.Second)
	if e := os.Chtimes(name, when, when); e != nil {
		t.Fatal(e)
	}
	now := when.Add(45 * time.Second)
	b, left, e := readCapture(dir, uid, now, time.Minute)
	if e != nil || !bytes.Equal(b, data) || left != 15*time.Second {
		t.Fatal(string(b), left, e)
	}
	if _, _, e = readCapture(dir, uid, when.Add(time.Minute), time.Minute); e == nil {
		t.Fatal("stale capture accepted")
	}
	if _, _, e = readCapture(dir, uid, when.Add(-time.Second), time.Minute); e == nil {
		t.Fatal("future capture accepted")
	}
	if e = captureWrite(dir, uid, nil); e == nil {
		t.Fatal("empty capture accepted")
	}
	old, _ := os.ReadFile(name)
	if !bytes.Equal(old, data) {
		t.Fatal("failure overwrote last capture")
	}
	if e = os.Chmod(name, 0660); e != nil {
		t.Fatal(e)
	}
	if _, _, e = readCapture(dir, uid, now, time.Minute); e == nil {
		t.Fatal("group writable capture")
	}
	if e = os.Remove(name); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(dir, "elsewhere"), name); e != nil {
		t.Fatal(e)
	}
	if _, _, e = readCapture(dir, uid, now, time.Minute); e == nil {
		t.Fatal("symlink")
	}
}
func TestWatchRetainsLastSignedData(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	if _, e := ruleservice.InitPublisherKey(dir); e != nil {
		t.Fatal(e)
	}
	cfg := watchConfig{dir, "00000000000000000000000000000001", "cidr-file", time.Second, time.Minute}
	now := time.Now().Truncate(time.Second)
	good := func(context.Context, time.Time) (observation, error) {
		return observation{direct: []byte("1.1.1.0/24"), ttl: 30 * time.Second}, nil
	}
	first, e := publishObservation(context.Background(), cfg, now, good)
	if e != nil || first.Revision != 1 || first.Expires != now.Add(30*time.Second).Unix() {
		t.Fatal(first, e)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "candidate.json"))
	repeated, e := publishObservation(context.Background(), cfg, now.Add(time.Second), good)
	if e != nil || repeated.Revision != first.Revision {
		t.Fatal("unchanged content caused durable write", repeated, e)
	}
	stable, _ := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if !bytes.Equal(before, stable) {
		t.Fatal("unchanged candidate rewritten")
	}
	for _, x := range []observeRules{
		func(context.Context, time.Time) (observation, error) { return observation{}, errors.New("offline") },
		func(context.Context, time.Time) (observation, error) {
			return observation{direct: []byte("not-a-prefix"), ttl: time.Minute}, nil
		},
		func(context.Context, time.Time) (observation, error) {
			return observation{direct: []byte("1.1.1.0/24"), ttl: time.Minute + time.Second}, nil
		},
	} {
		if _, e = publishObservation(context.Background(), cfg, now.Add(time.Second), x); e == nil {
			t.Fatal("invalid observation")
		}
		after, _ := os.ReadFile(filepath.Join(dir, "candidate.json"))
		if !bytes.Equal(before, after) {
			t.Fatal("last valid publication overwritten")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if e = runWatch(ctx, cfg, good, &out, false); e != nil || out.Len() != 0 {
		t.Fatal("cancelled watcher", e)
	}
	if e = runWatch(context.Background(), cfg, good, &out, true); e != nil || out.Len() == 0 {
		t.Fatal("single observation", e)
	}
}
