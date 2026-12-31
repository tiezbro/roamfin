package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os/exec"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	"github.com/tiezbro/roamfin/internal/rulesource"
)

type tableBuffer struct{ bytes.Buffer }

func (b *tableBuffer) Write(p []byte) (int, error) {
	if len(p) > rulesource.MaxInput-b.Len() {
		return 0, errors.New("nft data too large")
	}
	return b.Buffer.Write(p)
}
func readOpenClashTable() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	// Fixed read-only command. It does not load/update/flush tables or rules.
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "fw4")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out tableBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return nil, errors.New("OpenClash active nft table unavailable")
	}
	return out.Bytes(), nil
}
func collectOpenClash(args []string, out io.Writer, now time.Time, observe func() ([]byte, error)) error {
	f := flag.NewFlagSet("collect-openclash", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	base := f.String("base", "", "Base Network ID")
	ttl := f.Int("ttl-seconds", 3600, "rules lifetime")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || *base == "" || *ttl < 60 || *ttl > 86400 {
		return errors.New("invalid collector configuration")
	}
	raw, e := observe()
	if e != nil {
		return e
	}
	v, e := ruleservice.SignCandidate(*dir, *base, now, func(rev uint64) (contract.RuleSnapshot, error) {
		return rulesource.ActiveOpenClash(*base, rev, now, time.Duration(*ttl)*time.Second, raw)
	})
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(struct {
		Status   string `json:"status"`
		Revision uint64 `json:"revision"`
		Evidence string `json:"evidence"`
	}{"candidate-signed", v.Revision, "supported-forward-chain-shape-not-live-trace"})
}
