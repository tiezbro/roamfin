package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
	"github.com/tiezbro/roamfin/internal/rulesource"
)

func sourceFile(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("cannot read rule source")
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > rulesource.MaxInput {
		return nil, errors.New("invalid source file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, rulesource.MaxInput+1))
	if e != nil || len(raw) > rulesource.MaxInput {
		return nil, errors.New("source too large")
	}
	return raw, nil
}
func snapshotCommand(args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet("make-snapshot", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	base := f.String("base", "", "Base Network ID")
	source := f.String("source", "cidr-file", "cidr-file or openclash")
	direct := f.String("direct", "", "CIDR or selected nft set JSON")
	except := f.String("exceptions", "", "CIDR exceptions or selected nft set JSON")
	family := f.String("family", "inet", "nft family")
	table := f.String("table", "fw4", "nft table")
	directSet := f.String("direct-set", "china_ip_route", "direct set")
	exceptSet := f.String("exception-set", "china_ip_route_pass", "exception set")
	ttl := f.Int("ttl-seconds", 3600, "snapshot lifetime")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || *base == "" || *direct == "" || *ttl < 60 || *ttl > 86400 {
		return errors.New("invalid snapshot source or lifetime")
	}
	a, e := sourceFile(*direct)
	if e != nil {
		return e
	}
	var b []byte
	if *except != "" {
		b, e = sourceFile(*except)
		if e != nil {
			return e
		}
	}
	v, e := ruleservice.SignCandidate(*dir, *base, now, func(revision uint64) (contract.RuleSnapshot, error) {
		switch *source {
		case "cidr-file":
			return rulesource.FromCIDR(*base, revision, now, time.Duration(*ttl)*time.Second, a, b)
		case "openclash":
			return rulesource.FromNFT(*base, revision, now, time.Duration(*ttl)*time.Second, a, b, *family, *table, *directSet, *exceptSet)
		default:
			return contract.RuleSnapshot{}, errors.New("unsupported source")
		}
	})
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(struct {
		Status   string `json:"status"`
		Revision uint64 `json:"revision"`
		Digest   string `json:"digest"`
		Expires  int64  `json:"expires"`
	}{"candidate-signed", v.Revision, v.Digest, v.Expires})
}
func keyCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("init-key", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" {
		return errors.New("private state required")
	}
	key, e := ruleservice.InitPublisherKey(*dir)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]string{"publisherPublicKey": key})
}
