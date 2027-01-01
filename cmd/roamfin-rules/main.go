// roamfin-rules is a data-only rule publisher. Provisioning the service
// account, certificates, ACL and private listener remains an administrator
// operation. It never installs packages, configures Tailscale, or opens SSH.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/ruleservice"
)

// Leave time for both the next observation and the independent serve poll.
// A capture may already be one observation interval old when watch reads it.
func publisherPoll(ttl, interval time.Duration) time.Duration {
	return min(30*time.Second, ttl/6, ttl/2-interval)
}

func serve(ctx context.Context, dir, bind, base string, key ed25519.PublicKey, poll time.Duration) error {
	if e := ruleservice.ValidateBind(bind); e != nil {
		return e
	}
	p, e := ruleservice.OpenPublisher(dir, base, key)
	if e != nil {
		return e
	}
	defer p.Close()
	tlsConfig, e := ruleservice.LoadServerTLS(dir)
	if e != nil {
		return e
	}
	if _, e = p.Refresh(time.Now()); e != nil {
		log.Print("candidate rejected; refusing to replace last verified rules")
	}
	listener, e := net.Listen("tcp", bind)
	if e != nil {
		return errors.New("cannot bind requested private listener")
	}
	defer listener.Close()
	s := http.Server{Handler: p.Publisher.Handler(ruleservice.FileACL{Dir: dir}, time.Now), TLSConfig: tlsConfig, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
	result := make(chan error, 1)
	// Explicit private IP binding and required verified client certificate,
	// even when the underlying Tailnet sharing policy is broader.
	go func() { result <- s.Serve(tls.NewListener(listener, tlsConfig)) }()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return s.Shutdown(shutdown)
		case e := <-result:
			if errors.Is(e, http.ErrServerClosed) {
				return nil
			}
			return e
		case <-ticker.C:
			if _, e := p.Refresh(time.Now()); e != nil {
				log.Print("candidate rejected; retaining last valid rules")
			}
		}
	}
}
func run(args []string, out io.Writer, executor func(string, string, string, ed25519.PublicKey) error) error {
	if len(args) > 0 && args[0] == "capture-openclash" {
		return captureCommand(args[1:], out, readOpenClashTable)
	}
	if len(args) > 0 && (args[0] == "init-tls" || args[0] == "grant" || args[0] == "revoke") {
		return enrollmentCommand(args[0], args[1:], out, time.Now())
	}
	if len(args) > 0 && args[0] == "collect-openclash" {
		return collectOpenClash(args[1:], out, time.Now(), readOpenClashTable)
	}
	if len(args) > 0 && args[0] == "make-team" {
		return teamCommand(args[1:], out, time.Now())
	}
	if len(args) > 0 && args[0] == "init-key" {
		return keyCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "make-snapshot" {
		return snapshotCommand(args[1:], out, time.Now())
	}
	if len(args) == 1 && args[0] == "version" {
		return json.NewEncoder(out).Encode(map[string]int{"protocol": 1})
	}
	if len(args) < 1 || args[0] != "serve" {
		return errors.New("usage: roamfin-rules version | serve --state --bind --base --publisher")
	}
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	bind := f.String("bind", "", "explicit Tailnet IP and port")
	base := f.String("base", "", "Base Network ID")
	pub := f.String("publisher", "", "publisher public key hex")
	if e := f.Parse(args[1:]); e != nil || f.NArg() != 0 || *dir == "" || *base == "" {
		return errors.New("incomplete server configuration")
	}
	if e := ruleservice.ValidateBind(*bind); e != nil {
		return e
	}
	key, e := hex.DecodeString(*pub)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("invalid publisher key")
	}
	return executor(*dir, *bind, *base, ed25519.PublicKey(key))
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if len(os.Args) == 2 && os.Args[1] == "gateway-admin-wire" {
		if e := adminWire(os.Stdin, os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "gateway-plan" || os.Args[1] == "gateway-apply" || os.Args[1] == "gateway-guard" || os.Args[1] == "gateway-status" || os.Args[1] == "gateway-account" || os.Args[1] == "gateway-admin") {
		if e := gatewayInstallCommand(ctx, os.Args[1], os.Args[2:], os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "service" {
		if e := configuredService(ctx, os.Args[2:], os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "capture-watch" {
		if e := captureLoop(ctx, os.Args[2:], os.Stdout, readOpenClashTable); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "watch" {
		if e := watchCommand(ctx, os.Args[2:], os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if e := run(os.Args[1:], os.Stdout, func(dir, bind, base string, key ed25519.PublicKey) error {
		return serve(ctx, dir, bind, base, key, 10*time.Second)
	}); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
