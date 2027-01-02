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
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tiezbro/roamfin/internal/contract"
	"github.com/tiezbro/roamfin/internal/ruleservice"
)

// Leave time for both the next observation and the independent serve poll.
// A capture may already be one observation interval old when watch reads it.
func publisherPoll(ttl, interval time.Duration) time.Duration {
	return min(30*time.Second, ttl/6, ttl/2-interval)
}

type publisherListener struct {
	listener net.Listener
	handler  http.Handler
}

// One publisher loop regardless of protocol or access-separated ports.
func servePublished(ctx context.Context, dir, base string, key ed25519.PublicKey, poll time.Duration, open func(*ruleservice.Publisher) ([]publisherListener, error)) error {
	p, e := ruleservice.OpenPublisher(dir, base, key)
	if e != nil {
		return e
	}
	defer p.Close()
	if _, e = p.Refresh(time.Now()); e != nil {
		log.Print("candidate rejected; refusing to replace last verified rules")
	}
	listeners, e := open(p.Publisher)
	if e != nil {
		return e
	}
	var servers []*http.Server
	result := make(chan error, len(listeners))
	for _, binding := range listeners {
		l := binding.listener
		s := &http.Server{Handler: binding.handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
		servers = append(servers, s)
		defer l.Close()
		defer s.Close()
		go func() { result <- s.Serve(l) }()
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var stopErr error
			for _, s := range servers {
				stopErr = errors.Join(stopErr, s.Shutdown(shutdown))
			}
			return stopErr
		case e := <-result:
			if errors.Is(e, http.ErrServerClosed) {
				return nil
			}
			return e
		case <-ticker.C:
			if _, e = p.Refresh(time.Now()); e != nil {
				log.Print("candidate rejected; retaining last valid rules")
			}
		}
	}
}
func serve(ctx context.Context, dir, bind, base string, key ed25519.PublicKey, poll time.Duration) error {
	if e := ruleservice.ValidateBind(bind); e != nil {
		return e
	}
	tlsConfig, e := ruleservice.LoadServerTLS(dir)
	if e != nil {
		return e
	}
	return servePublished(ctx, dir, base, key, poll, func(p *ruleservice.Publisher) ([]publisherListener, error) {
		l, e := net.Listen("tcp", bind)
		if e != nil {
			return nil, errors.New("cannot bind requested private listener")
		}
		return []publisherListener{{tls.NewListener(l, tlsConfig), p.Handler(ruleservice.FileACL{Dir: dir}, time.Now)}}, nil
	})
}
func serveTeam(ctx context.Context, dir, endpoint, memberEndpoint, base string, key ed25519.PublicKey, poll time.Duration) error {
	u, e := url.Parse(endpoint)
	if e != nil {
		return e
	}
	address, e := contract.TeamRuleAddress(endpoint, u.Hostname())
	if e != nil {
		return e
	}
	if memberEndpoint == "" {
		// Existing single-Base administrator migration exposes only the
		// signed public IPv4 list, never membership/LAN metadata.
		return servePublished(ctx, dir, base, key, poll, func(p *ruleservice.Publisher) ([]publisherListener, error) {
			l, e := listenTeam(ctx, address)
			if e != nil {
				return nil, e
			}
			return []publisherListener{{l, p.TeamHandler(time.Now)}}, nil
		})
	}
	member, e := contract.TeamProfileAddress(memberEndpoint, u.Hostname())
	if e != nil || member == address {
		return errors.New("member configuration requires a separate grant-protected port")
	}
	_, port, e := net.SplitHostPort(address)
	if e != nil {
		return e
	}
	_, memberPort, e := net.SplitHostPort(member)
	if e != nil {
		return e
	}
	// The two listeners share one unprivileged publisher. Kernel device binding
	// restricts ingress to the actual Tailnet interface before the HTTP stack.
	return servePublished(ctx, dir, base, key, poll, func(p *ruleservice.Publisher) ([]publisherListener, error) {
		l, e := listenTeam(ctx, net.JoinHostPort(u.Hostname(), port))
		if e != nil {
			return nil, errors.New("cannot bind Tailnet rule listener")
		}
		m, e := listenTeam(ctx, net.JoinHostPort(u.Hostname(), memberPort))
		if e != nil {
			l.Close()
			return nil, errors.New("cannot bind Tailnet member profile listener")
		}
		return []publisherListener{{l, p.TeamProfileHandler(dir, contract.SharedExit, time.Now)}, {m, p.TeamProfileHandler(dir, contract.TeamMember, time.Now)}}, nil
	})
}
func teamServeCommand(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("serve-team", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state", "", "private publisher state")
	endpoint := f.String("endpoint", "", "explicit Tailscale endpoint")
	member := f.String("member-endpoint", "", "team-only Tailscale endpoint")
	base := f.String("base", "", "Base Network ID")
	if e := f.Parse(args); e != nil || f.NArg() != 0 || *dir == "" || *endpoint == "" || *base == "" {
		return errors.New("incomplete team backend configuration")
	}
	key, e := ruleservice.PublisherPublicKey(*dir)
	if e != nil {
		return e
	}
	return serveTeam(ctx, *dir, *endpoint, *member, *base, key, 10*time.Second)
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
	if len(os.Args) > 1 && os.Args[1] == "serve-team" {
		if e := teamServeCommand(ctx, os.Args[2:]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}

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
