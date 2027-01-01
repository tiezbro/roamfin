// Package testhttp supplies an in-memory transport for offline TLS fixtures.
// Only the byte stream is replaced. The HTTP and TLS stacks still run.
package testhttp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
)

type listener struct {
	incoming chan net.Conn
	done     chan struct{}
	once     sync.Once
}

func Server(handler http.Handler) (*httptest.Server, func(context.Context, string, string) (net.Conn, error)) {
	l := &listener{incoming: make(chan net.Conn), done: make(chan struct{})}
	return &httptest.Server{Listener: l, Config: &http.Server{Handler: handler}}, l.dial
}
func (l *listener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (l *listener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *listener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.incoming <- b:
		return a, nil
	case <-l.done:
	case <-ctx.Done():
	}
	a.Close()
	b.Close()
	return nil, net.ErrClosed
}
