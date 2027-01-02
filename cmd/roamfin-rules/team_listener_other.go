//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
)

func listenTeam(context.Context, string) (net.Listener, error) {
	return nil, errors.New("device-bound team gateway requires Linux TUN")
}
