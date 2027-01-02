//go:build !darwin

package identity

import (
	"context"
	"errors"
	"net"
)

func TeamRuleDial(context.Context, User, Observation, string, string, string) (net.Conn, error) {
	return nil, errors.New("team rule client requires attested macOS tunnel")
}
