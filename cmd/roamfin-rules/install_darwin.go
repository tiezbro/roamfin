//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
)

func gatewayInstallCommand(_ context.Context, _ string, _ []string, _ io.Writer) error {
	return errors.New("gateway installation is supported only on Linux")
}
