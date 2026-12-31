//go:build !darwin

package main

import (
	"errors"
	"io"
	"time"
)

func activateAgent(_ io.Writer, _ identityProbe, _ time.Time) error {
	return errors.New("agent activation requires macOS")
}
