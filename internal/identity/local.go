//go:build darwin || linux

package identity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

const tailscaleCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

type User struct {
	UID  int
	Home string
}

func CurrentUser() (User, error) {
	uid := os.Getuid()
	if uid < 501 || uid != os.Geteuid() {
		return User{}, errors.New("requires ordinary login user")
	}
	u, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || u.Uid != strconv.Itoa(uid) || !filepath.IsAbs(u.HomeDir) {
		return User{}, errors.New("login identity unavailable")
	}
	return User{uid, u.HomeDir}, nil
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxStatus-b.Len() {
		return 0, errors.New("status too large")
	}
	return b.Buffer.Write(p)
}
func ObserveLocal() (User, Observation, error) {
	u, e := CurrentUser()
	if e != nil {
		return u, Observation{}, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tailscaleCLI, "status", "--json")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TAILSCALE_BE_CLI=1", "HOME=" + u.Home}
	cmd.WaitDelay = time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return u, Observation{}, errors.New("Tailscale status unavailable")
	}
	obs, e := ParseStatus(out.Bytes())
	return u, obs, e
}
