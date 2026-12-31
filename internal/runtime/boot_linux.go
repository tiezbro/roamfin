//go:build linux

package runtime

import "os"

func currentBootSession() (string, error) {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return string(raw), e
}
