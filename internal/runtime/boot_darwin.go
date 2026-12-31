//go:build darwin

package runtime

import "syscall"

func currentBootSession() (string, error) {
	return syscall.Sysctl("kern.bootsessionuuid")
}
