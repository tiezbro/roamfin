//go:build !darwin

package installplan

import "errors"

type Removal struct {
	UID       uint32
	Artifacts Artifacts
}

func UninstallPackage(_ Removal, _, _, _ string) (string, error) {
	return "", errors.New("macOS package building requires macOS")
}

func RollbackPackage(_ Removal, _, _, _, _ string) (string, error) {
	return "", errors.New("macOS package building requires macOS")
}
