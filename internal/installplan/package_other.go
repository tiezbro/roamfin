//go:build !darwin

package installplan

import "errors"

func Package(_ Plan, _, _, _ string) (string, error) {
	return "", errors.New("macOS package building requires macOS")
}
