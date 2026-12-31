//go:build !darwin

package main

import "errors"

type physicalObservation struct{ Gateway, MAC string }

func observePhysical() (physicalObservation, error) {
	return physicalObservation{}, errors.New("unsupported physical network inspection")
}
