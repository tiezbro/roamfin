//go:build darwin

package main

import "github.com/tiezbro/roamfin/internal/identity"

type physicalObservation = identity.PhysicalPath

func observePhysical() (physicalObservation, error) { return identity.ObservePhysical() }
