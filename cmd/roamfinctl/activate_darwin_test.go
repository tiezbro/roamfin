//go:build darwin

package main

import (
	"context"
	"errors"
	"testing"
)

func TestWaitStoppedAgent(t *testing.T) {
	initial := launchAgentObservation{present: true, program: installedAgent, pid: 42}
	for _, tc := range []struct {
		name         string
		observations []launchAgentObservation
		running      []bool
		fail         bool
	}{
		{"immediate", []launchAgentObservation{{}}, []bool{false}, false},
		{"registry lingers", []launchAgentObservation{initial, initial, {}}, []bool{false}, false},
		{"process lingers", []launchAgentObservation{{}, {}, {}}, []bool{true, true, false}, false},
		{"replacement pid", []launchAgentObservation{{present: true, program: installedAgent, pid: 43}}, nil, true},
		{"replacement program", []launchAgentObservation{{present: true, program: "/unrelated", pid: 42}}, nil, true},
		{"never absent", []launchAgentObservation{initial}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, j := 0, 0
			err := waitStoppedAgent(context.Background(), initial, func() (launchAgentObservation, error) {
				if i == len(tc.observations) {
					return initial, nil
				}
				o := tc.observations[i]
				i++
				return o, nil
			}, func(pid int) (bool, error) {
				if pid != 42 {
					t.Fatalf("unexpected pid %d", pid)
				}
				if j == len(tc.running) {
					return true, nil
				}
				v := tc.running[j]
				j++
				return v, nil
			}, func() error {
				if i == len(tc.observations) && tc.name == "never absent" {
					return errors.New("timeout")
				}
				return nil
			})
			if (err != nil) != tc.fail {
				t.Fatalf("error=%v want failure=%v", err, tc.fail)
			}
		})
	}
}
