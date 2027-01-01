//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tiezbro/roamfin/internal/config"
	"github.com/tiezbro/roamfin/internal/identity"
)

func TestDetachOwnershipRequiresConfirmedAbsence(t *testing.T) {
	uid := uint32(os.Getuid())
	if uid < 501 {
		t.Skip("ordinary user only")
	}
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "Library"), 0700); err != nil {
		t.Fatal(err)
	}
	st, err := config.UserStore(home, uid, true)
	if err != nil {
		t.Fatal(err)
	}
	old := config.Ownership{BindingFingerprint: strings.Repeat("a", 64), ExitID: "nExampleGateway", PreferenceRevision: 1, Phase: "owned"}
	if err := st.WriteOwnership(uid, old); err != nil {
		t.Fatal(err)
	}
	probe := func() (localUser, identity.Observation, error) {
		return localUser{UID: int(uid), Home: home}, identity.Observation{}, nil
	}
	unknown := func(context.Context, string) (launchAgentObservation, error) {
		return launchAgentObservation{}, errors.New("registration unavailable")
	}
	if err := detachOwnershipWithObserver(io.Discard, probe, unknown); err == nil {
		t.Fatal("archived exit ownership while the agent registration was unknown")
	}
	if got, err := st.ReadOwnership(uid); err != nil || got != old {
		t.Fatalf("ownership changed: %v %v", got, err)
	}
	absent := func(context.Context, string) (launchAgentObservation, error) {
		return launchAgentObservation{}, nil
	}
	if err := detachOwnershipWithObserver(io.Discard, probe, absent); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReadOwnership(uid); !os.IsNotExist(err) {
		t.Fatal("ownership still active", err)
	}
}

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

func TestLegacyDisabledLabelOnExplicitActivation(t *testing.T) {
	const domain = "gui/503"
	const job = domain + "/" + userAgentLabel
	for _, tc := range []struct {
		value          string
		disabled, fail bool
	}{
		{"disabled", true, false}, {"true", true, false}, {"enabled", false, false}, {"false", false, false},
		{"unknown", false, true}, {"absent", false, false}, {"unavailable", false, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			disabled := tc.disabled
			writes := 0
			restore, err := enableForActivation(domain, func(args ...string) ([]byte, error) {
				if len(args) != 2 {
					t.Fatal(args)
				}
				if args[0] == "print-disabled" && args[1] == domain {
					if tc.value == "unavailable" {
						return nil, errors.New("unavailable")
					}
					text := "disabled services = {\n \"unrelated\" => disabled\n"
					if tc.value != "absent" {
						text += " \"" + userAgentLabel + "\" => " + tc.value + "\n"
					}
					return []byte(text + "}"), nil
				}
				if args[1] != job || (args[0] != "enable" && args[0] != "disable") {
					t.Fatal(args)
				}
				writes++
				disabled = args[0] == "disable"
				return nil, nil
			})
			if (err != nil) != tc.fail || disabled || (restore != nil) != tc.disabled {
				t.Fatal("unexpected activation state", err, disabled)
			}
			if restore != nil {
				if err := restore(); err != nil || !disabled || writes != 2 {
					t.Fatal("failed to restore prior disabled override", err)
				}
			} else if writes != 0 {
				t.Fatal("modified unrelated or unknown override")
			}
		})
	}
}
