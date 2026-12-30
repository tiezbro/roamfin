# Working on Roamfin

Use the active milestone's source and screenshots. Keep changes focused and preserve user edits. Use the project settings in desktop/Resources/Info.plist for the app version and use vMAJOR.MINOR.PATCH for release tags.

Keep tests offline. Use temporary directories, generated fixtures and fake command runners. Never start an agent or worker, install a package, switch a real exit, modify routes or contact a user's gateway in CI. Do not weaken file ownership or host identity checks. Do not commit local builds, logs, real addresses, service links, account names or deployment material.

Run scripts/check.sh from an Apple silicon Mac on macOS 26 with the Xcode toolchain before handoff. Report skipped tests and limitations. Only publish an explicitly approved version after the checked main commit has passed CI. See CONTRIBUTING.md.
