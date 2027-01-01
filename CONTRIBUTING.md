# Contributing to Roamfin

Start with [the architecture](ARCHITECTURE.md). Use short branches from main, add a failing regression test, then run `./scripts/check.sh` on an Apple silicon Mac with Xcode 26, Go 1.24+ and Python 3.10+. The suite runs without a real gateway or Tailscale account. Use synthetic fixtures and fake service managers only. Reproduce UI changes with `./desktop/preview.sh`.

In a macOS desktop session, run `./desktop/test-native.sh` to check the synthetic mode frames, hover callbacks and keyboard interaction in a hidden window. This check runs separately from headless CI.

Open an issue or a pull request on GitHub. Include the visible behavior, scope, tests, unverified cases and rollback implications. Screenshots must not expose any account or site identity. By submitting changes you agree to distribute them under the [MIT license](LICENSE).

## Maintainers

Development uses a private Forgejo origin. The public GitHub mirror receives main only. Review contributions before integrating them on the primary branch. Keep site profiles, real CIDR lists, logs, local packages, development credentials and personal screenshots outside both repositories.

For an approved release, compare VERSION, the app metadata and the release notes. Verify the public source, exported images, app and package contents. Push the reviewed commit to main. Wait for the same commit to appear on GitHub and pass CI. Push the same annotated semantic version tag to both remotes only after checking that it is absent from both. The GitHub Release workflow stages the matching CI artifact as a draft. Verify the digest, download and scope before publishing. Never replace a published tag or attach a local site build.
