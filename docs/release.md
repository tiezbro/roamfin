# Roamfin v0.2.1 — Roaming, recovery and authorization fixes (Preview)

**Controlled preview for production testing. This is not a stable release or a completed formal acceptance.**

This maintenance update addresses defects found while testing the general-purpose Base Network introduced in v0.2.0.

## What's improved

- Safer automatic network transitions and recovery after sleep, with stronger protection for manually selected exits.
- More accurate split-routing decisions, continuous signed-rule refresh, and stricter device authorization, expiry and shared-exit isolation.
- Safer installation, migration, upgrades and rollback, including checks that the expected background component is actually running.
- Clearer network status, improved runtime log layout, search and export, and better validation and isolation of administrator forms and gateway plans.
- Improved member permissions and animation behavior when reduced motion is enabled.

## Scope and verification

The public DMG contains the application for Apple silicon on macOS 26 or later, with gateway binaries for Linux amd64 and arm64. It is ad hoc signed and not notarized. Installing or opening the public app does not activate privileged routing or replace a working installation. Existing Tailscale and OpenClash settings and access controls remain administrator responsibilities. Roamfin manages IPv4 direct routes only, not domain-level or IPv6 policy replication.

Automated regressions, package verification and bounded native-device tests have improved substantially. The original v0.2.0 formal field report completed three of 18 scenarios; subsequent results do **not** establish complete real-device acceptance of v0.2.1. Independent Mac accounts/devices, cross-Tailnet sharing and revocation, genuine automatic roaming and full sleep/recovery still require field acceptance. See [verification and remaining scenarios](v0.2.1-acceptance-status.md).

v0.1.1 remains the stable download. For controlled testing, retain your authorized gateway, an independent recovery path and the existing working installation. Do not activate or migrate routing components until you have verified the configuration and rollback procedures.

Download the public DMG and SHA256SUMS together and check the digest before opening the application.
