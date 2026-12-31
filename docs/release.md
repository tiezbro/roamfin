# Roamfin v0.2.0 — General-purpose Base Network (Preview)

**Controlled preview for production testing. Not a stable release or a completed formal acceptance.**

Roamfin now separates a locally verified Base Network from the Mac and its account, rather than requiring a site-specific app build. The new native workflow covers gateway inspection, staged installation, authorized team profile export, device-bound enrollment and signed rule synchronization.

## Highlights

- Eleven native macOS pages with route-evidence topology and independently observed background-service state.
- Versioned signed team profiles and device-bound mTLS; members use personal accounts and do not need SSH.
- A separately supervised gateway rule publisher for supported OpenWrt/Linux devices. Active OpenClash rule observation, explicit CIDR sources and pinned HTTPS sources retain the last verified snapshot until expiry.
- Explicit clean-install, legacy migration, generic upgrade/re-authorization, deactivation, uninstall and fresh-epoch archive rollback candidates; independent gateway recovery before activation.
- The public PKG installs only the app on a supported Mac; no site account is required and no route service is installed.
- Existing DHCP and route ownership behavior is covered by regression tests.

## Scope and verification

The candidate uses Apple silicon and macOS 26 or later. Gateway binaries are provided for Linux amd64 and arm64. The app is ad hoc signed and is not notarized. It does not provision Tailscale accounts, change OpenClash policies, or grant Tailscale LAN/exit permissions; those remain administrator responsibilities. It manages IPv4 direct routes only; this is not domain-level or IPv6 policy replication.

An administrator should follow the [development and setup notes](v0.2-development.md). Members import a signed team profile, independently confirm the publisher, request device enrollment and import the signed certificate before synchronizing rules.

Automated build and simulation evidence is tracked separately from all 18 formal device scenarios in [acceptance status](v0.2-acceptance-status.md). A locally verified package is not evidence of actual installation, roaming traffic, independent remote recovery or another account's access. v0.1.1 remains the stable download. The v0.2.0 preview is intended for controlled testing with an existing authorized gateway; do not replace a working route service without a verified migration and rollback plan. Formal real-device acceptance currently covers 2 of 18 scenarios; the remaining 16 are partial or unverified.

## Before using the preview

The existing gateway and approved Tailscale exit should remain in place. The public DMG only installs the application; it does not automatically replace a working site build or activate the new privileged route component. Verify your existing setup and keep a local rollback path before testing migration. The verified isolated HTTPS exit path does not certify native production routing.
