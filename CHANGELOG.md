# Changelog

## v0.2.0 — General-purpose Base Network (controlled preview)

- Introduce eleven native pages, verified route-sample topology, and the four network modes.
- Add signed profile, pinned publisher, rule snapshot, and device certificate contracts with expiration and revocation.
- Stage clean Linux/OpenWrt rule services with exact host/artifact/plan checks and an independent recovery guard; collect OpenClash, local CIDR or pinned HTTPS data separately.
- Add team/member and shared-exit authorization, explicit local install, legacy migration, generic upgrades/re-authorization, deactivation and rollback candidates.
- Make the public PKG app-only, with no fixed-account or privileged service installation. Keep the site-bound package as an explicit private build option.
- Preserve the v0.1.1 DHCP and route-ownership regression checks. Formal real-device acceptance remains open (2/18 complete); distribute as a controlled preview, not a stable release.

## v0.1.1 — Restore direct access when the Mac gets a new IP address

- Fixed a split routing issue in private builds that could leave domestic sites unreachable after a DHCP address change on the same network.
- Roamfin now refreshes affected direct connections while keeping the selected Tailscale exit. The public dashboard remains read-only.

## v0.1.0 — See the active network path on macOS

- View the current gateway, Tailscale devices, exit selection and LAN access in a native Mac app.
- Inspect connection paths, copy addresses and compare a live connectivity check with the previous installation result.
- Build for an existing office gateway to switch automatically, send selected IPv4 prefixes directly and recover when the office connection fails.
- The downloadable dashboard keeps network management disabled. A private build binds one Mac and one gateway without including a personal profile in the public repository.

[Build and test notes](docs/release.md) · [Screenshots](docs/screenshots.md)
