# Changelog

## v0.1.1 — Restore direct access when the Mac gets a new IP address

- Fixed a split routing issue in private builds that could leave domestic sites unreachable after a DHCP address change on the same network.
- Roamfin now refreshes affected direct connections while keeping the selected Tailscale exit. The public dashboard remains read-only.

## v0.1.0 — See the active network path on macOS

- View the current gateway, Tailscale devices, exit selection and LAN access in a native Mac app.
- Inspect connection paths, copy addresses and compare a live connectivity check with the previous installation result.
- Build for an existing office gateway to switch automatically, send selected IPv4 prefixes directly and recover when the office connection fails.
- The downloadable dashboard keeps network management disabled. A private build binds one Mac and one gateway without including a personal profile in the public repository.

[Build and test notes](docs/release.md) · [Screenshots](docs/screenshots.md)
