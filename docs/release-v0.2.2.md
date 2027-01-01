# Roamfin v0.2.2 — Network modes and overview (Preview)

This controlled preview targets Apple silicon Macs running macOS 26 or later. v0.1.1 remains the stable download.

## Choosing a path

New profiles start in automatic mode once bound and authorized. A fresh, stable physical gateway IP and MAC match means local access at Base. Away from Base, signed mainland China IPv4 prefixes use the local gateway and remaining public traffic uses the approved exit. Shared-exit profiles receive no Base LAN access. Overlapping private networks remain restricted. The IPv4 list cannot reproduce domain, application or IPv6 policy.

- **Local direct** at Base restores automatic management. Elsewhere it lasts on that gateway pair across DHCP changes, sleep and restart. A confirmed network change consumes the override.
- **Smart split** restores automatic management, including local access at Base.
- **Full exit** persists across network changes until another choice. Confirmation requires the approved active exit, both IP families on the same tunnel and successful cleanup of Roamfin-owned exceptions.

Roamfin retries failed changes and never releases an exit in response to a failed health check or expired rules. Three failed change attempts trigger a 90-second pause between attempts. Connectivity can be interrupted. This is not a kill switch. If Tailscale or the OS changes the actual path, the overview can show an unconfirmed or degraded state.

## Upgrading

Install matching background components through the separately authorized upgrade workflow before using the new controls. Opening the public application does not start services or change a route. Existing profiles retain their choice, including an older unscoped direct preference, until explicitly changed. The obsolete fallback flag has no effect. A new choice writes scoped policy metadata that older components cannot interpret. Retain a compatible profile backup and a verified recovery path before migration.

A Tailscale selection or release stays under manual control until explicitly resumed. Clear an independent selection in Tailscale before confirming a mode in Roamfin. Existing preserve-exit authorization supports signed public IPv4 exceptions only and confers no ownership of the selected exit.

## Reading the overview

Only confirmed modes light up. Hovering previews five explanations without changing settings. Service indicators report process state independently of network reachability. While the overview is active and the path is verified, the app measures IPv4 HTTPS timings for Baidu and Google and ICMP RTT to a uniquely registered, authorized router. Base and LAN share a sample when they refer to the same router and path. Missing or ambiguous evidence displays a dash. Partial route coverage and conflicting full-exit paths are degraded, not successful; router measurements require a matching authorized longest-prefix route. Animation indicates direction only.

## Verification and distribution

The public DMG and PKG contain the app for macOS and bundled Linux amd64 and arm64 gateway tools. The app uses an ad hoc signature and has no Apple notarization. Verify SHA256SUMS before opening distributed artifacts. Publication requires maintainer approval of the exact main commit and passing CI.

Local macOS verification passed all 220 Go tests, the repository check, native synthetic rendering and the standard DMG/PKG payload and signature checks. [Verification scope and limitations](v0.2.2-verification.md). The original v0.2.0 field report completed three of 18 formal scenarios. [The remaining v0.2.1 acceptance work](v0.2.1-acceptance-status.md) is still open. Offline fixtures and native render checks do not establish real-device acceptance of roaming, sleep, dual-stack routing, independent logins, cross-Tailnet sharing, revocation, installation or recovery.
