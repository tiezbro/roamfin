# Roamfin v0.2.8 — Simpler Rule Access and Reliable Migration (Controlled Preview)

Apple silicon Macs, macOS 26 or later. v0.1.1 remains the stable download.

## What changed

The existing Base Network can obtain signed public IPv4 rules through its authenticated Tailscale connection without a second device-certificate enrollment or renewal. The rule publisher signs the same independently verified artifacts. Network access remains subject to the existing Tailscale policy. New rules-only deployments do not publish private team metadata or start a second listener. Access to the native team/profile transport requires separately reviewed Tailscale grants; the current release does not add Key invitations or multiple Base Networks.

The overview reports effective service health instead of assuming that a running process proves a working route. A verified historical latency remains labeled as such during temporary observation gaps on the same network and scope. The three modes, no automatic local fallback, explicit refresh, network-change behavior and independent actual-path verification remain unchanged.

Transport migration retains the existing publisher, Base identity, network scope and preferences. The exact installed artifacts and committed gateway receipt are checked before replacing the existing gateway service. The existing independent recovery guard can restore the original binary and configuration if installation fails. The reviewed local profile replacement uses the same atomic authorization transaction, preserves witnessed ownership for the same scope, and does not silently claim an unrelated or manually selected exit. A fresh authenticated Tailscale node, account, immutable Tailnet identifier and control server establish the new binding; cosmetic names are not authority.

The legacy certificate protocol remains only for compatibility and rollback. The ordinary app no longer exposes certificate requests, signing, renewal, fingerprint-based revocation or the legacy preserved-exit authorization option. Ordinary network operation never requires those additional inputs.

## Verification and distribution

The public DMG installs only the application; existing gateways and local privileged components require an explicitly reviewed upgrade. The offline [acceptance matrix](v0.2.8-acceptance.md) distinguishes isolated verification from actual field acceptance. Do not replace existing access policies, broaden a service grant or expose private metadata as part of this migration. The previous [v0.2.7 release](release-v0.2.7.md) and [earlier verification gaps](v0.2.7-acceptance.md) remain historical.
