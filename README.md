<p align="center"><img src="assets/readme/icon.png" width="104" alt="Roamfin"></p>
<h1 align="center">Roamfin</h1>
<p align="center"><strong>See which path your Mac is taking.</strong><br>Native macOS controls for Tailscale exit nodes and office-based IPv4 split routing.</p>
<p align="center">
<a href="https://github.com/tiezbro/roamfin/releases/tag/v0.1.1">Stable v0.1.1</a> ·
<a href="README.zh-CN.md">简体中文</a> ·
<a href="docs/screenshots.md">v0.1.1 gallery</a> ·
<a href="docs/site-build.md">Legacy private build</a> ·
<a href="LICENSE">MIT</a>
</p>

![Roamfin showing an active exit node, a tunneled office subnet and local direct routes](assets/readme/overview.png)

A Mac on hotel Wi-Fi can reach an office server through Tailscale while a domestic download uses the local connection. Roamfin puts the gateway, exit selection, subnet and direct routes in one window. The interface is in Simplified Chinese.

**Choose the right build.** The screenshots are from a configured Mac. Identifying details are covered. The public download contains no office credentials or route list.

| What you want to do | Start here |
|---|---|
| Check the current network, inspect Tailscale peers and exit state, run diagnostics | [Public dashboard for Apple silicon](https://github.com/tiezbro/roamfin/releases/download/v0.1.1/Roamfin-0.1.1-arm64.dmg) · read-only for network management |
| Switch automatically, synchronize OpenClash direct routes or use the route helper | [Build locally for a single site](docs/site-build.md) · requires your own gateway, approved Tailscale exit and private configuration |

## v0.2.10 preview for controlled testing

Corrects false full-exit warnings when the Mac’s own addresses terminate locally. Existing gateway and network preferences remain compatible. See [v0.2.10](https://github.com/tiezbro/roamfin/releases/tag/v0.2.10), [release notes](docs/release.md) and [offline acceptance matrix](docs/v0.2.10-acceptance.md). Actual field acceptance remains separate.

## v0.2.8 preview for controlled testing

Existing Base Network rules can be synchronized through the authenticated Tailscale connection without a separate device certificate. The overview reflects actual path health and preserves the last valid timing. The reviewed migration retains existing authority and mode preferences.

See the [v0.2.8 release](https://github.com/tiezbro/roamfin/releases/tag/v0.2.8), [release notes](docs/release-v0.2.8.md) and [offline acceptance matrix](docs/v0.2.8-acceptance.md). This is still a controlled preview, not complete field acceptance.

## v0.2.7 preview for controlled testing

Latency is measured once at the first verified mode, on an actual mode change, or with the toolbar refresh button. There is no periodic latency polling. The overview retains the last measurement for the same verified path, while independent health observations continue to expose actual faults.

See the [v0.2.7 release](https://github.com/tiezbro/roamfin/releases/tag/v0.2.7), [release notes](docs/release-v0.2.7.md) and [offline acceptance matrix](docs/v0.2.7-acceptance.md). This is a controlled preview, not complete field acceptance.

## v0.2.6 preview for controlled testing

The overview keeps verified paths stable while latency numbers refresh. Base and authorized LAN access use the unique verified gateway by default; if ICMP is unavailable, a verified TCP timing is labeled separately. The view distinguishes valid idle macOS route observations from a conflicting path. Explicit targets remain supported and multiple gateways require review.

See the [v0.2.6 release](https://github.com/tiezbro/roamfin/releases/tag/v0.2.6), [release notes](docs/release-v0.2.6.md) and [offline acceptance matrix](docs/v0.2.6-acceptance.md). This is a controlled preview, not complete field acceptance.

## v0.2.5 preview for controlled testing

The installer, rollback and uninstaller share worker shutdown verification. The overview distinguishes verified kernel host clones from conflicting routes, preserving path and TLS checks. A fresh takeover offer is available only when independent evidence satisfies policy.

See the [v0.2.5 release](https://github.com/tiezbro/roamfin/releases/tag/v0.2.5), [release notes](docs/release-v0.2.5.md) and [offline acceptance matrix](docs/v0.2.5-acceptance.md). This is a controlled preview, not complete field acceptance.

## v0.2.4 preview for controlled testing

The overview keeps the confirmed network mode stable during routine health observations and same-network address renewal, and distinguishes verified paths from connectivity probe results. Three contextual mode cards use distinct illustrations and distinguish a temporary preview from the active choice. The signed mainland China IPv4 prefix list remains the split-routing boundary; this is not domain, application, or IPv6 routing.

See the [v0.2.4 release](https://github.com/tiezbro/roamfin/releases/tag/v0.2.4), [release notes](docs/release-v0.2.4.md) and [offline acceptance matrix](docs/v0.2.4-acceptance.md). Installed background components require a separately authorized upgrade. This is a controlled preview, not complete field acceptance.

## v0.2.3 preview for controlled testing

An administrator can collect network identity evidence over trusted SSH during setup or explicit refresh. Review the complete LAN scope and actual client gateways. Team members import a signed file. Shared exits receive no LAN identity. Roaming needs no SSH connection. The verified gateway MAC and exact authorized LAN prefix identify Base after two stable observations. A client or gateway IP change on that same network preserves a temporary direct choice. New non-shared profiles require at least one confirmed entrance.

The overview and three mode cards distinguish network location from verified routing. If you already selected the approved Base exit, choose **Smart split** and confirm takeover. You can withdraw consent during verification. Other exits stay untouched.

Installed profiles require a staged, separately authorized update. See the [release page](https://github.com/tiezbro/roamfin/releases/tag/v0.2.3), [release notes](docs/release-v0.2.3.md) and [offline acceptance matrix](docs/v0.2.3-acceptance.md). This controlled preview does not establish production acceptance.

## v0.2.2 preview for controlled testing

The [v0.2.2 preview](https://github.com/tiezbro/roamfin/releases/tag/v0.2.2) retains eleven native pages. v0.1.1 remains the stable download and the screenshots below show that older site build. The [previous preview](https://github.com/tiezbro/roamfin/releases/tag/v0.2.1) remains separate.

- New bound, authorized profiles default to local access at Base and signed IPv4 split routing away. Choose **Local direct** for the current external gateway pair, **Smart split** to restore automatic behavior, or **Full exit** until you explicitly change it. Full exit requires confirmation of both IP families and cleanup of owned exceptions.
- Failures trigger retries without automatic local fallback. Existing preferences remain in place, including legacy persistent direct access. The old fallback flag is ignored. Clear an independent Tailscale selection and explicitly resume management before Roamfin selects an exit.
- The overview separates service status from the actual path. When active it measures Baidu and Google HTTPS timings and authorized router RTTs. Missing or conflicting evidence leaves the latency unknown; incomplete split-route coverage and conflicting full-exit paths are reported as degraded, not as active modes. Unbound systems remain read-only.
- An administrator can stage a clean OpenWrt/Linux rule publisher using a pinned SSH host key, inspect a digest-bound plan, explicitly authorize installation and inspect the independent recovery receipt. It requires an existing authorized Tailscale exit and compatible OpenClash installation; it does not alter their networking policies.
- Independent signed rule collection, including active OpenClash evidence, trusted local CIDR files and pinned HTTPS sources; last valid snapshots expire rather than being silently renewed on failure.
- Signed public IPv4 rule artifacts through the authenticated Tailscale connection, with an explicit rules-only default. Legacy enrollment is migration compatibility. Native Tailscale grants remain the access authority; private team metadata requires independently reviewed member-specific grants.
- The public DMG and PKG install only the application. Explicit local installation, legacy migration, deactivation, archive and rollback use separately verified candidates; no service starts by installing or opening the public app.

This update is a controlled preview, not complete real-device acceptance. The original v0.2.0 field report completed three of 18 formal scenarios; subsequent candidates add real evidence for recovery and native interaction but do not establish full acceptance of this release. Keep a verified rollback path and your authorized gateway before migrating. See [v0.2.1 verification and remaining scenarios](docs/v0.2.1-acceptance-status.md), [release notes](docs/release-v0.2.2.md), and [v0.2.0 development verification](docs/v0.2-development.md).

## Get started

1. Use an Apple silicon Mac running macOS 26 or later. For Tailscale features, install the standalone [Tailscale client](https://tailscale.com/download/mac) in Applications and sign in.
2. Get the DMG and SHA256SUMS from the [release](https://github.com/tiezbro/roamfin/releases/tag/v0.1.1). In the download folder, run `shasum -a 256 -c SHA256SUMS`. The build is ad hoc signed and has no Apple notarization. If macOS blocks it, review and build the source locally.
3. Open the disk image, drag Roamfin to Applications and launch it. Choose **Tailscale** or press **⌘9** to compare your selected exit with the actual default interface. Press **⌘R** to refresh.

## Follow a connection

| Network modes | Tailscale |
|---|---|
| [![Network modes and fallback preferences](assets/readme/modes.png)](assets/readme/modes.png) | [![Tailscale exit node and peers](assets/readme/tailscale.png)](assets/readme/tailscale.png) |

On a configured site build, **Automatic** recognizes the office by its physical gateway and hardware address. Away from the office, the Mac can use the approved exit, send selected mainland China IPv4 ranges directly through the local network and reach permitted office subnets. The other modes let you choose local access, split routing or the full office exit.

IP prefixes cannot reproduce every domain or application rule. Traffic sent back to the gateway is subject to its existing policies. IPv6 is outside the direct IPv4 list. The older v0.1.1 recovery setting shown above does not apply to v0.2.2. Check [how routing works](ARCHITECTURE.md) before enabling it.

## Build and contribute

With Xcode 26, Go 1.24 or later and Python 3.10 or later installed, run these commands from the repository root.

```sh
./scripts/check.sh
./desktop/preview.sh
```

The first builds the app and Linux gateway artifacts, checks the source and runs offline tests. The second builds a separate preview with synthetic data. Neither installs a service. The candidate can be previewed with the `--generic` argument. See [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Changelog](CHANGELOG.md) and [Notices](NOTICE).
