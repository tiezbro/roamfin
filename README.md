<p align="center"><img src="assets/readme/icon.png" width="104" alt="Roamfin"></p>
<h1 align="center">Roamfin</h1>
<p align="center"><strong>See which path your Mac is taking.</strong><br>Native macOS controls for Tailscale exit nodes and office-based IPv4 split routing.</p>
<p align="center">
<a href="https://github.com/tiezbro/roamfin/releases/tag/v0.1.0">Download v0.1.0</a> ·
<a href="README.zh-CN.md">简体中文</a> ·
<a href="docs/screenshots.md">All nine screens</a> ·
<a href="docs/site-build.md">Private build</a> ·
<a href="LICENSE">MIT</a>
</p>

![Roamfin showing an active exit node, a tunneled office subnet and local direct routes](assets/readme/overview.png)

A Mac on hotel Wi-Fi can reach an office server through Tailscale while a domestic download uses the local connection. Roamfin puts the gateway, exit selection, subnet and direct routes in one window. The interface is in Simplified Chinese.

**Choose the right build.** The screenshots are from a configured Mac. Identifying details are covered. The public download contains no office credentials or route list.

| What you want to do | Start here |
|---|---|
| Check the current network, inspect Tailscale peers and exit state, run diagnostics | [Public dashboard for Apple silicon](https://github.com/tiezbro/roamfin/releases/download/v0.1.0/Roamfin-0.1.0-arm64.dmg) · read-only for network management |
| Switch automatically, synchronize OpenClash direct routes or use the route helper | [Build locally for a single site](docs/site-build.md) · requires your own gateway, approved Tailscale exit and private configuration |

## Get started

1. Use an Apple silicon Mac running macOS 26 or later. For Tailscale features, install the standalone [Tailscale client](https://tailscale.com/download/mac) in Applications and sign in.
2. Get the DMG and SHA256SUMS from the [release](https://github.com/tiezbro/roamfin/releases/tag/v0.1.0). In the download folder, run `shasum -a 256 -c SHA256SUMS`. The build is ad hoc signed and has no Apple notarization. If macOS blocks it, review and build the source locally.
3. Open the disk image, drag Roamfin to Applications and launch it. Choose **Tailscale** or press **⌘9** to compare your selected exit with the actual default interface. Press **⌘R** to refresh.

## Follow a connection

| Network modes | Tailscale |
|---|---|
| [![Network modes and fallback preferences](assets/readme/modes.png)](assets/readme/modes.png) | [![Tailscale exit node and peers](assets/readme/tailscale.png)](assets/readme/tailscale.png) |

On a configured site build, **Automatic** recognizes the office by its physical gateway and hardware address. Away from the office, the Mac can use the approved exit, send selected mainland China IPv4 ranges directly through the local network and reach permitted office subnets. The other modes let you choose local access, split routing or the full office exit.

IP prefixes cannot reproduce every domain or application rule. Traffic sent back to the gateway is subject to its existing policies. IPv6 is outside the direct IPv4 list. If automatic recovery releases the exit, new connections can use the local network. Check [how routing works](ARCHITECTURE.md) before enabling it.

## Build and contribute

With Xcode 26, Go 1.24 or later and Python 3.10 or later installed, run these commands from the repository root.

```sh
./scripts/check.sh
./desktop/preview.sh
```

The first builds the app, checks the source and runs offline tests. The second builds a separate preview with synthetic data. Neither installs a service. See [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Changelog](CHANGELOG.md) and [Notices](NOTICE).
