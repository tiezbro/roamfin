# Roamfin v0.1.1 architecture

## What the window shows

The SwiftUI app samples the physical interface, route table, local DNS and Tailscale status. It separates three questions: which peer offers an exit, which exit the user selected, and whether the system route agrees with that selection. An online peer alone cannot establish reachability. Open the Tailscale page to inspect a peer, copy its address or request a ping.

The public app is an unbound build. Its management controls cannot be enabled by editing preferences. The public source contains example identifiers and an empty route seed. The office identity, local Mac and exit identity must be supplied together in an isolated private build. See [the private build guide](docs/site-build.md).

## How the site build makes decisions

1. The user agent observes the physical gateway and its MAC address. It waits for a stable link and respects an explicitly selected third-party exit.
2. At the office, automatic mode releases the office exit and lets the existing local network handle traffic. Away from the office it checks the configured peer and requests the Tailscale exit and optional subnet access.
3. For split routing, a matching Tailscale default route and a short-lived request allow the privileged worker to apply validated IPv4 prefixes through the physical interface. The worker checks the local IPv4 address, interface and gateway on each poll. When any of them changes, it rechecks the direct routes without waiting for the periodic refresh. The C helper uses its ledger to establish ownership and checks the source address on each live route before keeping it. It replaces stale entries and verifies the resulting addresses without changing the selected exit.
4. The user agent checks connectivity while it owns the exit. If recovery is enabled and repeated checks fail, it can release the exit. The local internet connection can then carry new traffic.
5. While at the office, the agent can refresh direct prefixes and exclusions from the configured OpenClash installation. A failed refresh leaves the previous valid list intact.

Changing destinations, DNS overrides and overlapping subnets can affect results. A direct IPv4 prefix does not encode domain policy. Always verify the actual route and application response separately.

## Source map

| Directory | Responsibility |
| --- | --- |
| [desktop/Sources](desktop/Sources) | Nine SwiftUI pages, local readings, probes and service lifecycle |
| [desktop/Agent](desktop/Agent) | Configurable user agent, split policy, fallback and feed validation |
| [mac](mac) | Site-bound worker, compatibility agent and launchd templates |
| [route](route) | macOS routing socket, input checks and ownership ledger |
| [desktop/Packaging](desktop/Packaging) | Local component installers and isolated installation tests |
| [scripts](scripts) | Source checks and private build preparation |

The release disk image is built in a clean public checkout. No site-specific installer, credentials or live route data belong in release assets. No gateway firewall configuration is distributed.
