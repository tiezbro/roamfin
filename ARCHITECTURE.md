# Roamfin architecture

## v0.2.3 identity and routing

The [identity decision](docs/adr/0001-base-network-identity.md) keeps the complete LAN scope, gateway MACs scoped to exact authorized LANs and provenance in the existing Base. Optional fields preserve historical bytes and signatures. The root digest covers the entire Base. SSH aliases stay in local administrator bindings. Publisher grants carry a separate monotonic revision and expiry.

Administrator setup, management changes and explicit refresh share a review bound to the prior profile, epoch, observed pins and gateway candidates. A staged profile has no authority. The installer rechecks the exact candidate before replacing services and commits through the ordinary login only after the matching worker responds. A fresh epoch invalidates takeover consent. Shared exits never receive LAN evidence. Expired grants can be checked as history for renewal only.

The agent and worker independently call `runtime.ResolveLocation` on fresh local paths. Two observations must agree on the current direct neighbor and source. A historical IP is evidence only for a scoped identity. A fresh root binding can also support a display-only physical observation during an account outage. Reachability, rule freshness, selected exit and route coverage remain separate.


New generic profiles use automatic management. A local override is keyed to the stable gateway MAC and physical CIDR and expires only on a confirmed change. Full exit persists until explicitly changed. Exit failures and expired signed rules never request local fallback. Independent manual changes require explicit consent to resume. Worker cleanup, active signed digest, actual selection and route evidence are checked independently. Topology timings are display-only.


The general-purpose preview adds a versioned Base Network and a locally observed per-user binding; the root worker admits only verified configuration, an independently signed rules snapshot, current network evidence and short-lived lease. The user agent can also adopt the selected Base exit after explicit Smart split confirmation. An offer binds one manual selection to the profile, device, worker epoch and next preference revision. The agent rechecks the live selection, tunnel, stable network and signed rules under the current authority before recording ownership. A changed selection invalidates the offer. The worker checks the lease preference revision and independently verifies route eligibility. Privileged routes remain ledger-owned. The local display separates actual selected exit, default interface, representative route and signed rule state.

A gateway rule publisher and watcher use a dedicated non-login account. A separate privileged capture process observes OpenClash tables without changing them. An independently pinned publisher signs rule snapshots. The rules-only default binds the kernel Tailscale interface and exact peer address, uses the existing Tailscale access authority, and publishes no member LAN metadata. Legacy device enrollment remains migration compatibility. Optional role-specific profile publication requires separate native Tailscale permission boundaries; shared exit publishes no LAN ranges. The native and CLI workflows stage exact SSH-pinned gateway proposals and explicit local install candidates, with recovery before mutation. Existing Tailscale and OpenClash policies are not rewritten. The clean gateway installation currently requires a supported service manager, an existing dedicated account or explicit root-only account creation, an authorized Tailnet IP and an unprivileged listen port.

See [development verification](docs/v0.2-development.md) and [v0.2.1 verification and remaining scenarios](docs/v0.2.1-acceptance-status.md). The following site-build design remains relevant to the v0.1.1 compatibility path.

## What the window shows

The SwiftUI app samples the physical interface, route table, local DNS and Tailscale status. It separates three questions: which peer offers an exit, which exit the user selected, and whether the system route agrees with that selection. An online peer alone cannot establish reachability. Open the Tailscale page to inspect a peer, copy its address or request a ping.

The public app is an unbound build. Its management controls cannot be enabled by editing preferences. The public source contains example identifiers and an empty route seed. The office identity, local Mac and exit identity must be supplied together in an isolated private build. See [the private build guide](docs/site-build.md).

## How the site build makes decisions

1. The user agent observes the physical gateway and its MAC address. It waits for a stable link and respects an explicitly selected third-party exit.
2. At the office, automatic mode releases the office exit and lets the existing local network handle traffic. Away from the office it checks the configured peer and requests the Tailscale exit and optional subnet access.
3. For split routing, a matching Tailscale default route and a short-lived request allow the privileged worker to apply validated IPv4 prefixes through the physical interface. The worker checks the local IPv4 address, interface and gateway on each poll. When any of them changes, it rechecks the direct routes without waiting for the periodic refresh. The C helper uses its ledger to establish ownership and checks the source address on each live route before keeping it. It replaces stale entries and verifies the resulting addresses without changing the selected exit.
4. The user agent checks connectivity while it owns the exit. The current build retries failures without releasing an exit.
5. While at the office, the agent can refresh direct prefixes and exclusions from the configured OpenClash installation. A failed refresh leaves the previous valid list intact.

Changing destinations, DNS overrides and overlapping subnets can affect results. A direct IPv4 prefix does not encode domain policy. Always verify the actual route and application response separately.

## Source map

| Directory | Responsibility |
| --- | --- |
| [desktop/Sources](desktop/Sources) | Eleven SwiftUI pages, local readings, probes and service lifecycle |
| [desktop/Agent](desktop/Agent) | Configurable user agent, split policy, retries and feed validation |
| [mac](mac) | Site-bound worker, compatibility agent and launchd templates |
| [route](route) | macOS routing socket, input checks and ownership ledger |
| [desktop/Packaging](desktop/Packaging) | Local component installers and isolated installation tests |
| [scripts](scripts) | Source checks and private build preparation |

The release disk image is built in a clean public checkout. No site-specific installer, credentials or live route data belong in release assets. No gateway firewall configuration is distributed.
