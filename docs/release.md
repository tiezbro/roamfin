# Roamfin v0.2.6 — Stable Topology and Trusted Gateway Measurements (Controlled Preview)

This controlled preview targets Apple silicon Macs running macOS 26 or later. v0.1.1 remains the stable download.

## What changed

The overview uses the current observation clock to assess route evidence and keeps the animated links independent of numeric timing updates. It recognizes the idle/released state of a kernel-managed host clone only when its parent, interface, link and authorization match. A separately installed route or genuine conflict remains blocking.

A complete Base identity with exactly one confirmed, non-legacy entrance supplies the default router measurement target. Multiple entrances require an explicit choice; existing explicit targets remain supported. A pinned SSH review can record an optional TCP timing port only for the exact gateway interface that accepted the authenticated connection. Measurements prefer ICMP RTT; when it fails, an eligible TCP connection is measured without login, payload or discovery of other ports. Both path checks and authorization remain mandatory. TCP connection timing is explicitly labeled.

Installation, rollback and uninstall share a worker-stop check using complete process observations and exact service labels. Transient exits are retried; uncertain or contradictory observations retain the installation guard rather than assuming that a worker has stopped.

Topology verifies narrowly classified kernel host route clones against their parent route, link and interface. A valid clone is not a manual override. The app still fails closed on wrong, independent or ambiguous routes and verifies the public probe with TLS. Fresh takeover offers require the approved exit and current independent evidence; genuine conflicts remain blocking.

The three mode cards and overview now preserve a confirmed mode on the same physical network rather than re-entering recognition on routine health refreshes. A real network transition or explicit mode choice reevaluates the policy. A DHCP address change or a same-content signed rule renewal does not by itself change the selected mode. Retries preserve protection without silently switching to local access.

The topology distinguishes the actual path from the result of a connectivity probe. A missing observation is not a failure. Domestic and other public paths are shown separately from authorized Base LAN access; a local conflict does not imply that every authorized LAN is unavailable. Numeric latency is measured along a verified path and not reused for another network, route or target. The mode cards distinguish a preview from the effective choice and explain all five dimensions in context.

## Setting up identity

Use **Base Network** to review the complete set of approved LANs. During setup or an explicit refresh, Roamfin checks the trusted SSH host and reads scoped LAN evidence. It keeps a separate pin for an independent exit. An explicit router option matching the LAN interface provides DHCP configuration evidence. A direct interface without that evidence needs your confirmation. If another device supplies DHCP, confirm its actual gateway from a Mac on that LAN. A new profile needs a verified entrance unless it is shared-exit only. During refresh, missing, disabled or redirected DHCP evidence is shown separately from history. A conflicting router option blocks the update. Roaming uses local observations only.

The agent and worker independently compare two fresh physical samples. The verified default gateway MAC and the exact authorized physical CIDR identify Base. The client and gateway may both change IP within that CIDR. A new mask or another network never inherits authority from the MAC. Legacy unscoped pairs require the original address and MAC until migration. Review duplicate legacy addresses explicitly. A disjoint network can be recognized even before all entrances are known, provided the full LAN scope was confirmed. Incomplete evidence waits. Conflicting gateways restrict private access. Recognition confers no route or exit authorization.

Team members import a publisher-signed file without SSH. Shared-exit files omit LAN addresses, entrances and management pins. Older signed files remain readable. Upgrade clients and the signing tool before reissuing signed identities with the optional TCP measurement evidence; older strict decoders may reject the new field. Omission preserves historical signed bytes. Upgrade the signing tool before issuing versioned identities. A previous publisher that rejects the new fields must continue using its existing key and revision state with a compatible signer.

## Choosing a path

New profiles start in automatic mode once bound and authorized. At Base, automatic mode uses the current verified local gateway. Away from Base, signed mainland China IPv4 prefixes use the local gateway and remaining public traffic uses the approved exit. Shared-exit profiles receive no Base LAN access. Overlapping private networks remain restricted. The IPv4 list cannot reproduce domain, application or IPv6 policy.

- **Local direct** at Base restores automatic management. Elsewhere it lasts on the same physical prefix and gateway MAC across DHCP changes, sleep and restart. A confirmed network change consumes the override.
- **Smart split** restores automatic management, including local access at Base.
- **Full exit** persists across network changes until another choice. Confirmation requires the approved active exit, both IP families on the same tunnel and successful cleanup of Roamfin-owned exceptions.

An explicit direct choice or automatic return to Base can release an offline exit after Roamfin verifies its selection, ownership, account and current authority. Roamfin retries failed changes and never releases an exit in response to a failed health check or expired rules. Three failed change attempts trigger a 90-second pause between attempts. Connectivity can be interrupted. This is not a kill switch. If Tailscale or the OS changes the actual path, the overview can show an unconfirmed or degraded state.

## Upgrading

On an installed Mac, preview and confirm the proposed identity, then use Network Diagnostics to stop the user agent while preserving the exit. Generate the identity upgrade package, review the digest and authorize it in the system installer. Refresh and activate the user agent after installation. An unchanged refresh leaves the existing authorization intact. Management commands require the current administrator binding and pinned host. A new worker epoch requires fresh takeover consent even after a same-Base upgrade. A subsequent manual choice invalidates an unused resume approval. The installer checks the previous binding and the successor epoch before switching profiles. If the commit helper exits unexpectedly, the installer checks the recorded user profile and ownership before choosing the old or new authority. Unrecognized changes retain the installation guard. Retain the previous helper archive and matching local profile for administrator rollback. Member recovery requires a current signed grant.

Install matching background components through the separately authorized upgrade workflow before using the new controls. Opening the public application does not start services or change a route. A previous temporary IP/MAC override expires at the first stable observation because it contains no subnet evidence. Older explicitly persistent direct preferences still require a manual change. The obsolete fallback flag has no effect. A new choice writes scoped policy metadata that older components cannot interpret. Retain a compatible profile backup and a verified recovery path before migration.

A Tailscale selection or release stays under manual control until explicitly resumed. For the same approved Base exit, choose Smart split and confirm takeover in Roamfin. The agent waits for stable network, identity, tunnel and signed rule evidence. You can withdraw consent while waiting. Once verified, the agent can reuse that exit away and release it at Base. Changing or clearing the selection stops management. Unrelated exits remain untouched. Existing preserve-exit authorization supports signed public IPv4 exceptions only and confers no ownership of the selected exit.

## Reading the overview

Only confirmed modes light up. Hovering previews five explanations without changing settings. Service indicators report process state independently of network reachability. While the overview is active and the path is verified, the app measures IPv4 HTTPS timings for Baidu and Google and ICMP RTT to the verified gateway; an eligible TCP connection time is a separately labeled fallback. The app can test a compatible Fake-IP path only after verifying the expected exit and route, with TLS validation intact. This does not introduce general domain or IPv6 split rules. At Base the target is the current on-link default gateway. Away it defaults to the uniquely confirmed Base entrance or an explicit reviewed override and must be reached through the authorized subnet publisher. No target is inferred from an incomplete or ambiguous identity. A known address change invalidates the old target. Base and LAN share a sample when they refer to the same router and path. Missing or ambiguous evidence displays a dash. Partial route coverage and conflicting full-exit paths are degraded, not successful; router measurements require a matching authorized longest-prefix route. Animation indicates direction only.

## Verification and distribution

The public DMG installs the application only; privileged components require a separately authorized upgrade. See the [offline acceptance matrix](v0.2.6-acceptance.md). Physical Base-to-away-to-Base roaming, the actual production upgrade, dual-stack behavior, multi-account use, deployment and recovery require independent field verification. The [v0.2.5 release notes](release-v0.2.5.md), [v0.2.4 release notes](release-v0.2.4.md), [v0.2.3 release notes](release-v0.2.3.md), [v0.2.2 release notes](release-v0.2.2.md) and [earlier field gaps](v0.2.1-acceptance-status.md) remain historical evidence.
