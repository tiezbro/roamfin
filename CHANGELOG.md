# Changelog

## v0.2.10 — Accurate full-exit status (controlled preview)

- Correct false full-exit warnings caused by addresses belonging to the Mac itself, while retaining verification of every external path.
- Keep the previous gateway, network preferences and on-demand measurements unchanged.

## v0.2.9 — Consistent rule authorization (controlled preview)

- Correct a migration identity mismatch so valid signed rules can be applied after upgrading. Invalid or unrelated identities remain rejected.
- Existing v0.2.8 gateway remains compatible; no additional network configuration or certificate is required.

## v0.2.8 — Simpler rule access and reliable migration (controlled preview)

- Remove duplicate device-certificate enrollment from ordinary rule access; use the existing authenticated Tailnet connection and preserve signed artifacts.
- Migrate the existing network without changing its identity, approved scope or selected mode. Retain verified recovery of the prior installation on failure.
- Distinguish effective network health from process availability and retain clearly labeled historical measurements for the same path.
- Keep the controlled-preview scope: no new Key-based joining or multiple Base Networks; production acceptance is measured separately.

## v0.2.7 — On-demand latency measurements (controlled preview)

- Measure once on the first verified mode, an actual mode change and explicit toolbar refresh, instead of periodic probing.
- Keep the most recent timing on the same verified path across navigation and elapsed time. The previous measurement remains visible during collection, and its timestamp is available in the tooltip.
- Separate link animation and routine health checks from timing updates. Real route faults remain visible, and historical measurements do not establish current path authority.

## v0.2.6 — Stable topology and trusted gateway measurements (controlled preview)

- Measure the single verified Base gateway by default. Preserve explicit overrides; when multiple entrances exist, require an explicit measurement target.
- Prefer ICMP and use the independently verified gateway TCP service only when ICMP fails. Clearly distinguish TCP connection timing from RTT.
- Recognize the additional idle lifecycle state of authorized macOS route clones, without weakening parent-prefix, publisher or interface checks.
- Use current observation time for paths and separate numeric measurements from link animation. A latency refresh does not change the selected mode or restart the topology.
- Retain the controlled-preview scope and app-only distribution. Upgrade clients before reissuing signed identities with optional TCP evidence.

## v0.2.5 — Reliable upgrades and verified route observations (controlled preview)

- Share strict worker shutdown verification across installation, rollback and uninstall. Retry transient process exit observations, require a complete process snapshot and retain transaction guards on ambiguous evidence.
- Recognize narrowly verified kernel-generated host route clones instead of treating them as conflicting manual routes. Preserve conflict detection for independent host routes, wrong interfaces and ambiguous observations.
- Verify compatible Fake-IP public paths and authorized LAN routes against their actual parent, tunnel and link. Preserve independent TLS and router identity checks.
- Allow a fresh takeover offer when the approved exit and observed routes satisfy policy; do not bypass explicit consent or genuine conflicts.
- Retain controlled-preview scope: standard production upgrade and actual field routing require independent verification.

## v0.2.4 — Stable network decisions and verified topology (controlled preview)

- Keep the confirmed mode stable on the same physical network. Recheck actual network changes and explicit choices without resetting the selected mode for routine health observations or same-content rule renewals.
- Separate actual routes, reachability and missing evidence; show the verified domestic, other public and authorized Base LAN paths and numerical latency. Keep probe destinations distinct from identity and exit selection.
- Preserve fault evidence across incomplete health readings and show partial LAN conflicts individually. Retry safely without automatic local fallback. Verify compatible Fake-IP measurements without treating the IPv4 prefix rules as domain routing.
- Refine the three native mode cards: location-specific direct-access artwork, full-exit convergence, subtle temporary focus, persistent actual selection and five contextual explanations.
- Keep the public app-only distribution and controlled-preview scope. Offline regressions and native interaction fixtures do not establish full production acceptance.

## v0.2.3 — Base Network Identity (controlled preview)

- Identify Base by the verified physical gateway MAC on its exact authorized CIDR. Keep a scoped direct choice through client and gateway address changes on that network. Recheck direct neighbors and remote router paths before and after measurement.
- Require a confirmed entrance outside shared-exit mode. Separate missing or contradictory DHCP observations from historical registrations and check installed administrator authority before remote operations.
- Allow deliberate release of a verified owned offline exit. Bind ownership to the policy epoch, invalidate stale resume consent and recover interrupted identity commits against both attestations.
- Capture scoped LAN evidence through trusted, read-only SSH during administrator setup and explicit refresh. Review unproven interfaces before registering them.
- Sign versioned entrances for team members. Keep shared exits free of LAN evidence and management references.
- Compare stable local observations independently in both background components. Show missing and conflicting evidence separately from route health.
- Stage identity changes against the installed binding and next policy epoch. Retain administrator recovery data and preserve the selected exit during reauthorization.
- Give each mode a distinct native illustration. Allow explicit takeover of a matching Base exit from Smart split after verification, without disconnecting first. Keep the overview tied to observed paths.

## v0.2.2 — Network modes and overview (controlled preview)

- Default new authorized profiles to automatic local access at Base and signed IPv4 split routing away. Scope manual local access to the observed gateway pair and keep full exit across network changes.
- Retry failed operations without automatic local fallback. Respect independent Tailscale selections and releases across unrelated preference changes.
- Show only confirmed modes, with separate service indicators, five contextual explanations and a single overview topology. Measure bounded HTTPS timings and authorized router RTTs only while visible.
- Report partial signed-route coverage and conflicting full-exit paths as degraded; verify the router’s longest matching route before measuring latency. Preserve independent routes and distinguish delayed exit confirmation from a manual switch.
- Keep the public distribution app-only. The historical field acceptance gaps remain open.

## v0.2.1 — Roaming, recovery and authorization fixes (controlled preview)

- Protect manually selected exits during automatic selection failures, suspend/resume and physical-network changes. Recheck current evidence before route changes.
- Reject ambiguous route observations, unreachable rules, expired credentials and invalid committed gateway receipts; improve signed-rule refresh timing and authorization boundaries.
- Harden installation, upgrades, rollback, uninstall and ownership handoff; preserve existing approved exits and personal settings during explicit recovery.
- Repair native log layout, filtering and export; improve truthful connection states, administrator form validation, plan isolation, member permissions and reduced-motion behavior.
- Retain the app-only public distribution and controlled-preview scope. Automated checks and bounded device observations do not replace outstanding formal field tests.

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
