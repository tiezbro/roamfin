# Production recovery changes included in v0.2.1

The original v0.2.0 release remains unchanged. The v0.2.1 preview adds explicit, separate evidence for network diagnostics, rule-service reachability, and certificate renewal. A rule-service check is read-only: it checks the configured verified Tailnet endpoint's TCP connection, then (when a valid local enrollment exists) the pinned mTLS response and signed snapshot. It neither updates the cached snapshot nor authorizes installation. A TCP success alone is not a successful authenticated rule fetch.

The enrollment view reports the expiry of the authenticated local signed credential, warns within 24 hours and distinguishes expired, invalid and not-enrolled material. Use the existing CSR export / administrator grant / verified import workflow to renew; the device private key remains local, an older or repeated signed grant is refused, and an expired grant never authorizes TLS access. Renewal must be explicitly approved by a verified administrator; a locally verified credential is not proof of remote authorization.

An alternative **Preserve existing exit / public-only split** preference is available only after an explicitly authorized installation candidate (`prepare-install --allow-preserved-exit` or a similarly authorized upgrade). The root attestation retains this permission. The ordinary agent must observe the already-selected exact configured and online exit, matching identity, a confirmed tunnel, stable physical link, fresh signed rules and no pending or existing exit ownership. It does not select or release an exit, accept a LAN route, reinterpret a conflicting subnet as trusted, or allow direct fallback. The worker checks the exact preference and lease flag independently, verifies the root authorization and signature, forbids private/reserved CIDRs and rejects overlap with the physical subnet. Loss of evidence clears only Roamfin's owned routes. Default automatic location rules are unchanged. A different manually selected exit is respected.

This is not a migration tool for arbitrary third-party route controllers. Keep one controller active, verify the old installation and its independent local rollback before any handoff; do not activate a second route controller merely because a candidate package was generated. The preserved-exit mode does not resolve conflicting private LAN addresses. Native production ownership, sleep/wake and recovery require separate real-device proof. The test suite does not perform any live system installation or route mutation.

## Privileged status and recovery layout

Some macOS installations have a group-writable `/private/var/run`. A secure
installer must not relax ownership checks or place new authoritative status and
transaction locks under that directory. Current candidates use a dedicated
root-owned status directory and transaction lock under `/private/var/db`.
Persistent worker status is additionally bound to the current boot session
and must be fresh; a stale file surviving a reboot cannot authorize an agent.

The prior temporary status layout is recognized only on a strictly trusted
parent. Ambiguous layouts and unresolved prior transactions are refused.
On a trusted prior system, an explicit exact-version upgrade archives the
previous status path, and a failed upgrade restores that same path. A rollback
to an older worker requiring the temporary layout is refused when its parent is
not trusted; the current installation is left intact. This does not change any
owner, permissions or unrelated system directories.

An installation owner receipt is published atomically in the trusted database
parent *before* the transaction lock directory can be created. It contains
the root transaction process identity and exact authorized build and binding.
The receipt is fully written and fsynced before its exclusive link becomes
visible. If a process fails in the short interval before creating the directory
lock, the receipt survives and a new installation or maintenance operation
refuses to proceed. Normal cleanup verifies the identical receipt and removes
only its own markers. A crash or uncertain recovery deliberately retains the
marker for reviewed recovery; never remove a retained transaction marker based on
age alone. The archived-worker rollback path may use a separately hash-pinned
current helper to claim the marker when an older archived worker predates this
capability.

## Maintenance and launchd shutdown

A successful `launchctl bootout` does not necessarily mean the GUI or system
job has already disappeared. Maintenance and activation recovery wait a
bounded interval for the exact registered program and process to stop. A
replacement job, an unknown launchd response, or an unresolved stop keeps
the transaction state and prevents archive/removal or another controller
from starting. The atomic owner receipt also covers verified uninstall and
legacy rollback, with the existing binding and build recorded before the
transaction lock.

The macOS backup directory may be root-private. The worker publishes only
opaque same-login rollback archive identifiers in the trusted status
directory; it does not change the backup directory permissions or expose
archive contents. The ordinary client verifies that inventory's owner and
login. The actual privileged rollback still independently verifies the
selected archive, exact components, binding and policy epoch.
