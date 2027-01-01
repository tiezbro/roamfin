# One Base Network Identity

Keep LAN ranges, client entrances and their versioned evidence in the existing Base Network, covered by the root digest and the publisher's team signature. An administrator confirms the complete LAN scope and any unproven direct-interface candidates during setup or explicit refresh. The same local comparison runs independently in the agent and worker so a management outage cannot change location or grant access.

## Consequences

- Version 1 adds optional identity metadata and per-entrance CIDR, LAN role and source. Omission preserves historical canonical bytes. Existing authenticated scope remains usable under legacy rules. Never promote migration previews, current links or upstream defaults by inference.
- Pin the SSH host separately from the publisher and exit. Keep management aliases local. Shared exit receives no LAN identity. A signed team update must advance the grant revision.
- Prepare changed bytes separately. An installed profile switches only with explicit authorization of the matching successor epoch under the same authority. Retain the prior profile for recovery. A failed observation never rewrites active policy.
- Only a stable pair on its applicable LAN establishes Base. Disjoint confirmed scope permits away. Overlap or contradictory evidence blocks private takeover. Missing evidence waits. Route health, ownership, explicit consent and signed rule checks remain separate.

## MAC-first location decision

The primary identifier is the verified MAC of the physical default gateway on the **exact authorized client CIDR**. The stored gateway IP records an observation. After DHCP changes the gateway or client IP, two new matching observations must establish the interface, usable on-link source and gateway, prefix, direct neighbor and MAC. A changed mask cannot expand the grant. The same MAC on two independently authorized LANs is resolved by the exact prefix. Multiple matching rows on that prefix require review. A different MAC on a reused network is a conflict when an entrance is known. A missing entrance waits. A fully reviewed, disjoint scope can still establish away.

A MAC can be spoofed. Location supplies no SSH, account, ownership, route or signing authority. A legacy unscoped registration requires the original IP and MAC. Search all pairs before reporting a mismatch. Duplicate legacy IPs require explicit review and replacement during migration. Never broaden an old grant by inferring an applicable CIDR.

The scoped direct preference hashes the canonical physical prefix and MAC under a new domain. A previous IP/MAC hash cannot establish the prefix and expires on the next stable observation. An older explicitly persistent, unscoped choice retains its original semantics.

## Policy and live evidence

Keep the user's preference and its network scope durable. Reconstruct intent after restart from that preference and verified observations. A path notification or wake requests a fresh check. Repeated notifications, tunnel churn, DHCP address changes on the same scoped entrance and lease heartbeats do not select a new mode. A different verified network, revised authority or explicit choice can change the decision.

Recheck ownership, physical evidence, exit health, signed rules and lease validity independently. Publish completed worker observations. During a same-content rule renewal, the worker can reauthorize the exact live lease against its original signed bytes after verifying the higher signed revision and matching content digest. The original lease and snapshot deadlines still apply. A conflict or expired authorization suspends the affected claim while checks retry. A failed check never authorizes a fallback or a new exit.

## Enrollment, measurement and recovery

- Review current evidence separately from history. A non-shared profile requires a confirmed entrance. An interface is a candidate until the administrator verifies that clients use it. A conflicting router option blocks SSH refresh. A missing option does not renew old DHCP evidence. Explicit physical registration on the authorized LAN remains available.
- At Base, measure only the verified current direct neighbor. Away, an administrator may specify `--probe-router` during identity review. Bind the usable private host (`probeRouter`) and its exact approved prefix (`probeLan`) to the preview, confirmation and signed or attested identity. Omission leaves the newly reviewed identity without a remote target. Neither the SSH host, a DHCP candidate, a historical address nor an exit automatically supplies one. Legacy targets without `probeLan` retain the original pinned SSH entrance checks. A witnessed change to a registered gateway address suppresses its stale target across agent restarts.
- Verify an accepted LAN prefix against its authorized publisher and installed routes independently of measurement. For a router probe, check the winning route and publisher for that host before and after I/O. Base and LAN share one RTT for the same target. A timeout, missing target or single reply cannot establish or erase a prefix route.
- For split mode away from Base, the verified domestic branch starts at the current network. The verified foreign default and authorized LAN branch pass through Base. Draw edges from route evidence and report measurement failures separately. A confirmed route mismatch degrades the affected branch until a fresh check succeeds.
- Keep the benchmark range reserved. A fixed HTTPS probe may use a system DNS Fake-IP only through the approved exit, with no competing route or direct exception. Bind the tunnel interface, verify TLS for the original hostname and the connected address, and require matching paths before and after the request. This exception creates no direct rule or general address trust.
- Bind ownership to the worker epoch even when the Base digest is unchanged. Keep selection and availability independent. A verified owned selection may be released offline on request or on automatic return to Base. Failure alone never releases it. A subsequent manual choice consumes outstanding resume consent.
- Before activation the installer retains a digest of the private commit receipt alongside the archived root authority. The receipt binds both attestations, both profile digests, the approval and exact ownership before and after. Under both user locks, a pre-rename interruption restores the original ownership. A verified post-rename interruption keeps the successor. Unknown combinations retain the guard and backup. Recovery never approves a route or changes an exit.
