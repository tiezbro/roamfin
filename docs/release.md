# Roamfin v0.2.9 — Consistent Rule Authorization (Controlled Preview)

Apple silicon Macs, macOS 26 or later. v0.1.1 remains the stable download.

This focused update fixes an identity mismatch discovered during field verification of v0.2.8. The application and the effective rule enforcement now use the same authenticated Tailscale identity after migration. Valid signed rules can be applied without reverting to device certificates. A different account or control server still fails closed.

The existing v0.2.8 rules-only gateway is compatible; no gateway upgrade or access-policy change is required for this fix. Three network modes, actual-path verification, on-demand measurements, and no automatic local fallback retain their existing behavior. New Key invitations and multiple Base Networks are outside this version.

See the [offline acceptance matrix](v0.2.9-acceptance.md) and [v0.2.8 release notes](release-v0.2.8.md). The public DMG installs the application only; the matching local background components require a reviewed upgrade. Actual production routing and physical roaming remain separate acceptance gates.
