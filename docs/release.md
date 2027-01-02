# Roamfin v0.2.10 — Accurate Full-Exit Status (Controlled Preview)

Apple silicon Macs, macOS 26 or later. v0.1.1 remains the stable download.

This focused update corrects a false full-exit warning when the Mac has its own global IPv6 addresses. Full exit still requires confirmed IPv4 and IPv6 paths through the authorized exit and no external direct exceptions. Only exact locally assigned host destinations that terminate on the local loopback interface are excluded from the egress check.

Local direct, automatic smart split, persistent full exit, independent LAN access and one-time latency measurements retain the previous behavior. No gateway change, new credential, or team authorization is required.

See the [offline acceptance matrix](v0.2.10-acceptance.md) and [v0.2.9 release notes](release-v0.2.9.md). The public DMG installs the application only; the matching local background components require a reviewed upgrade. Actual production routing and physical roaming remain separate acceptance gates.
