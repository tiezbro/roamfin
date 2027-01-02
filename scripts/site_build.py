"""Prepare a private, single-site source tree. Never install or contact a device."""
import argparse
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
# Compile inputs only. Never recursively copy a checkout, a home, or build output.
FILES = (
    "internal/contract/team_delivery.go", "internal/identity/rule_peer.go", "internal/identity/rule_tunnel_darwin.go", "internal/identity/rule_tunnel_other.go",
    "internal/ruleservice/team_join.go", "internal/ruleservice/team_profile.go", "internal/ruleservice/team_transport.go",
    "cmd/roamfin-rules/upgrade_linux.go", "cmd/roamfin-rules/team_listener_linux.go", "cmd/roamfin-rules/team_listener_other.go",
    "internal/config/identity_change.go", "internal/contract/network_identity.go",
    "internal/gateway/lan.go", "internal/gateway/lan.sh", "cmd/roamfinctl/network_identity.go",
    "go.mod", "route/Makefile", "route/msroute.c",
    "internal/identity/session.go", "internal/ruleservice/probe_profile.go",
    "internal/runtime/boot_darwin.go", "internal/runtime/rollback_inventory.go", "mac/install_owner.go",
    "cmd/roamfinctl/main.go", "cmd/roamfinctl/profile.go", "cmd/roamfinctl/install.go", "cmd/roamfinctl/gateway.go", "cmd/roamfinctl/remote.go", "cmd/roamfinctl/gateway_admin.go", "cmd/roamfinctl/enrollment.go", "internal/gateway/probe.go", "internal/gateway/remote.go", "internal/gatewayservice/config.go", "internal/gatewayservice/admin.go", "internal/gatewayservice/transaction.go", "internal/rulesource/source.go", "internal/rulesource/openclash.go", "internal/rulesource/https.go", "cmd/roamfinctl/activate_darwin.go", "cmd/roamfinctl/physical_darwin.go", "internal/identity/identity.go", "internal/identity/local.go", "internal/identity/physical_darwin.go",
    "internal/deploy/plan.go", "internal/deploy/engine.go", "internal/deploy/store.go",
    "internal/config/config.go", "internal/config/store.go", "internal/config/worker.go", "internal/config/legacy.go",
    "internal/installplan/plan.go", "internal/installplan/uninstall_darwin.go", "internal/installplan/stage.go", "internal/installplan/package_darwin.go",
    "internal/runtime/policy.go", "internal/runtime/attestation.go", "internal/runtime/lease.go",
    "internal/runtime/controller.go", "internal/runtime/root_state.go", "internal/runtime/agent_policy.go",
    "internal/ruleservice/service.go", "internal/ruleservice/client.go", "internal/ruleservice/files.go",
    "internal/ruleservice/persist.go", "internal/ruleservice/sync_profile.go",
    "internal/ruleservice/sign.go", "internal/ruleservice/enrollment.go",
    "internal/contract/contract.go", "internal/contract/enrollment.go", "internal/contract/effective.go", "internal/contract/cache.go",
    "internal/contract/cache_key_darwin.go", "internal/contract/cache_key_linux.go",
    "mac/main.go", "mac/worker.go", "mac/worker_v1.go", "mac/policy.go", "mac/agent.plist", "mac/worker.plist",
    "scripts/build-gateway.sh", "cmd/roamfin-rules/main.go", "cmd/roamfin-rules/admin_wire.go", "cmd/roamfin-rules/collect.go", "cmd/roamfin-rules/enrollment.go", "cmd/roamfin-rules/service.go", "cmd/roamfin-rules/watch.go", "cmd/roamfin-rules/team.go", "cmd/roamfin-rules/snapshot.go", "cmd/roamfin-rules/install_linux.go", "cmd/roamfin-rules/install_darwin.go", "internal/ruleservice/health.go",
    "desktop/build.sh", "desktop/package-release.sh",
    "desktop/Icon/build.sh", "desktop/Icon/DrawIcon.swift", "desktop/Icon/Roamfin.png",
    "desktop/Resources/Info.plist", "desktop/Resources/Guide.html",
    "desktop/Resources/Surf.png", "desktop/Resources/SurfDark.png",
    "desktop/Packaging/component.plist", "desktop/Packaging/package.sh",
    "desktop/Packaging/build-helper.sh", "desktop/Packaging/build-pkg.sh",
    "desktop/Packaging/generic-v1/worker-service.sh",
    "desktop/Packaging/generic-v1/postinstall", "desktop/Packaging/generic-v1/uninstall", "desktop/Packaging/generic-v1/rollback", "desktop/Packaging/generic-v1/rollback-generic", "desktop/Packaging/generic-v1/worker.plist", "desktop/Packaging/generic-v1/legacy-worker.plist",
    "desktop/Packaging/build-uninstall.sh", "desktop/Packaging/scripts/common.sh",
    "desktop/Packaging/scripts/install.sh", "desktop/Packaging/scripts/uninstall.sh",
    "desktop/Packaging/scripts/app-check.sh",
    "desktop/Agent/settings.go", "desktop/Agent/system.go",
    "desktop/Agent/feed.go", "desktop/Agent/main.go", "desktop/Agent/agent_v1.go",
    "desktop/Sources/RoamfinApp.swift", "desktop/Sources/Store.swift",
    "desktop/Sources/Elements.swift", "desktop/Sources/LocalLink.swift",
    "desktop/Sources/ServiceController.swift", "desktop/Sources/NetworkPages.swift",
    "desktop/Sources/ModePresentation.swift", "desktop/Sources/TopologyProbe.swift",
    "desktop/Sources/NetworkModel.swift", "desktop/Sources/Tailnet.swift",
    "desktop/Sources/TailnetPage.swift", "desktop/Sources/ToolsPages.swift",
    "desktop/Sources/BaseSetup.swift",
    "desktop/Sources/FinPlayback.swift", "desktop/Sources/FinScene.swift",
    "desktop/Sources/GenericProfile.swift", "desktop/Sources/GatewayDeployment.swift",
    "desktop/Sources/GatewayDeploymentState.swift", "desktop/Sources/Topology.swift", "desktop/Sources/TopologyView.swift",
)
# Match the address exclusions in desktop/Agent/feed.go and route/msroute.c.
EXCLUDED = tuple(map(IPv4Network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/3",
)))


def fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate fields")
    return obj


def bindings(conf):
    expected = {"user", "uid", "officeGateway", "officeMAC", "officeCIDR", "macIP", "exitIP", "exitID"}
    if not isinstance(conf, dict) or set(conf) != expected:
        raise ValueError("expected exactly the fields in examples/site.example.json")
    if any(type(conf[k]) is not str for k in expected - {"uid"}):
        raise ValueError("expected strings apart from uid")
    name, uid, node = conf["user"], conf["uid"], conf["exitID"]
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,30}", name) or name in {"root", "roamfin-example"}:
        raise ValueError("invalid short user name")
    if type(uid) is not int or not 501 <= uid <= 2147483647 or uid == 60501:
        raise ValueError("invalid local user ID")
    if not re.fullmatch(r"n[A-Za-z0-9_-]{3,63}", node) or node == "nExampleGateway":
        raise ValueError("invalid stable exit node ID")
    mac = conf["officeMAC"].lower()
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
        raise ValueError("invalid MAC address")
    octets = [int(x, 16) for x in mac.split(":")]
    if not any(octets) or octets[0] & 1:
        raise ValueError("expected a unicast MAC address")
    net = IPv4Network(conf["officeCIDR"])
    gateway = IPv4Address(conf["officeGateway"])
    if not any(net.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("expected an RFC 1918 LAN")
    if net.prefixlen > 30 or not net.network_address < gateway < net.broadcast_address:
        raise ValueError("gateway must be usable on the LAN")
    local, remote = IPv4Address(conf["macIP"]), IPv4Address(conf["exitIP"])
    if local == remote or any(ip not in IPv4Network("100.64.0.0/10") or str(ip) == "100.100.100.100"
                              for ip in [local, remote]):
        raise ValueError("expected two distinct Tailscale IPv4 addresses")
    return {
        "roamfin-example": name, "60501": str(uid), "nExampleGateway": node,
        "192.168.50.2": str(gateway), "192.168.50.0/24": str(net),
        "02:00:00:00:50:01": mac, "[2, 0, 0, 0, 80, 1]": str(octets),
        "100.101.102.10": str(local), "100.101.102.1": str(remote),
    }


def seed(text):
    entries = text.split()
    if not 3000 <= len(entries) <= 14000:
        raise ValueError("expected 3000 to 14000 prefixes")
    nets = sorted(IPv4Network(s) for s in entries)
    for i, net in enumerate(nets):
        if net.prefixlen < 8 or any(net.overlaps(r) for r in EXCLUDED):
            raise ValueError("reserved range or excessive prefix")
        if i and nets[i - 1].overlaps(net):
            raise ValueError("overlapping routes")
    if not 200000000 <= sum(n.num_addresses for n in nets) <= 450000000:
        raise ValueError("unexpected address coverage")
    return "".join(f"{n}\n" for n in nets).encode("ascii")


def external(path):
    if path.is_symlink():
        raise ValueError("no symbolic links")
    resolved = path.resolve(strict=True)
    if resolved == ROOT or ROOT in resolved.parents or not resolved.is_file():
        raise ValueError("expected a regular file outside the source tree")
    return resolved


def prepare(site, cidrs, output):
    root = output.parent.resolve(strict=True)
    if root == ROOT or ROOT in root.parents or output.name in {"", ".", ".."}:
        raise ValueError("choose an output outside the repository")
    if any((folder / ".git").exists() for folder in (root, *root.parents)):
        raise ValueError("output must not be in another checkout")
    site, cidrs = external(site), external(cidrs)
    if site.stat().st_size > 4096 or cidrs.stat().st_size > 400000:
        raise ValueError("oversized input")
    mapping = bindings(json.loads(site.read_text(encoding="utf8"), object_pairs_hook=fields))
    routes = seed(cidrs.read_text(encoding="ascii"))
    # One pass keeps values from being reinterpreted as another template marker.
    pattern = re.compile("|".join(map(re.escape, sorted(mapping, key=len, reverse=True))))
    seen = set()

    def replace(match):
        seen.add(match[0])
        return mapping[match[0]]

    out = root / output.name
    out.mkdir(mode=0o700)
    try:
        for rel in FILES:
            src, dst = ROOT / rel, out / rel
            if src.resolve(strict=True) != src or not src.is_file():
                raise ValueError("unsafe build input")
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = src.read_bytes()
            if src.suffix in {".go", ".swift", ".plist", ".sh"}:
                data = pattern.sub(replace, data.decode("utf8")).encode("utf8")
            dst.write_bytes(data)
            dst.chmod(0o700 if rel.endswith(".sh") or rel.endswith("/postinstall") or rel.endswith("/uninstall") or rel.endswith("/rollback") else 0o600)
        if seen != set(mapping):
            raise ValueError("unexpected template version")
        (out / "data").mkdir(mode=0o700)
        (out / "data/cn4.txt").write_bytes(routes)
        (out / "data/cn4.txt").chmod(0o600)
    except BaseException:
        shutil.rmtree(out)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("site", "cidrs", "output"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare(args.site, args.cidrs, args.output)
    except (OSError, ValueError, TypeError):
        parser.error("check the site profile, route seed and fresh output path in docs/site-build.md")
    print("Private build tree prepared. Keep the tree and all resulting packages private.")
