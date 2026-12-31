# Private site build · v0.1.1

The public build has no live office identity or route seed. To build for one Mac and an existing OpenClash gateway, prepare a **private** source tree outside all repositories. Keep its contents and packages off public remotes. They contain device identifiers and network configuration.

## Prerequisites

Use a trusted source checkout on an Apple silicon Mac with macOS 26, the matching Swift toolchain, Go 1.24 or later, Python 3.10 or later and the macOS packaging tools. The gateway must already handle traffic from its approved Tailscale exit node. Approve its LAN subnet separately if needed. This recipe makes no changes on the gateway.

Prepare two regular files in a private folder outside any checkout. The example values are fictitious.

- Copy [site.example.json](../examples/site.example.json) to `site.json`. Replace every field. Use the target Mac's short login name and numeric UID, with a standard home directory under `/Users`. Enter the LAN gateway, unicast MAC address, private IPv4 subnet, the Mac's Tailscale IPv4 address (`macIP`), the exit node's Tailscale IPv4 address (`exitIP`) and its stable Tailscale node ID (`exitID`). Do not enter passwords, tokens or keys.
- Supply a trusted `cn4.txt` with the effective direct-route IPv4 CIDRs after removing exceptions. Use one canonical prefix per line, no comments or overlapping, reserved or private blocks. The agent expects 3,000–14,000 prefixes covering 200–450 million addresses, at most 400,000 bytes. Validate the list for your network. Coverage checks alone cannot verify the source or intent of a rule.

The existing sync implementation expects the target login to have a trusted SSH host key and a private key at `~/.ssh/roamfin_key` for the gateway's root account. The builder never reads or copies this key. Do not give a build job a private key. If you cannot meet the sync requirements, use the public build for inspection.

## Prepare and build

From the public source root, with `$HOME/PrivateRoamfin` already created and accessible only to you:

```sh
private="$HOME/PrivateRoamfin"
python3 -B scripts/site_build.py \
  --site "$private/site.json" \
  --cidrs "$private/cn4.txt" \
  --output "$private/build-01"
```

The output directory must be new. The script validates the input, copies only build inputs, binds the example identifiers in that copy and writes its route seed. It does not contact the network, install anything or change the source checkout.

Review the private tree before building. Run these commands only after the preparation step succeeds:

```sh
cd "$HOME/PrivateRoamfin/build-01" && \
  ./desktop/build.sh && \
  ./desktop/package-release.sh --legacy-site
```

Check the resulting files in `desktop/dist/<version>/` locally. The explicit `--legacy-site` option retains the private site-bound installer with privileged components. Without it the application PKG installs only the app; the verified generic setup uses a separate explicit authorization. Review the target account and gateway before installing. Do not run a second controller alongside an existing installation. The DMG alone does not install the route helper. Never attach private artifacts to an issue, CI run or public release.
