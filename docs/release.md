# v0.1.0 · See the active network path on macOS

## For Mac users

Check how your Mac reaches the internet and which Tailscale exit is in use. See peer availability, compare network paths and run diagnostics from the same window.

查看 Mac 当前的上网方式和 Tailscale 出口，检查设备连接、内网访问和网络连通性。使用自有网关的用户可在本地构建专用版，按所在网络自动切换。

**Apple silicon · macOS 26+ · Simplified Chinese UI · MIT**

The public DMG provides read-only network management. Automatic switching and split routing require a private site build. The app is ad hoc signed and has not been notarized by Apple.

公开版可查看本机状态并执行诊断。自动切换和智能分流需要本地专用构建。应用使用本地签名，尚未通过 Apple 公证。

[中文说明](https://github.com/tiezbro/roamfin/blob/v0.1.0/README.zh-CN.md) · [Gallery](https://github.com/tiezbro/roamfin/blob/v0.1.0/docs/screenshots.md) · [Private build guide](https://github.com/tiezbro/roamfin/blob/v0.1.0/docs/site-build.md)

## Verification

Compare the DMG against SHA256SUMS with `shasum -a 256 -c SHA256SUMS`. Build checks cover the native UI, agent policy, helper, installation simulation and package contents. They do not change a live network or certify an individual gateway.
