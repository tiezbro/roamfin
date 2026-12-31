# v0.1.1 · Restore direct access when the Mac gets a new IP address

## What changed

In private builds, domestic sites could stop loading after your Mac received a new local IP address, even while the office connection still worked. Roamfin now restores direct access automatically and keeps your selected Tailscale exit.

修复专用版智能分流在 Mac 获取新 IP 地址后，办公室出口仍可用、国内网站却无法打开的问题。Roamfin 现在会自动恢复国内直连，保留已选的 Tailscale 出口。

**For private builds**, rebuild from v0.1.1 and update the installed helper. Replacing the app with the public DMG alone does not update it.

**专用版用户**请用 v0.1.1 源码重新构建并更新本机分流组件。仅替换公开版 App 不会更新该组件。

**Apple silicon · macOS 26+ · Simplified Chinese UI · MIT**

The public DMG provides read-only network management. Automatic switching and split routing require a private site build. The app is ad hoc signed and has not been notarized by Apple.

公开版可查看本机状态并执行诊断。自动切换和智能分流需要本地专用构建。应用使用本地签名，尚未通过 Apple 公证。

[中文说明](https://github.com/tiezbro/roamfin/blob/v0.1.1/README.zh-CN.md) · [Gallery](https://github.com/tiezbro/roamfin/blob/v0.1.1/docs/screenshots.md) · [Private build guide](https://github.com/tiezbro/roamfin/blob/v0.1.1/docs/site-build.md)

## Verification

Compare the DMG against SHA256SUMS with `shasum -a 256 -c SHA256SUMS`. Build checks cover the native UI, agent policy, helper, installation simulation and package contents. They do not change a live network or certify an individual gateway.
