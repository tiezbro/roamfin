<p align="center"><img src="assets/readme/icon.png" width="104" alt="Roamfin"></p>
<h1 align="center">Roamfin</h1>
<p align="center"><strong>出门后，Mac 的流量走哪条路？</strong><br>在一个原生 macOS 窗口里查看 Tailscale 出口、内网连接和国内 IPv4 分流。</p>
<p align="center">
<a href="https://github.com/tiezbro/roamfin/releases/tag/v0.1.1">稳定版 v0.1.1</a> ·
<a href="README.md">English</a> ·
<a href="docs/screenshots.md">v0.1.1 页面实拍</a> ·
<a href="docs/site-build.md">旧版专用构建</a> ·
<a href="LICENSE">MIT</a>
</p>

![智能分流时，国内直连、办公室内网和出口节点各自的连接状态](assets/readme/overview.png)

在酒店连上 Wi-Fi，下载国内文件可以走当地宽带，访问办公室内网则走 Tailscale。Roamfin 帮你看清当前网关、选中的出口、实际使用的网卡和生效的分流规则。

**先选择适合你的版本。** 图中是已完成专用配置的 Mac。截图经过本地脱敏，公开下载包不带任何工作室身份或真实地址库。

| 需求 | 使用方式 |
|---|---|
| 查看网络、Tailscale 设备与出口，执行连通性诊断 | [下载公开版 DMG](https://github.com/tiezbro/roamfin/releases/download/v0.1.1/Roamfin-0.1.1-arm64.dmg)。网络管理默认只读 |
| 自动切换出口、同步 OpenClash 规则、启用国内直连 | [本地构建专用版](docs/site-build.md)。需自行准备网关、获批的 Tailscale 出口和直连地址库 |

## v0.2.1 受控试用预览版

[v0.2.1 预览版](https://github.com/tiezbro/roamfin/releases/tag/v0.2.1) 延续 v0.2.0 的通用 Base Network，重点改善网络漫游与手动出口保护、签名规则连续性、成员权限、安装与恢复、原生状态和运行日志。上方 v0.1.1 仍为稳定版。预览版包含：

- 11 个原生页面、基于实际观测样本的网络拓扑，以及四种网络模式。未绑定的设备保持只读。
- 管理员可用独立核对的 SSH 主机密钥暂存 Linux/OpenWrt 规则服务，确认精确部署计划后安装，并核查独立回滚结果。需要已有获批的 Tailscale 出口和兼容 OpenClash；不擅自修改其网络策略。
- 独立签名规则更新，支持 OpenClash 生效规则观察、可信 CIDR 文件、钉住证书公钥的 HTTPS 来源。失败保留最后有效快照，超过有效期不继续使用。
- 有时效的团队签名配置和设备绑定 mTLS 证书。成员无需 SSH；仅共享出口的配置不授予内网范围。实际 Tailnet 访问权限仍须独立核对。
- 公开 DMG 与 PKG 仅安装客户端。路由组件的本机安装、旧版迁移、停用、归档与回退须单独核验和明确授权；安装或打开公开 App 不启动后台。

本更新仅供受控生产试用，不代表全面真机验收。原 v0.2.0 现场验收报告已完整通过 18 项中的 3 项；后续候选增加真实恢复与原生交互证据，仍不能认定新版本全部验收通过。迁移前须保留现有获批网关及已核验的本地回退路径。详见[v0.2.1 验证与未闭合场景](docs/v0.2.1-acceptance-status.md)、[发布说明](docs/release.md)及[v0.2.0 开发验证](docs/v0.2-development.md)。

## 第一次使用

1. 使用搭载 Apple 芯片、运行 macOS 26 或更高版本的 Mac。需要 Tailscale 功能时，先把[独立版客户端](https://tailscale.com/download/mac)装到「应用程序」并登录自己的账号。
2. 从[发行页](https://github.com/tiezbro/roamfin/releases/tag/v0.1.1)下载 DMG 与 SHA256SUMS，在下载目录执行 `shasum -a 256 -c SHA256SUMS`。公开版使用本地签名，尚未通过 Apple 公证。若系统拦截，可审阅源码后在本机编译。
3. 打开磁盘映像，把 Roamfin 拖入「应用程序」并启动。按 **⌘9** 进入 Tailscale，核对出口和默认网卡。按 **⌘R** 刷新。

## 看懂自己的网络

| 网络模式 | Tailscale |
|---|---|
| [![网络模式、自动切换与故障回退](assets/readme/modes.png)](assets/readme/modes.png) | [![出口节点、连接方式及设备状态](assets/readme/tailscale.png)](assets/readme/tailscale.png) |

专用版通过物理网关地址和 MAC 地址识别办公室，提供自动切换、本地直连、智能分流和办公室出口四种模式。离开办公室后，智能分流让命中直连清单的国内 IPv4 走当地网关，其余公网流量交给办公室出口。访问内网还需单独批准子网和访问权限。

IP 网段无法完整表达域名和应用级策略。返回办公室的流量仍由网关按原有规则处理。IPv6 不属于这份直连清单。开启故障回退后，出口失联时新连接可能直接经当地网络发出。

## 从源码构建

安装 Xcode 26、Go 1.24 或更新版本、Python 3.10 或更新版本。在项目根目录运行以下两条命令。

```sh
./scripts/check.sh
./desktop/preview.sh
```

第一条编译 App 与 Linux 网关制品并执行离线检查，第二条构建使用虚构数据的独立预览。两者均不会安装后台组件。可通过 `--generic` 参数预览通用配置界面。

[架构说明](ARCHITECTURE.md) · [参与贡献](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [更新记录](CHANGELOG.md) · [版权说明](NOTICE)
