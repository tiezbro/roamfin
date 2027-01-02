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

## v0.2.10 受控试用预览

修复全量出口将 Mac 自身地址误判为外部绕行的问题，保持原网关和网络模式设置兼容。详见 [v0.2.10 发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.10)、[英文说明](docs/release.md)及[离线验收矩阵](docs/v0.2.10-acceptance.md)，生产验收仍须独立验证。

## v0.2.8 受控试用预览

已有 Base Network 可通过 Tailscale 已授权连接同步签名规则，无需额外设备证书。概览按真实路径显示健康状态，并保留最近的有效延迟。已核对的迁移保持原身份、权限范围和模式偏好。

详见 [v0.2.8 发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.8)、[英文说明](docs/release-v0.2.8.md)及[离线验收矩阵](docs/v0.2.8-acceptance.md)。仍为受控预览，不代表全面生产验收。

## v0.2.7 受控试用预览

首次确认网络模式、实际模式变化或点击标题栏刷新时各测量一轮，不再定时测量延迟。同一已核实路径保留上次测量，健康检查仍独立报告真实故障。

详见 [v0.2.7 发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.7)、[英文说明](docs/release-v0.2.7.md)及[离线验收矩阵](docs/v0.2.7-acceptance.md)。仍为受控预览，不代表全面生产验收。

## v0.2.6 受控试用预览

概览保持已核实的连接路径稳定，延迟数值独立刷新。Base 与获批内网默认测量唯一可信网关；无法使用 ICMP 时，可显示已核实的 TCP 连接耗时。有效的系统缓存状态不再误判为冲突。多个入口须核对后明确指定。

详见 [v0.2.6 发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.6)、[英文说明](docs/release-v0.2.6.md)及[离线验收矩阵](docs/v0.2.6-acceptance.md)。仍为受控预览，不代表全面生产验收。

## v0.2.5 受控试用预览

安装、回退及卸载共用严格的后台停止核验。概览区分经核实的内核克隆路由和真实冲突，保留路径、TLS 与授权边界检查；真实证据满足条件时才允许新的出口接管确认。

详见 [v0.2.5 发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.5)、[英文说明](docs/release-v0.2.5.md)及[离线验收矩阵](docs/v0.2.5-acceptance.md)。仍为受控预览，不代表全面生产验收。

## v0.2.4 受控试用预览

概览不会因例行健康观测或同网地址续租反复重置已确认的模式，并区分实际路径、连通性与未确认状态。三张模式卡采用独立图案，区分临时预览与实际生效选择，提供五维动态说明。分流依据仍为签名的国内 IPv4 网段清单，不等同域名、应用或 IPv6 分流。

详见 [v0.2.4 版本发布](https://github.com/tiezbro/roamfin/releases/tag/v0.2.4)、[英文发布说明](docs/release-v0.2.4.md)及[离线验收矩阵](docs/v0.2.4-acceptance.md)。已安装后台需要单独授权升级。本版本仅供受控试用，不代表已完成全面生产验收。

## v0.2.3 受控试用预览

管理员在创建或主动更新时通过受信 SSH 采集证据，核对完整内网范围与实际客户端网关。成员导入签名文件，仅共享出口的成员不会收到内网身份信息。日常切网不连接 SSH。除仅共享出口外，新档案至少需要一个已核实入口。两次稳定观测到物理默认网关 MAC 与获批网段完全匹配时识别为 Base。同网更换客户端或网关 IP 仍保留临时直连偏好，改变网段不会继承授权。

概览和三张模式卡分别显示位置与实际路径。已手动选择获批 Base 出口时，点击「智能分流」并确认接管，核验期间可撤销。其他出口保持不变。

已安装后台的档案变更先暂存，再由系统重新授权。详见[版本发布页](https://github.com/tiezbro/roamfin/releases/tag/v0.2.3)、[英文发布说明](docs/release-v0.2.3.md)与[离线验收矩阵](docs/v0.2.3-acceptance.md)。本版本仅供受控试用，不代表已完成生产环境验收。

## v0.2.2 受控试用预览版

[v0.2.2 预览版](https://github.com/tiezbro/roamfin/releases/tag/v0.2.2)保留 11 个原生页面。上方稳定版仍为 v0.1.1，下方截图来自旧版专用构建。[上一版预览](https://github.com/tiezbro/roamfin/releases/tag/v0.2.1)可单独查看。

- 新配置完成绑定与授权后，默认在 Base 内直连、外部按签名 IPv4 规则分流。外部手动「本地直连」只对当前网关 IP 和 MAC 组合生效，同网续租、睡醒和重启均保留。选择「智能分流」恢复自动。「全量出口」持续到主动改选，并核对双栈路径和自有例外清理结果。
- 出口故障自动重试，不自动回退到当地网络，可能暂时无法上网。旧偏好保持原选择，旧版长期直连须主动改选，旧回退字段不再生效。独立手动出口须先在 Tailscale 取消，再明确恢复管理。
- 概览区分服务状态与实际路径。页面可见且路径确认后测量百度和 Google 的 HTTPS 耗时，以及已授权路由器的 RTT。证据不足或冲突时不显示旧数值；分流覆盖不完整或全量出口路径存在冲突时，显示异常而非已生效。未绑定设备保持只读。
- 管理员可用独立核对的 SSH 主机密钥暂存 Linux/OpenWrt 规则服务，确认精确部署计划后安装，并核查独立回滚结果。需要已有获批的 Tailscale 出口和兼容 OpenClash；不擅自修改其网络策略。
- 独立签名规则更新，支持 OpenClash 生效规则观察、可信 CIDR 文件、钉住证书公钥的 HTTPS 来源。失败保留最后有效快照，超过有效期不继续使用。
- 现有团队权限下的签名公网 IPv4 规则，默认仅开放规则访问。旧证书机制仅用于迁移兼容；Tailscale 是网络访问权威，发布团队内网配置前须独立核对权限。
- 公开 DMG 与 PKG 仅安装客户端。路由组件的本机安装、旧版迁移、停用、归档与回退须单独核验和明确授权；安装或打开公开 App 不启动后台。

本更新仅供受控生产试用，不代表全面真机验收。原 v0.2.0 现场验收报告已完整通过 18 项中的 3 项；后续候选增加真实恢复与原生交互证据，仍不能认定新版本全部验收通过。迁移前须保留现有获批网关及已核验的本地回退路径。详见[v0.2.1 验证与未闭合场景](docs/v0.2.1-acceptance-status.md)、[发布说明](docs/release-v0.2.2.md)及[v0.2.0 开发验证](docs/v0.2-development.md)。

## 第一次使用

1. 使用搭载 Apple 芯片、运行 macOS 26 或更高版本的 Mac。需要 Tailscale 功能时，先把[独立版客户端](https://tailscale.com/download/mac)装到「应用程序」并登录自己的账号。
2. 从[发行页](https://github.com/tiezbro/roamfin/releases/tag/v0.1.1)下载 DMG 与 SHA256SUMS，在下载目录执行 `shasum -a 256 -c SHA256SUMS`。公开版使用本地签名，尚未通过 Apple 公证。若系统拦截，可审阅源码后在本机编译。
3. 打开磁盘映像，把 Roamfin 拖入「应用程序」并启动。按 **⌘9** 进入 Tailscale，核对出口和默认网卡。按 **⌘R** 刷新。

## 看懂自己的网络

| 网络模式 | Tailscale |
|---|---|
| [![网络模式、自动切换与故障回退](assets/readme/modes.png)](assets/readme/modes.png) | [![出口节点、连接方式及设备状态](assets/readme/tailscale.png)](assets/readme/tailscale.png) |

专用版通过物理网关地址和 MAC 地址识别办公室，提供自动切换、本地直连、智能分流和办公室出口四种模式。离开办公室后，智能分流让命中直连清单的国内 IPv4 走当地网关，其余公网流量交给办公室出口。访问内网还需单独批准子网和访问权限。

IP 网段无法完整表达域名和应用级策略。返回办公室的流量仍由网关按原有规则处理。IPv6 不属于这份直连清单。旧版截图中的故障回退选项不适用于 v0.2.2。

## 从源码构建

安装 Xcode 26、Go 1.24 或更新版本、Python 3.10 或更新版本。在项目根目录运行以下两条命令。

```sh
./scripts/check.sh
./desktop/preview.sh
```

第一条编译 App 与 Linux 网关制品并执行离线检查，第二条构建使用虚构数据的独立预览。两者均不会安装后台组件。可通过 `--generic` 参数预览通用配置界面。

[架构说明](ARCHITECTURE.md) · [参与贡献](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [更新记录](CHANGELOG.md) · [版权说明](NOTICE)
