import Foundation

struct ModePresentation {
    static let cards:[NetMode] = [.direct,.split,.full]
    struct Row {
        let symbol,title,detail:String
        init(_ symbol:String,_ title:String,_ detail:String) {self.symbol=symbol;self.title=title;self.detail=detail}
    }
    let reading:Reading
    var hover:NetMode?
    var actual:NetMode? {reading.actualMode}
    // A gap can qualify the last choice, never turn it into a checkmark.
    private var choice:NetMode? {
        guard !reading.manualSelection,reading.genericProfile?.pendingTakeover==nil else{return nil}
        return reading.decision?.mode
    }
    var shown:NetMode? {hover ?? actual ?? choice}
    enum LocalScene {case house,building,unknown}
    var localScene:LocalScene {
        switch reading.link {
        case "Base Network":return .house
        case "外部网络":return .building
        default:return .unknown
        }
    }
    var directCaption:String {
        if reading.isOffice {return "恢复自动"}
        return reading.link=="外部网络" || reading.lanConflict ? "仅此网络":"等待识别"
    }
    // A late exit from one card must not cancel a newer preview on another.
    func hoverAfter(_ mode:NetMode,inside:Bool)->NetMode? {
        inside ? mode:hover==mode ? nil:hover
    }
    enum CardState {case active,highlighted,idle}
    func state(_ mode:NetMode,focus:NetMode?)->CardState {
        let active=actual
        if active==mode {return .active}
        let highlighted=hover == active ? focus:(hover ?? focus)
        return highlighted==mode ? .highlighted:.idle
    }
    var splitHelp:String? {
        guard shown == .split,!reading.isOffice else{return nil}
        return "分流按签名的国内 IPv4 清单匹配，不按域名。未命中直连规则的公网流量经 Base Network 出口。"
            + "\nSmart split matches a signed mainland China IPv4 list, not domain names. Other public traffic uses the Base Network exit."
    }
    var automatic:Bool {["auto","split"].contains(reading.genericProfile?.profileMode)}
    var policy:String {
        guard let p=reading.genericProfile,p.saved else{return reading.decision==nil ? "尚未绑定":"身份待确认"}
        if p.pendingTakeover != nil {return "待接管"}
        if reading.manualSelection || reading.runtime == .manual {return "手动管理"}
        if automatic {return "自动"}
        if p.profileMode == "full" {return "手动 · 持续生效"}
        return p.networkPolicy == true ? "手动 · 仅此网络":"手动 · 沿用原偏好"
    }
    var heading:String {
        if let hover {return "模式预览 · "+hover.title}
        if let actual {return "当前生效 · "+actual.title}
        if let choice {return choice.title+" · "+reading.runtime.rawValue}
        return reading.runtime.rawValue
    }
    private var offer:String? {
        // Consent eligibility is separate from an effective managed mode.
        // A real unresolved path conflict still blocks consent; a verified
        // path correction must make the same fresh offer usable again.
        guard let p=reading.genericProfile,p.saved,p.agentState=="respect-manual",p.profileMode != "preserve-exit",
              p.ownedExit != true,p.pendingTakeover==nil,reading.forPathCheck.runtime == .manual,
              !reading.publicPathConflict,reading.usingExit,reading.tailnet.routingUnambiguous,
              p.workerFresh(),p.agentFresh(),(p.networkGeneration ?? 0)>0,
              let token=p.takeoverOffer,token.utf8.count==64,token.allSatisfy({$0.isHexDigit}),
              let local=reading.tailnet.local,local.online,local.id==p.deviceId,
              let exit=reading.tailnet.exit,exit.id==reading.exit,exit.id==p.profileExitId,
              exit.ipv4==p.profileExitIPv4,exit.online,exit.exitCapable,!exit.expired,
              exit.allowed.contains("0.0.0.0/0"),reading.defaultGateway != reading.gateway else{return nil}
        return token
    }
    var splitCaption:String {
        if reading.genericProfile?.pendingTakeover != nil {return "撤销接管…"}
        return offer == nil ? "恢复自动":"确认接管…"
    }
    var guidance:String {
        guard let p=reading.genericProfile,let status=p.profileStatus,status != "identity-or-profile-invalid" else{
            return "正在重新核对本机身份和配置，确认前不会更改出口。"
        }
        if status=="location-only" {return "仅显示物理位置，等待本机账号恢复。不会更改出口。"}
        if status=="identity-renewal-pending" {return "签名授权已到期，请在网络诊断中核对待授权的新档案。"}
        guard p.saved else{return "请先绑定 Base Network 并授权后台。旧版站点服务不支持这套策略。"}
        if p.pendingTakeover != nil {
            let reason:String
            switch p.agentState {
            case "takeover waiting for rules": reason="有效的签名规则"
            case "takeover waiting for location","physical network unavailable":
                reason=p.locationReason != nil ? p.locationDetail : p.trustedSampleCount==0 ? "可区分的网络位置（尚无 Base 可信入口）":"稳定的网络位置"
            case "takeover waiting for exit","selection unavailable":reason="出口在线和隧道确认"
            case "takeover waiting for worker","worker not ready":reason="后台授权复核"
            default:reason="身份、网络和规则复核"
            }
            return "已确认接管，正等待"+reason+"。将自动重试，点击智能分流可撤销。"
        }
        if p.workerFresh() && p.networkGeneration==nil {return "当前后台版本不支持新策略，请在网络诊断中核对升级授权。"}
        if !p.workerFresh() || !p.agentFresh() {return "尚未确认后台授权或运行状态，请在网络诊断中核对。"}
        if let exit=reading.tailnet.exit,exit.id != p.profileExitId || exit.ipv4 != p.profileExitIPv4 {
            return "当前出口与 Base 不匹配，已保留原选择。请在「Base Network」核对绑定，暂不支持替换其他出口。"
        }
        if reading.publicPathConflict && reading.manualSelection {return "已保留手动选择。公网路径核验未通过，正在复核；路径确认后可授权接管。"}
        if p.profileMode=="preserve-exit" && reading.tailnet.exitState != .inactive {return "当前策略仅保留出口，未授权接管。请在网络诊断中核对配置。"}
        if reading.runtime == .manual || (!reading.exit.isEmpty && p.ownedExit != true) {
            if offer != nil {return "当前出口与 Base 一致。点击智能分流可授权 Roamfin 接管，无需先断开。"}
            if reading.exit.isEmpty && reading.tailnet.exitState == .inactive {
                return "已保留手动设置。选择模式并确认后可恢复管理。"
            }
            return "正在复核手动出口、隧道和后台授权。确认前保留原选择，请在网络诊断中核对状态。"
        }
        if reading.runtime == .degraded && p.runtimeState=="route-partial" {return "分流规则未全部生效，正在重试。"+p.coverageDetail}
        if reading.runtime == .degraded {return "出口或路径异常，正在重试。不会因故障自动释放出口。"}
        if p.profileLocation=="waiting", p.locationReason != nil {return p.locationDetail+"。位置确认前保留当前出口。"}
        if !reading.runtime.ready {
            let desired=automatic ? "自动切换":p.profileMode=="full" ? "全量出口":"本地直连"
            return "当前偏好为"+desired+"，实际路径待确认。"
        }
        return "出口异常时自动重试，不自动切回本地。"
    }
    var rows:[Row] {
        let home=reading.isOffice, away=reading.link=="外部网络"
        let local=home ? "交由当前 Base 网关处理。":"经当前物理网关直连。"
        let domestic,foreign,method,until:String
        switch shown {
        case .full:
            domestic="经授权的 Base 出口，包括国内 IPv4。"
            foreign="经同一出口，须确认 IPv4、IPv6 路径和直连例外清理。"
            method="手动选择，换网、睡醒和重启后保留。"
            until="主动选择本地直连或智能分流。"
        case .direct:
            domestic=home || away ? local:"识别网络后，公网交由当地网关处理。"
            foreign=domestic
            let profile=reading.genericProfile
            // inspect omits networkPolicy for a saved legacy direct preference.
            if hover == nil,let p=profile,p.saved,p.profileMode=="direct",p.networkPolicy != true {
                method="沿用旧版直连偏好，不随换网自动取消。"
                until="重新选择模式后使用新策略。"
            }else if hover != nil || (profile?.saved == true && (automatic || profile?.profileMode=="direct")){
                method=home ? "恢复自动策略，在 Base 内直连。":away ? "网关 MAC 和网段不变时，换 IP、睡醒和重启后保留。":"Base 内恢复自动，外部网络只对本次识别的网络生效。"
                until=home ? "离开 Base 后自动启用智能分流。":"确认换网后恢复自动，也可主动选择其他模式。"
            }else{
                method="直连偏好待确认，正在核对身份和配置。"
                until="直连偏好待确认，暂无法判断换网后是否保留。"
            }
        case .split,.auto:
            if home {
                domestic=local
                foreign=local
            }else if away || reading.lanConflict {
                domestic="分流规则内的国内网址走本地网关"
                foreign="非国内网址经 Base Network 出口"
            }else{
                domestic="Base 内直连，离开后按签名 IPv4 清单分流。"
                foreign="Base 内直连，离开后经 Base Network 出口。"
            }
            method=home ? "恢复自动策略，留在 Base 时使用本地直连。":"自动识别位置，仅在外部网络启用智能分流。"
            until=home ? "离开 Base 后开始分流，手动选择可覆盖自动策略。":"回到 Base 后直连，或手动选择其他模式。"
        case nil:
            domestic="路径尚未确认。自动策略在外部网络使用签名 IPv4 清单。"
            foreign=reading.usingExit ? reading.exitSummary:"待确认实际网关或出口路径。"
            if reading.genericProfile?.pendingTakeover != nil {
                method="后台复核通过后自动管理当前出口，等待期间不更改出口。"
                until="等待期间可撤销授权，手动更换出口也会终止接管。"
            }else if offer != nil {
                method="确认接管后，在 Base 内直连，在外部按签名规则分流。"
                until="手动更改或取消出口后，Roamfin 将停止管理。"
            }else{
                method=guidance
                until="确认网络位置和实际路径后更新。"
            }
        }
        let lan:String
        let evidence=reading.lanEvidence
        if reading.lanConflict {lan="网关或网段冲突，不自动接管私网路由。"+reading.lanDetail}
        else if reading.genericProfile?.profileRole=="shared-exit" {lan="仅共享出口，不授予 Base 内网权限。"}
        else if evidence.contains(where:{$0.state == .disabled}) {lan="未接收子网路由，Tailscale 子网接收已关闭。"}
        else if !evidence.isEmpty && evidence.allSatisfy({$0.state == .verified}) {lan="已接收授权子网路由，服务可达性仍取决于权限与连接。"}
        else if evidence.contains(where:{$0.state != .unknown}) {lan=reading.lanDetail}
        else if home {lan="按 Base 本地权限访问。已授权的 Tailscale 连接独立保留。"}
        else {lan="保留独立授权的 Tailscale 连接，Base 内网路径未确认。"}
        return [Row("globe.asia.australia","国内公网",domestic),Row("globe.americas","国外公网",foreign),
                Row("server.rack","内网访问",lan),Row("arrow.triangle.2.circlepath","生效方式",method),
                Row("arrow.uturn.backward","退出条件",until)]
    }
    func request(_ card:NetMode) throws -> [String] {
        guard Self.cards.contains(card),let p=reading.genericProfile,p.saved,let revision=p.profileRevision else{throw Notice(guidance)}
        var args=["mode","--mode",card == .split ? "auto":card.rawValue,"--expected-revision",String(revision)]
        if let pending=p.pendingTakeover {
            guard card == .split else{throw Notice(guidance)}
            return args+["--cancel-takeover",pending]
        }
        guard p.workerFresh(),p.agentFresh(),(p.networkGeneration ?? 0)>0,reading.fresh() else{throw Notice(guidance)}
        if !reading.exit.isEmpty || reading.tailnet.exitState != .inactive {
            if p.ownedExit != true {
                guard card == .split,let offer else{throw Notice(guidance)}
                return args+["--takeover",offer]
            }
            guard reading.exit==p.profileExitId,reading.tailnet.exit?.ipv4==p.profileExitIPv4 else{throw Notice(guidance)}
        }
        if card == .direct {
            guard p.matchesNetwork(reading),reading.isOffice || reading.link=="外部网络" || reading.lanConflict else{throw Notice("等待两次物理网络采样确认后再选择直连。")}
            args += ["--gateway",reading.gateway,"--mac",reading.mac]
        }
        if reading.forPathCheck.runtime == .manual {args.append("--resume")}
        return args
    }
}
