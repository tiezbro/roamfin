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
    var shown:NetMode? {hover ?? actual}
    var automatic:Bool {["auto","split"].contains(reading.genericProfile?.profileMode)}
    var policy:String {
        guard let p=reading.genericProfile,p.saved else{return "尚未绑定"}
        if reading.runtime == .manual {return "Tailscale 手动管理"}
        if automatic {return "自动"}
        if p.profileMode == "full" {return "手动 · 持续生效"}
        return p.networkPolicy == true ? "手动 · 仅此网络":"手动 · 沿用原偏好"
    }
    var heading:String {
        if let hover {return "模式预览 · "+hover.title}
        if let actual {return "当前生效 · "+actual.title}
        return reading.runtime.rawValue
    }
    var guidance:String {
        guard let p=reading.genericProfile,p.saved else{return "请先绑定 Base Network 并授权后台。旧版站点服务不支持这套策略。"}
        if p.workerFresh() && p.networkGeneration==nil {return "当前后台版本不支持新策略，请在网络诊断中核对升级授权。"}
        if !p.workerFresh() || !p.agentFresh() {return "尚未确认后台授权或运行状态，请在网络诊断中核对。"}
        if reading.runtime == .manual {
            return reading.exit.isEmpty ? "已保留手动设置。选择模式并确认后可恢复自动管理。":"请先在 Tailscale 取消手动出口，再选择模式恢复管理。"
        }
        if reading.runtime == .degraded && p.runtimeState=="route-partial" {return "分流规则未全部生效，正在重试。"+p.coverageDetail}
        if reading.runtime == .degraded {return "出口或路径异常，正在重试。不会因故障自动释放出口。"}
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
            if hover == nil && !automatic && reading.genericProfile?.networkPolicy != true {
                method="沿用旧版直连偏好，不随换网自动取消。"
                until="重新选择模式后使用新策略。"
            }else{
                method=home ? "恢复自动策略，在 Base 内直连。":away ? "仅对此网络生效，续租、睡醒和重启后保留。":"Base 内恢复自动，外部网络只对本次识别的网络生效。"
                until=home ? "离开 Base 后自动启用智能分流。":"确认换网后恢复自动，也可主动选择其他模式。"
            }
        case .split,.auto:
            domestic=home ? local:away ? "签名清单内的国内 IPv4 经当地网关，不按域名分流。":"Base 内直连，外部网络按签名 IPv4 清单分流。"
            foreign=home ? local:"在外部网络，其余公网经授权的 Base 出口。"
            method=home ? "恢复自动策略，留在 Base 时使用本地直连。":"自动识别位置，仅在外部网络启用智能分流。"
            until=home ? "离开 Base 后开始分流，手动选择可覆盖自动策略。":"回到 Base 后直连，或手动选择其他模式。"
        case nil:
            domestic="路径尚未确认。自动策略在外部网络使用签名 IPv4 清单。"
            foreign=reading.usingExit ? reading.exitSummary:"待确认实际网关或出口路径。"
            method=guidance
            until="确认网络位置和实际路径后更新。"
        }
        let lan:String
        if reading.lanConflict {lan="网关或网段重叠，冲突内网受限。不会自动接管私网路由。"}
        else if reading.genericProfile?.profileRole=="shared-exit" {lan="仅共享出口，不授予 Base 内网权限。"}
        else if reading.hasRemoteLAN {lan="已接收授权子网路由，服务可达性仍取决于权限与连接。"}
        else if home {lan="按 Base 本地权限访问。已授权的 Tailscale 连接独立保留。"}
        else {lan="保留独立授权的 Tailscale 连接，Base 内网路径未确认。"}
        return [Row("globe.asia.australia","国内公网",domestic),Row("globe.americas","国外公网",foreign),
                Row("server.rack","内网访问",lan),Row("arrow.triangle.2.circlepath","生效方式",method),
                Row("arrow.uturn.backward","退出条件",until)]
    }
    func request(_ card:NetMode) throws -> [String] {
        guard Self.cards.contains(card),let p=reading.genericProfile,p.saved,let revision=p.profileRevision,
              p.workerFresh(),p.agentFresh(),(p.networkGeneration ?? 0)>0 else{throw Notice(guidance)}
        if reading.runtime == .manual && (!reading.exit.isEmpty || reading.tailnet.exitState != .inactive) {throw Notice(guidance)}
        var args=["mode","--mode",card == .split ? "auto":card.rawValue,"--expected-revision",String(revision)]
        if card == .direct {
            guard p.matchesNetwork(reading),reading.isOffice || reading.link=="外部网络" else{throw Notice("等待两次物理网络采样确认后再选择直连。")}
            args += ["--gateway",reading.gateway,"--mac",reading.mac]
        }
        if reading.runtime == .manual {args.append("--resume")}
        return args
    }
}
