import Foundation

// Route evidence only. A matching route does not imply that an application is healthy.
struct RouteMap {
    enum Point: Int, CaseIterable { case mac, link, china, base, internet, lan }
    enum PathKind:Equatable { case local, tunnel, unknown }
    struct Edge:Equatable {
        let from:Point, to:Point, kind:PathKind
        init(_ from:Point,_ to:Point,_ kind:PathKind){self.from=from; self.to=to; self.kind=kind}
    }
    let physical, domestic, base, egress, subnet:PathKind
    let viaBase,usesBase:Bool
    let receivedCIDRs:[String]
    let lanSummary:String?
    let lanFailure:String?
    let links:[Edge]

    func path(to point:Point)->[Point] {
        var result=[point]
        while let edge=links.first(where:{$0.to==result.first && $0.kind != .unknown}) {
            result.insert(edge.from,at:0)
        }
        return result
    }
    init(_ r:Reading,profile:Profile,bound:Bool=true,now:Date=Date()) {
        let ready=r.fresh(at:now) && r.device != "—"
        let attached=ready && bound && r.isOffice
        let generic=r.genericProfile?.saved == true || r.decision != nil
        let active=ready && r.usingExit(at:now) && (!generic || r.defaultGateway != r.gateway)
        usesBase=active && bound && r.exit == profile.exitID && r.tailnet.exit?.ipv4 == profile.exitIP &&
            (!generic || (r.genericProfile?.matchesNetwork(r,now:now)==true && r.tailnet.exit?.id==r.exit &&
                r.tailnet.exit?.exitCapable==true && r.tailnet.exit?.expired==false))
        let received:Bool
        if generic {
            let evidence=ready && bound ? r.lanEvidence:[]
            receivedCIDRs=evidence.compactMap{$0.state == .verified ? $0.cidr:nil}
            received = !receivedCIDRs.isEmpty
            let conflict=evidence.contains{$0.state == .conflict}
            let pending=evidence.contains{$0.state == .pendingConflict}
            let unavailable=evidence.contains{$0.state == .unavailable}
            lanFailure=received ? nil:conflict ? "子网路由冲突":pending ? "冲突待复核":unavailable ? "内网路由不可用":nil
            if r.lanConflict && evidence.contains(where:{$0.state == .overlap}) && evidence.contains(where:{$0.state == .unknown}) {
                lanSummary="部分网段冲突"
            }else if received && evidence.contains(where:{$0.state != .verified}) {
                lanSummary="部分接收 · "+(conflict ? "部分冲突":pending ? "冲突待复核":unavailable ? "部分不可用":"部分待确认")
            }else{lanSummary=nil}
        }else{
            lanFailure=nil;lanSummary=nil;receivedCIDRs=[]
            received=ready && bound && r.subnet.hasPrefix("utun") && r.subnet == r.tailnet.tunnel &&
                r.tailnet.devices.contains{$0.id==profile.exitID && $0.ipv4==profile.exitIP && $0.online} &&
                r.tailnet.routes.contains{$0.peerID==profile.exitID && $0.cidr==profile.officeCIDR && $0.interface==r.subnet}
        }
        physical=ready ? .local:.unknown
        // Missing observations dim an edge without moving it to a different
        // gateway. A remembered decision cannot establish a working path.
        let verified=r.decision==nil || r.genericProfile?.matchesNetwork(r,now:now)==true
        let intended=r.manualSelection ? nil:r.decision?.mode
        let localDefault=r.internet==r.device && (!generic || (r.defaultGateway==r.gateway && r.tailnet.exitState == .inactive))
        egress = !ready || !verified || r.routeFaults.contains(.foreign) ? .unknown :
            active && intended != .direct ? .tunnel : localDefault && (intended==nil || intended == .direct) ? .local:.unknown
        let liveMode=r.forPathCheck.actualMode
        let localBranch=r.branch==r.device && (!generic || liveMode == .split)
        let tunnelBranch=active && r.branch==r.internet && (!generic || r.branchGateway != r.gateway)
        domestic = !ready || !verified || r.routeFaults.contains(.domestic) ? .unknown :
            liveMode == .direct || localBranch ? .local : tunnelBranch && (intended==nil || intended == .full) ? .tunnel:.unknown
        let localRouter=attached && r.subnet==r.device
        subnet=localRouter ? .local : received ? .tunnel:.unknown
        base=localRouter ? .local : usesBase || received ? .tunnel : attached && !generic ? .local:.unknown
        viaBase=(usesBase && egress == .tunnel) || (attached && egress == .local)
        let home=r.decision?.home==true
        let keepInternet=egress == .unknown && (home || intended == .split || intended == .full ||
            r.conflicts.keys.contains{$0.branch == .foreign && $0.viaExit})
        let keepDomestic=domestic == .unknown && (home || intended == .full ||
            r.conflicts.keys.contains{$0.branch == .domestic && $0.viaExit})
        links=[
            Edge(.mac,.link,physical),
            Edge(.link,.base,base),
            Edge(viaBase || keepInternet ? .base:.link,.internet,egress),
            Edge(.base,.lan,subnet),
            Edge(keepDomestic || (domestic == .tunnel && usesBase) || (domestic == .local && attached) ? .base:.link,.china,domestic)
        ]
    }
    func status(_ point:Point,in r:Reading)->String {
        switch point {
        case .mac:return r.here=="—" ? "地址待确认":r.here
        case .link:return r.device=="—" ? "接口待确认":r.device
        case .lan:
            if r.lanConflict {return lanSummary ?? "地址冲突"}
            if r.genericProfile?.profileRole=="shared-exit" {return "仅共享出口"}
            if let lanSummary {return lanSummary}
            if let lanFailure {return lanFailure}
            if subnet == .tunnel {return "已接收子网路由"}
            if subnet == .local {return "Base 本地网络"}
            if r.genericProfile?.profileLan?.isEmpty == true {return "无内网授权"}
            if r.tailnet.acceptRoutes == false {return "未接收子网路由"}
            return r.genericProfile?.profileLan?.isEmpty == false ? "已授权 · 待确认":"内网未确认"
        case .base:
            return base == .local ? (usesBase ? "本地网关 · 授权出口":"本地网关"):base == .tunnel ? "经隧道":"路径待确认"
        case .china,.internet:
            if r.routeFaults.contains(point == .china ? .domestic:.foreign) {return "公网路径不符"}
            if r.tailnet.exitState == .unreachable {return "出口不可用"}
            if let p=r.genericProfile,p.saved,!r.exit.isEmpty,(r.exit != p.profileExitId || r.tailnet.exit?.ipv4 != p.profileExitIPv4) {return "出口未授权"}
            guard let edge=links.first(where:{$0.to==point}),edge.kind != .unknown else{return "路径待确认"}
            if edge.kind == .local {return point == .china && r.split ? "IPv4 本地直连":"本地直连"}
            return edge.from == .base ? "经 Base 出口":"经隧道"
        }
    }
}
