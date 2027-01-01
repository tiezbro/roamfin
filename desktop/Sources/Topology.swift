import Foundation

// Route evidence only. A matching route does not imply that an application is healthy.
struct RouteMap {
    enum Point: Int, CaseIterable { case mac, link, china, base, internet, lan }
    enum PathKind { case local, tunnel, unknown }
    struct Edge {
        let from:Point, to:Point, kind:PathKind
        init(_ from:Point,_ to:Point,_ kind:PathKind){self.from=from; self.to=to; self.kind=kind}
    }
    let physical, domestic, base, egress, subnet:PathKind
    let viaBase:Bool
    let links:[Edge]

    func path(to point:Point)->[Point] {
        var result=[point]
        while let edge=links.first(where:{$0.to==result.first && $0.kind != .unknown}) {
            result.insert(edge.from,at:0)
        }
        return result
    }
    init(_ r:Reading,profile:Profile,bound:Bool=true,now:Date=Date(),samples:[Point:PathSample]=[:]) {
        let ready=r.fresh(at:now) && r.device != "—"
        let attached=ready && bound && r.isOffice
        let generic=r.genericProfile?.saved == true
        let active=ready && r.usingExit && (!generic || r.defaultGateway != r.gateway)
        let usesBase=active && bound && r.exit == profile.exitID && r.tailnet.exit?.ipv4 == profile.exitIP &&
            (!generic || (r.genericProfile?.matchesNetwork(r,now:now)==true && r.tailnet.exit?.id==r.exit &&
                r.tailnet.exit?.exitCapable==true && r.tailnet.exit?.expired==false))
        let received:Bool
        if generic {
            // A prefix can be received without a known router. Never use it
            // to override contradictory evidence for a registered router.
            received=ready && bound && (r.genericProfile?.trustedRouter==nil ? !r.receivedLAN.isEmpty:r.hasRemoteLAN)
        }else{
            received=ready && bound && r.subnet.hasPrefix("utun") && r.subnet == r.tailnet.tunnel &&
                r.tailnet.devices.contains{$0.id==profile.exitID && $0.ipv4==profile.exitIP && $0.online} &&
                r.tailnet.routes.contains{$0.peerID==profile.exitID && $0.cidr==profile.officeCIDR && $0.interface==r.subnet}
        }
        physical=ready ? .local:.unknown
        func pathKind(_ point:Point,_ fallback:PathKind)->PathKind {
            guard ready,!r.publicPathConflict else{return .unknown}
            guard let sample=samples[point] else{return fallback}
            guard sample.skippedReason==nil else{return .unknown}
            if sample.interface==r.device {return .local}
            return active && sample.interface==r.internet ? .tunnel:.unknown
        }
        let localDefault=r.internet==r.device && (!generic || (r.defaultGateway==r.gateway && r.tailnet.exitState == .inactive))
        egress=pathKind(.internet,active ? .tunnel : localDefault ? .local:.unknown)
        let localBranch=r.branch==r.device && (!generic || r.split)
        let tunnelBranch=active && r.branch==r.internet && (!generic || r.branchGateway != r.gateway)
        domestic=pathKind(.china,r.actualMode == .direct || localBranch ? .local : tunnelBranch ? .tunnel:.unknown)
        let routerUnconfirmed=samples[.base]?.skippedReason != nil || samples[.lan]?.skippedReason != nil
        let localRouter=attached && r.subnet==r.device && !routerUnconfirmed
        subnet=localRouter ? .local : received && !routerUnconfirmed ? .tunnel:.unknown
        base=localRouter ? .local : usesBase || (received && !routerUnconfirmed) ? .tunnel : attached && !generic ? .local:.unknown
        viaBase=(usesBase && base == .tunnel && egress == .tunnel) || (attached && egress == .local)
        links=[
            Edge(.mac,.link,physical),
            Edge(.link,.base,base),
            Edge(viaBase ? .base:.link,.internet,egress),
            Edge(.base,.lan,subnet),
            Edge((domestic == .tunnel && usesBase && base == .tunnel) || (domestic == .local && attached) ? .base:.link,.china,domestic)
        ]
    }
}
