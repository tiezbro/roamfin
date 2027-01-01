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
        let active=ready && r.usingExit
        let usesBase=active && bound && r.exit == profile.exitID && r.tailnet.exit?.ipv4 == profile.exitIP
        let received=r.genericProfile?.saved == true ? r.hasRemoteLAN : ready && bound && r.subnet.hasPrefix("utun") && r.subnet == r.tailnet.tunnel &&
            r.tailnet.devices.contains{$0.id==profile.exitID && $0.ipv4==profile.exitIP && $0.online} &&
            r.tailnet.routes.contains{$0.peerID==profile.exitID && $0.cidr==profile.officeCIDR && $0.interface==r.subnet}
        physical=ready ? .local:.unknown
        func pathKind(_ point:Point,_ fallback:PathKind)->PathKind {
            guard ready,let sample=samples[point] else{return fallback}
            if sample.interface==r.device {return .local}
            return active && sample.interface==r.internet ? .tunnel:.unknown
        }
        let generic=r.genericProfile?.saved == true
        egress=pathKind(.internet,active ? .tunnel : ready && r.internet==r.device && (!generic || r.defaultGateway==r.gateway) ? .local:.unknown)
        domestic=pathKind(.china,r.actualMode == .direct || (ready && r.branch==r.device && (!generic || r.split)) ? .local : active && r.branch==r.internet ? .tunnel:.unknown)
        subnet=attached && r.subnet==r.device ? .local : received ? .tunnel:.unknown
        base=attached && r.subnet==r.device ? .local : usesBase || received ? .tunnel : attached ? .local:.unknown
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
