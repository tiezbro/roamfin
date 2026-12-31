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

    init(_ r:Reading,profile:Profile,bound:Bool=true,now:Date=Date()) {
        let ready=r.stamp.map{ now.timeIntervalSince($0) >= 0 && now.timeIntervalSince($0) <= 90 } == true && r.device != "—"
        let attached=ready && bound && r.isOffice
        let active=ready && r.usingExit
        let usesBase=active && bound && r.exit == profile.exitID && r.tailnet.exit?.ipv4 == profile.exitIP
        let received=ready && bound && r.subnet.hasPrefix("utun") && r.subnet == r.tailnet.tunnel &&
            r.tailnet.devices.contains{$0.id==profile.exitID && $0.ipv4==profile.exitIP && $0.online} &&
            r.tailnet.routes.contains{$0.peerID==profile.exitID && $0.cidr==profile.officeCIDR && $0.interface==r.subnet}
        physical=ready ? .local:.unknown
        egress=active ? .tunnel : ready && r.internet==r.device ? .local:.unknown
        domestic=ready && r.branch==r.device ? .local : active && r.branch==r.internet ? .tunnel:.unknown
        subnet=attached && r.subnet==r.device ? .local : received ? .tunnel:.unknown
        base=usesBase ? .tunnel : attached ? .local : received ? .tunnel:.unknown
        viaBase=usesBase || (attached && egress == .local)
        links=[
            Edge(.mac,.link,physical),
            Edge(.link,.base,base),
            Edge(viaBase ? .base:.link,.internet,egress),
            Edge(.base,.lan,subnet),
            Edge(domestic == .tunnel && usesBase ? .base:.link,.china,domestic)
        ]
    }
}
