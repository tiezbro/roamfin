import Foundation
@main struct TopologyTests {
    static func main() throws {
        let profile=Profile()
        var r=Reading()
        func map()->RouteMap { RouteMap(r,profile:profile) }
        precondition(map().links.allSatisfy{$0.kind == .unknown})
        r.stamp=Date(); r.device="en0"; r.internet="en0"; r.subnet="en0"
        r.branch="en0"; r.link="Base Network";r.online=true
        precondition(map().base == .local && map().subnet == .local && map().egress == .local)
        precondition(RouteMap(r,profile:profile,bound:false).base == .unknown)
        precondition(RouteMap(r,profile:profile,now:Date().addingTimeInterval(91)).links.allSatisfy{$0.kind == .unknown})
        r.link="外部网络"
        precondition(map().subnet == .unknown && map().base == .unknown)
        r.exit=profile.exitID
        func ts(online:Bool,accept:Bool,other:Bool=false)throws->Tailnet{
            let id=other ? "different-node":profile.exitID
            let root:[String:Any]=["BackendState":"Running","Self":["ID":"me","Online":true],
                "ExitNodeStatus":["ID":id,"Online":online],
                "Peer":["g":["ID":id,"HostName":"sample","Online":online,"TailscaleIPs":[profile.exitIP],"PrimaryRoutes":[profile.officeCIDR]]]]
            return Tailnet.parse(try JSONSerialization.data(withJSONObject:root),routes:"192.168.50/24 link#8 UCS utun7",acceptRoutes:accept,via:"utun7")
        }
        r.tailnet=try ts(online:true,accept:true)
        precondition(map().egress != .tunnel && r.headline=="正在切换出口")
        r.internet="utun6"; r.managed=4302
        precondition(map().egress == .unknown && r.headline != "智能分流")
        r.internet="utun7"; r.subnet="utun7"
        precondition(map().egress == .tunnel && map().subnet == .tunnel && map().base == .tunnel)
        precondition(map().domestic == .local && r.headline=="智能分流")
        r.gateway=profile.officeGateway; r.mac=profile.officeMAC
        let now=Int64(Date().timeIntervalSince1970)
        var evidence:[String:Any]=["protocol":1,"profileStatus":"profile-saved","profileRole":"team-member",
            "profileMode":"split","profileExitId":profile.exitID,"profileExitIPv4":profile.exitIP,
            "profileLocation":"away","profileObservedGateway":r.gateway,"profileObservedMac":r.mac,
            "workerObservedAt":now,"agentObservedAt":now,"agentState":"split lease published",
            "ruleSample":"1.1.1.0","ruleExpires":now+3600,"ruleRevision":7,"ruleCount":1]
        func generic() throws -> GenericProfileStatus {
            try JSONDecoder().decode(GenericProfileStatus.self,from:JSONSerialization.data(withJSONObject:evidence))
        }
        r.genericProfile=try generic()
        precondition(!r.split,"legacy route count must not activate generic split")
        evidence["runtimeState"]="route-active"
        r.genericProfile=try generic();r.managed=0
        precondition(r.split,"fresh generic worker and sample route establish split display")
        r.branch="—";precondition(!r.split && map().domestic == .unknown)
        r.branch="en0";r.genericProfile=nil;r.managed=4302
        r.tailnet=try ts(online:true,accept:false)
        precondition(map().subnet == .unknown)
        r.exit="different-node";r.tailnet=try ts(online:true,accept:true,other:true)
        precondition(map().base == .unknown && map().subnet == .unknown && map().egress == .tunnel)
        r.exit=profile.exitID;r.tailnet=try ts(online:false,accept:true)
        precondition(map().egress == .unknown && map().base == .unknown && map().subnet == .unknown)
        precondition(r.headline=="出口节点离线" && !r.good)
        r.tailnet=Tailnet(state:.stopped); r.exit="";r.internet="en0";r.managed=0
        precondition(map().base == .unknown && map().egress == .local)
        print("PASS  live route map: initial, local, conflicting LAN, pending, other VPN, split, no subnet, other exit, offline, direct")
    }
}
