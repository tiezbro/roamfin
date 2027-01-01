import Foundation
@main struct TopologyTests {
    static func main() async throws {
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
                "Peer":["g":["ID":id,"ExitNodeOption":true,"AllowedIPs":["0.0.0.0/0","::/0"],"HostName":"sample","Online":online,"TailscaleIPs":[profile.exitIP],"PrimaryRoutes":[profile.officeCIDR]]]]
            return Tailnet.parse(try JSONSerialization.data(withJSONObject:root),routes:"192.168.50/24 link#8 UCS utun7",acceptRoutes:accept,via:"utun7")
        }
        r.tailnet=try ts(online:true,accept:true)
        precondition(map().egress != .tunnel && r.headline=="正在切换出口")
        r.internet="utun6"; r.managed=4302
        precondition(map().egress == .unknown && r.headline != "智能分流")
        r.internet="utun7"; r.subnet="utun7"
        precondition(map().egress == .tunnel && map().subnet == .tunnel && map().base == .tunnel)
        precondition(map().domestic == .local && r.headline=="智能分流")
        r.physicalPrefix="192.168.77.0/24";r.here="192.168.77.2";r.gateway="192.168.77.1";r.branchGateway=r.gateway; r.mac=profile.officeMAC
        let now=Int64(Date().timeIntervalSince1970)
        var evidence:[String:Any]=["protocol":1,"profileStatus":"profile-saved","profileRole":"team-member",
            "routeCoverage":["managed":1,"covered":1,"conflicts":0],"directPrefixes":["1.1.1.0/26"],"rulesApplied":true,"ownedExit":true,"networkGeneration":1,"profileRevision":4,
            "observedPrefix":r.physicalPrefix,"observedInterface":"en0","observedSource":r.here,"networkPolicy":true,
            "profileLan":[profile.officeCIDR],"trustedRouter":profile.officeGateway,"routerLan":profile.officeCIDR,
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
        precondition(map().path(to:.china)==[.mac,.link,.china] && map().path(to:.internet)==[.mac,.link,.base,.internet])
        let plan=ProbePlan(r,epoch:2)!
        precondition(plan.targets.count==3 && plan.target(.base)==plan.target(.lan) && plan.router==profile.officeGateway)
        precondition(plan.router != profile.exitIP && plan.routerInterface=="utun7")
        precondition(map().path(to:.lan)==[.mac,.link,.base,.lan])
        let fake=FakeProbe()
        let probe=PathProbe(run:{fake.run($0,$1,$2)})
        let scheduler=ProbeScheduler()
        async let first=scheduler.collect(plan,using:probe)
        async let second=scheduler.collect(plan,using:probe)
        let values=await first+second
        precondition(values.count==3 && fake.peak==2 && fake.pings==1)
        for point in [RouteMap.Point.base,.lan,.china,.internet] {
            let sample=values.first{$0.target==plan.target(point)}!
            precondition(sample.fresh(plan,at:sample.at) && !sample.fresh(plan,at:sample.at.addingTimeInterval(20)))
            precondition(!sample.fresh(ProbePlan(r,epoch:3),at:sample.at))
            precondition(sample.label.contains(point == .lan || point == .base ? "RTT":"HTTP"))
        }
        fake.failure=true
        precondition(probe.sample(plan,.google)?.label=="探测失败")
        fake.failure=false;fake.drift=true
        precondition(probe.sample(plan,.baidu)==nil)
        fake.failure=false;fake.drift=false
        let start=fake.requests
        fake.address="1.1.1.80"
        precondition(probe.sample(plan,.baidu)==nil && fake.requests==start,"excluded address went direct")
        fake.viaTunnel=true
        precondition(probe.sample(plan,.baidu)?.interface=="utun7")
        fake.address="1.1.1.8"
        precondition(probe.sample(plan,.google)==nil && fake.requests==start+1,"signed direct IP leaked into tunnel")
        let splitEvidence=evidence
        evidence.merge(["profileMode":"full","agentState":"full-exit","runtimeState":"mode-does-not-authorize-split",
                        "routesCleared":true,"rulesApplied":false,"routeCoverage":NSNull()]){_,new in new}
        r.genericProfile=try generic();r.internet6="utun7";r.public6="utun7"
        precondition(ProbePlan(r,epoch:2)==nil,"observed direct exception allowed full")
        r.branch="utun7";r.branchGateway=""
        let full=ProbePlan(r,epoch:2)!
        fake.viaTunnel=false
        for target in [ProbePlan.Target.baidu,.google] {
            precondition(probe.sample(full,target)==nil && fake.requests==start+1,"full sent via physical gateway")
        }
        fake.viaTunnel=true;fake.v6="en0"
        precondition(probe.sample(full,.baidu)==nil && fake.requests==start+1)
        fake.v6="utun7"
        precondition(probe.sample(full,.google)?.interface=="utun7" && fake.requests==start+2)
        fake.viaTunnel=false
        evidence=splitEvidence;r.genericProfile=try generic();r.branch="en0";r.branchGateway=r.gateway
        let router=plan.target(.lan)!
        let baseline=fake.pings
        for shadow in ["192.168.50.0/25","192.168.50.2/32","192.168.50.0/24"] {
            fake.shadow=shadow
            r.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:fake.table,acceptRoutes:true,via:"utun7")
            precondition(!r.hasRemoteLAN && ProbePlan(r,epoch:2)?.target(.lan)==nil)
            precondition(probe.sample(plan,router)==nil && fake.pings==baseline,"ambiguous publisher")
        }
        fake.shadow=nil
        fake.table+="\n192.168.50.2 link#8 UH utun7"
        precondition(probe.sample(plan,router)==nil && fake.pings==baseline,"kernel override")
        fake.table="192.168.50/24 link#8 UCS utun7"
        fake.shadow="192.168.50.128/25"
        precondition(probe.sample(plan,router) != nil && fake.pings==baseline+1,"unrelated publisher blocked authorized LAN")
        fake.shadow=nil;fake.changePublisher=true
        precondition(probe.sample(plan,router)==nil && fake.pings==baseline+2,"stale RTT after publisher change")
        fake.changePublisher=false;fake.shadow=nil
        // Direct public traffic does not revoke a separately authorized LAN.
        var direct=r
        evidence.merge(["profileMode":"direct","agentState":"wait","runtimeState":"profile-or-lease-unavailable",
                        "routesCleared":true,"ownedExit":false,"rulesApplied":false,"routeCoverage":NSNull()]){_,new in new}
        fake.direct=true
        direct.internet="en0";direct.defaultGateway=r.gateway;direct.exit=""
        direct.genericProfile=try generic()
        direct.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:fake.table,acceptRoutes:true,via:"utun7")
        let directPlan=ProbePlan(direct,epoch:2)!
        precondition(direct.hasRemoteLAN && probe.sample(directPlan,router)?.interface=="utun7")
        precondition(probe.sample(directPlan,.google)?.interface=="en0")
        let remoteEvidence=evidence
        evidence.merge(["profileLocation":"base","trustedRouter":r.gateway,"routerLan":r.physicalPrefix,
                        "profileLan":[r.physicalPrefix],"trustedSampleCount":1]){_,new in new}
        var home=direct
        home.subnet=home.device;home.genericProfile=try generic()
        let localPlan=ProbePlan(home,epoch:2)!,localRouter=localPlan.target(.base)!
        precondition(localRouter == .router(r.gateway) && probe.sample(localPlan,localRouter)?.milliseconds==1.2)
        let sentLocal=fake.pings,neighbor=fake.neighbor
        fake.neighbor+="\ngateway: 192.168.77.9"
        precondition(probe.sample(localPlan,localRouter,includeSkipped:true)?.skippedReason != nil)
        fake.neighbor=neighbor;fake.extraARP="\n? (192.168.77.1) at 2:0:0:0:50:2 on en0"
        precondition(probe.sample(localPlan,localRouter)==nil)
        fake.extraARP="";fake.mask="0xffffff80"
        precondition(probe.sample(localPlan,localRouter)==nil && fake.pings==sentLocal)
        home.physicalPrefix="192.168.77.0/25"
        precondition(ProbePlan(home,epoch:2)==nil)
        fake.mask="0xffffff00";fake.reroute=true
        precondition(probe.sample(localPlan,localRouter,includeSkipped:true)?.skippedReason=="路径复核未通过" && fake.pings==sentLocal+1)
        fake.reroute=false;fake.neighbor=neighbor;evidence=remoteEvidence
        fake.viaTunnel=true
        let sent=fake.requests
        precondition(probe.sample(directPlan,.google)==nil && fake.requests==sent)
        fake.direct=false;fake.viaTunnel=false
        // A pre-existing authorized selection may be observed without claiming
        // ownership, split coverage, full-exit verification or a router address.
        var manual=r
        manual.branch="utun7";manual.branchGateway="";manual.subnet="—"
        manual.tailnet=try ts(online:true,accept:true)
        evidence.merge(["profileMode":"auto","agentState":"respect-manual","profileRole":"administrator","deviceId":"me",
                        "trustedRouter":NSNull(),"routerLan":NSNull(),"trustedSampleCount":0]){_,new in new}
        manual.genericProfile=try generic()
        precondition(manual.actualMode==nil)
        guard let observed=ProbePlan(manual,epoch:2) else {
            preconditionFailure("manual authorized tunnel cannot be measured")
        }
        precondition(observed.targets == [.baidu,.google] && observed.target(.lan)==nil)
        precondition(observed.mode==nil && ProbePlan.reason(for:.base,in:manual)=="未登记路由器")
        let heldMap=RouteMap(manual,profile:profile)
        precondition(heldMap.path(to:.china)==[.mac,.link,.base,.china] && heldMap.path(to:.internet)==[.mac,.link,.base,.internet])
        precondition(heldMap.subnet == .tunnel && !manual.hasRemoteLAN,"received prefix must not require or invent a router")
        precondition(manual.receivedLAN==[profile.officeCIDR])
        for shadow in [profile.officeCIDR,"192.168.50.128/25"] {
            fake.shadow=shadow
            manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:fake.table,acceptRoutes:true,via:"utun7")
            precondition(manual.receivedLAN.isEmpty,"ambiguous or partial prefix published")
        }
        fake.shadow=nil
        for table in ["","192.168.50/24 link#8 UCS utun6",fake.table+"\n192.168.50.45 link#8 UH en0"] {
            manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:table,acceptRoutes:true,via:"utun7")
            precondition(manual.receivedLAN.isEmpty,"missing, wrong or shadowed prefix")
        }
        manual.tailnet=try ts(online:true,accept:false)
        precondition(manual.receivedLAN.isEmpty)
        manual.tailnet=try ts(online:true,accept:true)
        let manualEvidence=evidence
        for (key,value) in [("profileExitId","other"),("profileExitIPv4","100.101.102.4"),
                            ("deviceId","other"),("observedSource","192.168.77.3"),("agentState","wait"),
                            ("runtimeState","route-active"),("profileLocation","waiting")] {
            evidence[key]=value;manual.genericProfile=try generic()
            precondition(ProbePlan(manual,epoch:2)==nil,"unverified manual exit")
            evidence=manualEvidence
        }
        evidence["routesCleared"]=false;manual.genericProfile=try generic()
        precondition(ProbePlan(manual,epoch:2)==nil)
        evidence=manualEvidence;manual.genericProfile=try generic()
        manual.tailnet=try ts(online:true,accept:true,other:true);manual.exit="different-node"
        precondition(ProbePlan(manual,epoch:2)==nil && ProbePlan.reason(for:.internet,in:manual)=="出口未授权")
        manual.tailnet=try ts(online:true,accept:true);manual.exit=profile.exitID
        let previous=fake.requests
        let passive=PathProbe(run:{fake.run($0,$1,$2)},onMismatch:{_ in preconditionFailure("manual route changed policy")})
        precondition(passive.sample(observed,.baidu)==nil && fake.requests==previous)
        fake.viaTunnel=true
        fake.shadow="1.1.1.0/24"
        precondition(probe.sample(observed,.baidu)==nil && fake.requests==previous)
        fake.shadow=nil;fake.address="192.168.77.1"
        let skipped=await scheduler.collect(observed,using:probe,includeSkipped:true)
        precondition(skipped.count==2 && skipped.allSatisfy{!$0.failed && $0.label=="公网解析未确认"} && fake.requests==previous)
        let skippedBaidu=skipped.first{$0.target == .baidu}!
        precondition(RouteMap(manual,profile:profile,samples:[.china:skippedBaidu]).domestic == .unknown)
        fake.address="1.1.1.8"
        for target in observed.targets {
            let value=probe.sample(observed,target)
            precondition(value?.interface=="utun7" && value?.milliseconds==43)
        }
        precondition(fake.requests==previous+2 && manual.actualMode==nil)
        fake.badCertificate=true
        precondition(probe.sample(observed,.google)?.failed==true)
        fake.badCertificate=false;fake.driftGateway=true
        precondition(probe.sample(observed,.google)==nil,"tunnel gateway changed mid-flight")
        fake.driftGateway=false;fake.targetGateway=""
        fake.changeExit=true
        precondition(probe.sample(observed,.google)==nil,"exit released mid-flight")
        fake.changeExit=false;fake.direct=false
        evidence["trustedRouter"]=profile.officeGateway;evidence["routerLan"]=profile.officeCIDR
        evidence["trustedSampleCount"]=1;manual.genericProfile=try generic();manual.subnet="utun7"
        manual.subnet="en0"
        precondition(RouteMap(manual,profile:profile).subnet == .unknown && ProbePlan(manual,epoch:2)?.target(.lan)==nil)
        manual.subnet="utun7"
        let withRouter=ProbePlan(manual,epoch:2)!
        precondition(withRouter.target(.base)==router && withRouter.target(.lan)==router)
        precondition(probe.sample(withRouter,router)?.milliseconds==3.2)
        fake.viaTunnel=false
        evidence=splitEvidence
        r.tailnet=try ts(online:true,accept:true)
        precondition(!ProbePlan.publicHost("100.101.102.1") && !ProbePlan.publicHost("192.168.50.1") && !ProbePlan.publicHost("198.18.0.3"))
        for (key,value) in [("profileLocation","conflict"),("trustedRouter",profile.exitIP),("profileRole","shared-exit"),("trustedRouter","192.168.51.2")] {
            let old=evidence[key]
            evidence[key]=value;r.genericProfile=try generic()
            precondition(ProbePlan(r,epoch:2)?.target(.lan)==nil)
            evidence[key]=old
        }
        r.genericProfile=try generic()
        r.tailnet=try ts(online:true,accept:false)
        precondition(ProbePlan(r,epoch:2)?.target(.base)==nil)
        r.tailnet=try ts(online:true,accept:true)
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
        print("PASS  offline topology, mode-specific HTTP paths, LAN longest-prefix conflicts, refresh and independent direct LAN")
    }
}

private final class FakeProbe:@unchecked Sendable {
    let lock=NSLock()
    var active=0,peak=0,pings=0
    var drift=false,failure=false,viaTunnel=false,changePublisher=false
    var requests=0,direct=false
    var badCertificate=false,driftGateway=false,changeExit=false,targetGateway=""
    var address="1.1.1.8",v6="utun7"
    var table="192.168.50/24 link#8 UCS utun7"
    var shadow:String?
    var neighbor="interface: en0\nflags: <UP,HOST,LLINFO>"
    var mask="0xffffff00",extraARP="",reroute=false

    var json:String {
        let other=shadow.map{#","other":{"ID":"other","Online":true,"TailscaleIPs":["100.101.102.9"],"PrimaryRoutes":["\#($0)"]}"#} ?? ""
        let selected=direct ? "":#""ExitNodeStatus":{"ID":"nExampleGateway","Online":true},"#
        return #"{"BackendState":"Running","Self":{"ID":"me","Online":true},\#(selected)"Peer":{"g":{"ID":"nExampleGateway","Online":true,"ExitNodeOption":true,"AllowedIPs":["0.0.0.0/0","::/0"],"TailscaleIPs":["100.101.102.1"],"PrimaryRoutes":["192.168.50.0/24"]}\#(other)}}"#
    }
    func run(_ file:String,_ args:[String],_ timeout:Double)->(Int32,String)? {
        precondition(timeout<=6)
        switch file {
        case Local.ts:
            if args.first=="get" {return (0,#"{"accept-routes":true}"#)}
            return (0,json)
        case "/usr/sbin/netstat":return (0,"default 192.168.77.1 UGSc en0\n"+table)
        case "/usr/bin/dscacheutil":return (0,"ip_address: "+address)
        case "/usr/sbin/arp":return (0,"? (192.168.77.1) at 2:0:0:0:50:1 on en0"+extraARP)
        case "/sbin/ifconfig":return (0,"inet 192.168.77.2 netmask "+mask)
        case "/usr/sbin/ipconfig":return (0,"192.168.77.2")
        case "/sbin/route":
            if args.last=="192.168.77.1" {return (0,neighbor)}
            if direct && args.last=="default" {return (0,"interface: en0\ngateway: 192.168.77.1")}
            if args.contains("-inet6") {return (0,"interface: "+v6)}
            if args.last==address && !viaTunnel {return (0,drift && failure ? "interface: en9":"interface: en0\ngateway: 192.168.77.1")}
            if args.last==address {return (0,"interface: utun7"+targetGateway)}
            return (0,"interface: utun7")
        case "/usr/bin/curl","/sbin/ping":
            lock.lock();active+=1;peak=max(peak,active)
            if file=="/sbin/ping" {pings+=1}else{requests+=1}
            lock.unlock()
            Thread.sleep(forTimeInterval:0.04)
            lock.lock();active-=1;lock.unlock()
            if file=="/sbin/ping" {
                if args.last=="192.168.77.1" {
                    precondition(args.contains("en0") && args.contains("-b"))
                    if reroute {neighbor+="\ngateway: 192.168.77.9"}
                    return (0,"64 bytes from 192.168.77.1: icmp_seq=0 ttl=64 time=1.2 ms")
                }
                if changePublisher {shadow="192.168.50.2/32"}
                precondition(args.last=="192.168.50.2" && args.contains("-b") && args.contains("utun7"))
                return (0,"64 bytes from 192.168.50.2: icmp_seq=0 ttl=64 time=3.2 ms")
            }
            precondition(args.contains("--interface") && args.contains(viaTunnel ? "if!utun7":"if!en0"))
            precondition(args.contains("--resolve") && args.contains("--max-time"))
            precondition(args.first=="-q" && !args.contains("-k") && !args.contains("--insecure"))
            precondition(args.last=="https://www.google.com/generate_204" || args.last=="https://www.baidu.com/")
            if badCertificate {return (60,"204 "+address+" 0.043")}
            if driftGateway {targetGateway="\ngateway: 100.101.102.8"}
            if changeExit {direct=true}
            if drift {failure=true}
            return failure ? (28,"000  5.0"):(0,"204 "+address+" 0.043")
        default:preconditionFailure(file)
        }
    }
}
