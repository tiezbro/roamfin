import Foundation
@main struct TopologyTests {
    @MainActor static func main() async throws {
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
        var evidence:[String:Any]=["protocol":1,"profileStatus":"profile-saved","profileRole":"team-member","deviceId":"me",
            "routeCoverage":["managed":1,"covered":1,"conflicts":0],"directPrefixes":["1.1.1.0/26"],"rulesApplied":true,"ownedExit":true,"networkGeneration":1,"profileRevision":4,
            "observedPrefix":r.physicalPrefix,"observedInterface":"en0","observedSource":r.here,"networkPolicy":true,
            "profileLan":[profile.officeCIDR],"trustedRouter":profile.officeGateway,"routerLan":profile.officeCIDR,
            "profileMode":"split","profileExitId":profile.exitID,"profileExitIPv4":profile.exitIP,
            "profileLocation":"away","profileObservedGateway":r.gateway,"profileObservedMac":r.mac,
            "workerObservedAt":now,"agentObservedAt":now,"agentState":"split lease published",
            "ruleSample":"1.1.1.0","ruleExpires":now+3600,"ruleRevision":7,"ruleCount":1,
            "ruleCacheKey":"file-7","ruleDigest":"signed","ruleIssued":now-60]
        func generic() throws -> GenericProfileStatus {
            try JSONDecoder().decode(GenericProfileStatus.self,from:JSONSerialization.data(withJSONObject:evidence))
        }
        r.genericProfile=try generic()
        precondition(!r.split,"legacy route count must not activate generic split")
        evidence["runtimeState"]="route-active"
        r.genericProfile=try generic();r.managed=0
        precondition(r.split,"fresh generic worker and sample route establish split display")
        precondition(map().path(to:.china)==[.mac,.link,.china] && map().path(to:.internet)==[.mac,.link,.base,.internet])
        var missingHop=r
        missingHop.branchGateway=""
        precondition(missingHop.runtime == .waiting && ProbePlan(missingHop,epoch:2)==nil)
        let plan=ProbePlan(r,epoch:2)!
        precondition(plan.targets.count==3 && plan.target(.base)==plan.target(.lan) && plan.router==profile.officeGateway)
        var requests=LatencyRequest()
        precondition(!requests.claim(nil),"unverified health started a measurement")
        precondition(requests.claim(plan),"first verified mode did not measure")
        for _ in 0..<30 {
            precondition(!requests.claim(plan) && !requests.claim(nil),"routine health rearmed measurement")
        }
        requests.request()
        precondition(!requests.claim(nil) && requests.claim(plan) && !requests.claim(plan),"manual refresh must measure exactly once")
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
            precondition(sample.matchesDisplay(plan,at:sample.at) && sample.matchesDisplay(plan,at:sample.at.addingTimeInterval(120)),"last measurement expired on the same path")
            precondition(sample.matchesDisplay(ProbePlan(r,epoch:3),at:sample.at),"same path wake lost historic measurement")
            precondition(!sample.matchesDisplay(nil,at:sample.at) && !sample.matchesDisplay(plan,at:sample.at.addingTimeInterval(-1)))
            precondition(sample.label == (sample.target.isRouter ? "3 ms":"43 ms"),"latency label")
        }
        let original=evidence
        let measured=values.first{$0.target == .google}!
        // A temporary loss of route authority preserves a clearly marked
        // historical value, never current evidence. A different network excludes it.
        let history=PathSample(plan:plan,target:.google,ip:"8.8.8.8",interface:plan.tunnel,at:measured.at,milliseconds:43)
        var gap=r
        evidence["workerObservedAt"]=now-50
        gap.genericProfile=try generic()
        evidence=original
        precondition(ProbePlan(gap,epoch:2)==nil)
        precondition(map().historicalSample(for:.internet,from:[history],in:gap,now:history.at)?.label=="43 ms")
        precondition(history.historicalMatch(.internet,in:gap,at:history.at))
        gap.mac="02:00:00:00:00:01"
        precondition(!history.historicalMatch(.internet,in:gap,at:history.at))
        gap=r;gap.physicalPrefix="192.168.78.0/24"
        precondition(!history.historicalMatch(.internet,in:gap,at:history.at))

        for i in 1...5 {
            evidence["ruleRevision"]=7+i
            evidence["ruleExpires"]=now+3600+Int64(i)
            r.genericProfile=try generic()
            precondition(measured.matchesDisplay(ProbePlan(r,epoch:2),at:measured.at.addingTimeInterval(17)),"renewal erased latency")
        }
        evidence["directPrefixes"]=["1.1.1.0/24"]
        r.genericProfile=try generic()
        precondition(!measured.matchesDisplay(ProbePlan(r,epoch:2),at:measured.at))
        evidence=original;r.genericProfile=try generic()
        let skippedPath=PathSample(plan:plan,target:.google,ip:"",interface:"",at:Date(),milliseconds:nil,skippedReason:"未测量")
        let unmeasured=map()
        precondition(skippedPath.milliseconds==nil && unmeasured.path(to:.internet)==[.mac,.link,.base,.internet] && unmeasured.subnet == .tunnel,"measurement erased a verified path")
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
        // DNS names are not routing policy. Exercise sample -> fault -> topology presentation.
        let crossed=FakeProbe()
        let crossProbe=PathProbe(run:{crossed.run($0,$1,$2)})
        let directGoogle=crossProbe.sample(plan,.google)!
        precondition(map().sample(for:.internet,from:[directGoogle],plan:plan,now:Date())==nil)
        crossed.viaTunnel=true
        var wrong=r
        wrong.recordRoutes([crossProbe.sample(plan,.google,includeSkipped:true)!])
        precondition(wrong.routeFaults==[.domestic] && RouteMap(wrong,profile:profile).egress == .tunnel)
        crossed.address="1.1.1.80"
        let tunnelBaidu=crossProbe.sample(plan,.baidu)!
        precondition(map().sample(for:.china,from:[tunnelBaidu],plan:plan,now:Date())==nil)
        crossed.viaTunnel=false
        wrong=r
        wrong.recordRoutes([crossProbe.sample(plan,.baidu,includeSkipped:true)!])
        wrong.recordRoutes([directGoogle])
        precondition(wrong.routeFaults==[.foreign] && RouteMap(wrong,profile:profile).domestic == .local)
        await checkManualLatency(r)
        try await checkHealthRecovery(r,signed:evidence)
        let synthetic=FakeProbe()
        synthetic.address="198.19.0.8"
        let dnsProbe=PathProbe(run:{synthetic.run($0,$1,$2)})
        precondition(plan.publicInterface(synthetic.address)==nil)
        precondition(dnsProbe.sample(plan,.google)==nil && synthetic.requests==0)
        var fault=r
        let mismatch=dnsProbe.sample(plan,.google,includeSkipped:true)!
        fault.recordRoutes([mismatch])
        precondition(fault.runtime == .degraded && RouteMap(fault,profile:profile).domestic == .local)
        fault.recordRoutes([skippedPath])
        precondition(fault.runtime == .degraded,"missing measurement cleared route fault")
        synthetic.viaTunnel=true
        precondition(dnsProbe.sample(plan,.google)?.milliseconds==43,"authorized DNS Fake-IP did not measure")
        let recovery=ProbePlan(fault,epoch:2)!
        fault.recordRoutes([dnsProbe.sample(recovery,.google)!])
        precondition(fault.runtime == .split,"verified recovery remained degraded")
        precondition(map().sample(for:.internet,from:[dnsProbe.sample(plan,.google)!],plan:plan,now:Date())?.label=="43 ms")
        precondition(map().sample(for:.china,from:[dnsProbe.sample(plan,.baidu)!],plan:plan,now:Date())==nil)
        synthetic.shadow="198.18.0.0/15"
        precondition(dnsProbe.sample(plan,.google)==nil && synthetic.requests==4)
        synthetic.shadow=nil
        synthetic.table+="\n198.19/16 link#8 UCS utun7"
        precondition(dnsProbe.sample(plan,.google)==nil && synthetic.requests==4)
        synthetic.table="198.19/16 incomplete"
        let incomplete=dnsProbe.sample(plan,.google,includeSkipped:true)!
        precondition(!incomplete.routeMismatch && incomplete.skippedReason != nil && synthetic.requests==4)
        var unknown=r
        unknown.recordRoutes([incomplete])
        precondition(unknown.routeFaults.isEmpty && unknown.actualMode == .split)
        precondition(map().sample(for:.internet,from:[incomplete],plan:plan,now:Date())?.skippedReason != nil)
        synthetic.table=""
        synthetic.badCertificate=true
        precondition(dnsProbe.sample(plan,.google)?.milliseconds==nil)
        synthetic.badCertificate=false;synthetic.driftGateway=true
        precondition(dnsProbe.sample(plan,.google)==nil)
        synthetic.driftGateway=false;synthetic.targetGateway=""
        for reserved in ["192.0.2.1","198.51.100.4","127.0.0.1","10.1.1.1"] {
            synthetic.address=reserved
            precondition(dnsProbe.sample(plan,.google)==nil && synthetic.requests==6)
        }
        // The real macOS Fake-IP route cache contains a WASCLONED /32
        // on the selected tunnel. A cache entry is not a static override.
        let cache=FakeProbe()
        cache.address="198.18.0.17";cache.viaTunnel=true
        let parent="default link#8 UCSg utun7"
        let clone="198.18.0.17 link#8 UHWIig utun7"
        cache.table=parent+"\n"+clone
        cache.targetGateway="\ndestination: 198.18.0.17\nflags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>"
        let cacheProbe=PathProbe(run:{cache.run($0,$1,$2)})
        let cached=cacheProbe.sample(plan,.google,includeSkipped:true)!
        precondition(cached.milliseconds==43 && !cached.routeMismatch,"authorized kernel-cloned tunnel host route was misclassified")
        var cacheReading=r
        cacheReading.recordRoutes([cached])
        precondition(!cacheReading.publicPathConflict && cacheReading.runtime == .split)
        cache.table=parent+"\n198.18.0.17 link#8 UHW3Ig utun7 5"
        precondition(cacheProbe.sample(plan,.google,includeSkipped:true)?.milliseconds==43,
                     "kernel-managed expiring clone hid the verified public path")
        cache.table=parent+"\n"+clone
        let cacheRequests=cache.requests
        for bad in ["198.18.0.17 link#8 UHS utun7","198.18.0.17 link#9 UHWIig utun7",
                    "198.18.0.17 link#8 UHWIig en0","198.18.0.17 link#8 UHRWIig utun7",
                    "198.18.0.17 link#8 UHWIig utun7\n198.18.0.17 link#8 UHWIig utun7",
                    "198.18/16 link#8 UCS utun7\n"+clone] {
            cache.table=parent+"\n"+bad
            let sample=cacheProbe.sample(plan,.google,includeSkipped:true)!
            precondition(sample.milliseconds==nil && sample.routeMismatch && cache.requests==cacheRequests,"untrusted cache/override accepted")
        }
        cache.table=clone
        let noParent=cacheProbe.sample(plan,.google,includeSkipped:true)!
        precondition(noParent.milliseconds==nil && !noParent.routeMismatch && cache.requests==cacheRequests,"missing parent became verified/conflict")
        cache.table=parent+"\n"+clone
        cache.targetGateway="\ndestination: 198.18.0.17\nflags: <UP,HOST,DONE,STATIC>"
        let nonClone=cacheProbe.sample(plan,.google,includeSkipped:true)!
        precondition(nonClone.milliseconds==nil && nonClone.routeMismatch && cache.requests==cacheRequests,"route get failed to corroborate clone")
        cache.targetGateway=""
        let missingFlags=cacheProbe.sample(plan,.google,includeSkipped:true)!
        precondition(missingFlags.milliseconds==nil && !missingFlags.routeMismatch && cache.requests==cacheRequests,"missing clone flags became verified/conflict")
        let splitEvidence=evidence
        evidence.merge(["profileMode":"full","agentState":"full-exit","runtimeState":"mode-does-not-authorize-split",
                        "routesCleared":true,"rulesApplied":false,"routeCoverage":NSNull()]){_,new in new}
        r.genericProfile=try generic();r.internet6="utun7";r.public6="utun7"
        precondition(ProbePlan(r,epoch:2)==nil,"observed direct exception allowed full")
        r.branch="utun7";r.branchGateway=""
        let full=ProbePlan(r,epoch:2)!
        var missingIPv6=r
        missingIPv6.internet6="—"
        precondition(missingIPv6.runtime == .waiting && ProbePlan(missingIPv6,epoch:2)==nil)
        missingIPv6.internet6="en0"
        precondition(missingIPv6.runtime == .degraded)
        precondition(map().path(to:.china)==[.mac,.link,.base,.china] && map().status(.internet,in:r)=="经 Base 出口")
        fake.viaTunnel=false
        for target in [ProbePlan.Target.baidu,.google] {
            precondition(probe.sample(full,target)==nil && fake.requests==start+1,"full sent via physical gateway")
        }
        fake.viaTunnel=true;fake.v6="en0"
        precondition(probe.sample(full,.baidu)==nil && fake.requests==start+1)
        precondition(probe.sample(full,.baidu,includeSkipped:true)?.routeMismatch==true)
        fake.v6=""
        let unknown6=probe.sample(full,.google,includeSkipped:true)!
        precondition(!unknown6.routeMismatch && unknown6.skippedReason != nil && fake.requests==start+1)
        let missing6=PathProbe(run:{file,args,timeout in
            if args.contains("-inet6") {return nil}
            return fake.run(file,args,timeout)
        }).sample(full,.google,includeSkipped:true)!
        precondition(!missing6.routeMismatch && missing6.skippedReason != nil && fake.requests==start+1)
        fake.v6="utun7"
        let awayFull=evidence
        evidence.merge(["profileLocation":"base","trustedRouter":r.gateway,"routerLan":r.physicalPrefix,
                        "profileLan":[r.physicalPrefix],"trustedSampleCount":1]){_,new in new}
        var baseFull=r
        baseFull.subnet=r.device;baseFull.genericProfile=try generic()
        let m=RouteMap(baseFull,profile:profile)
        precondition(baseFull.actualMode == .full && m.base == .local && m.subnet == .local)
        precondition(m.domestic == .tunnel && m.egress == .tunnel && m.path(to:.china)==[.mac,.link,.base,.china])
        precondition(m.path(to:.internet)==[.mac,.link,.base,.internet] && m.path(to:.lan)==[.mac,.link,.base,.lan])
        precondition(m.status(.china,in:baseFull)=="经 Base 出口" && m.status(.base,in:baseFull).contains("出口"))
        let homeFullPlan=ProbePlan(baseFull,epoch:2)!
        let homeProbe=FakeProbe()
        homeProbe.viaTunnel=true
        let atBase=PathProbe(run:{homeProbe.run($0,$1,$2)})
        let homeSamples=homeFullPlan.targets.compactMap{atBase.sample(homeFullPlan,$0)}
        for point in [RouteMap.Point.china,.internet,.lan] {
            let result=m.sample(for:point,from:homeSamples,plan:homeFullPlan,now:Date())
            precondition(result?.interface==(point == .lan ? "en0":"utun7") && result?.milliseconds != nil)
        }
        precondition(homeProbe.requests==2 && homeProbe.pings==1)
        evidence=awayFull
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
        precondition(requests.claim(directPlan) && !requests.claim(directPlan) && requests.claim(plan) && !requests.claim(plan),
                     "automatic sampling is once per confirmed mode transition")
        precondition(direct.hasRemoteLAN && probe.sample(directPlan,router)?.interface=="utun7")
        precondition(probe.sample(directPlan,.google)?.interface=="en0")
        synthetic.address="198.18.0.3";synthetic.direct=true;synthetic.viaTunnel=false
        precondition(dnsProbe.sample(directPlan,.google)==nil && synthetic.requests==6)
        let localMap=RouteMap(direct,profile:profile)
        precondition(localMap.path(to:.internet)==[.mac,.link,.internet] && localMap.path(to:.china)==[.mac,.link,.china])
        precondition(localMap.status(.lan,in:direct)=="已接收子网路由")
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
        // End-to-end manual ownership -> clone probe -> eligible explicit
        // takeover. A confirmed real route fault still blocks that action.
        var awaiting=manual
        let savedManual=evidence
        let offer=String(repeating:"a",count:64)
        evidence["takeoverOffer"]=offer
        awaiting.genericProfile=try generic()
        evidence=savedManual
        let manualPlan=ProbePlan(awaiting,epoch:2)!
        let cacheManual=FakeProbe()
        cacheManual.address="198.18.0.17";cacheManual.viaTunnel=true
        cacheManual.table="default link#8 UCSg utun7\n198.18.0.17 link#8 UHWIig utun7"
        cacheManual.targetGateway="\ndestination: 198.18.0.17\nflags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>"
        let manualCacheProbe=PathProbe(run:{cacheManual.run($0,$1,$2)})
        let takeoverArgs=["mode","--mode","auto","--expected-revision","4","--takeover",offer]
        awaiting.recordRoutes([manualCacheProbe.sample(manualPlan,.google,includeSkipped:true)!])
        precondition(awaiting.runtime == .manual && awaiting.actualMode==nil)
        precondition((try? ModePresentation(reading:awaiting).request(.split))==takeoverArgs)
        cacheManual.table="default link#8 UCSg utun7\n198.18.0.17 link#8 UHS utun7"
        awaiting.recordRoutes([manualCacheProbe.sample(manualPlan,.google,includeSkipped:true)!])
        precondition(awaiting.publicPathConflict && (try? ModePresentation(reading:awaiting).request(.split))==nil)
        let recoveryPlan=ProbePlan(awaiting,epoch:2)!
        let faultKey=awaiting.conflicts.keys.first!
        cacheManual.table="default link#8 UCSg utun7\n198.18.0.17 link#8 UHWIig utun7"
        precondition(manualCacheProbe.recovered(recoveryPlan,faultKey))
        awaiting.recordRoutes([manualCacheProbe.sample(recoveryPlan,.google,includeSkipped:true)!])
        precondition(!awaiting.publicPathConflict && (try? ModePresentation(reading:awaiting).request(.split))==takeoverArgs)
        let heldMap=RouteMap(manual,profile:profile)
        precondition(heldMap.path(to:.china)==[.mac,.link,.base,.china] && heldMap.path(to:.internet)==[.mac,.link,.base,.internet])
        precondition(heldMap.subnet == .tunnel && !manual.hasRemoteLAN,"received prefix must not require or invent a router")
        precondition(manual.receivedLAN==[profile.officeCIDR])
        // A kernel-scoped clone under the exact received subnet does not
        // override its authorized publisher; a static /32 or other link does.
        let clonedLAN="192.168.50/24 link#8 UCS utun7\n192.168.50.15 link#8 UHWIi utun7\n192.168.50.20 link#8 UHWIi utun7"
        manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:clonedLAN,acceptRoutes:true,via:"utun7")
        precondition(manual.receivedLAN==[profile.officeCIDR],"kernel-cloned host caches hid installed LAN")
        precondition(RouteMap(manual,profile:profile).subnet == .tunnel && !manual.hasRemoteLAN,"received LAN did not stay independent of probe address")
        let expiringLAN="192.168.50/24 link#8 UCS utun7\n192.168.50.2 link#8 UHW3I utun7 5\n192.168.50.15 link#8 UHWIi utun7"
        manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:expiringLAN,acceptRoutes:true,via:"utun7")
        precondition(manual.receivedLAN==[profile.officeCIDR],"released kernel clone hid the LAN")
        precondition(manual.tailnet.authorizedRouter(profile.officeGateway,cidr:profile.officeCIDR,peerID:profile.exitID,peerIP:profile.exitIP,via:"utun7"),
                     "released kernel clone blocked registered router")

        for row in ["192.168.50.15 link#9 UHW3I utun7 5","192.168.50.15 link#8 UHWS3I utun7 5","192.168.50.15 link#8 UHRW3I utun7 5","192.168.50.15 link#8 UHW3I en0 5","192.168.50.15 link#9 UHWIi utun7","192.168.50.15 link#8 UHS utun7",
                    "192.168.50.15 link#8 UHWIi en0","192.168.50.15 link#8 UHRWIi utun7",
                    "192.168.50.15 link#8 UHWIi utun7\n192.168.50.15 link#8 UHWIi utun7"] {
            manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:"192.168.50/24 link#8 UCS utun7\n"+row,acceptRoutes:true,via:"utun7")
            precondition(manual.receivedLAN.isEmpty,"ambiguous cloned subnet accepted")
        }
        manual.tailnet=try ts(online:true,accept:true)
        for shadow in [profile.officeCIDR,"192.168.50.128/25"] {
            fake.shadow=shadow
            manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:fake.table,acceptRoutes:true,via:"utun7")
            precondition(manual.receivedLAN.isEmpty,"ambiguous or partial prefix published")
            let ambiguous=RouteMap(manual,profile:profile)
            precondition(ambiguous.subnet == .unknown && ambiguous.status(.lan,in:manual)=="子网路由冲突","shadow lost conflict state")
        }
        fake.shadow=nil
        for table in ["","192.168.50/24 link#8 UCS utun6",fake.table+"\n192.168.50.45 link#8 UH en0"] {
            manual.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:table,acceptRoutes:true,via:"utun7")
            precondition(manual.receivedLAN.isEmpty,"missing, wrong or shadowed prefix")
        }
        manual.tailnet=try ts(online:true,accept:false)
        precondition(manual.receivedLAN.isEmpty)
        precondition(RouteMap(manual,profile:profile).status(.lan,in:manual)=="未接收子网路由")
        manual.tailnet=try ts(online:false,accept:true)
        precondition(RouteMap(manual,profile:profile).status(.lan,in:manual)=="内网路由不可用")
        manual.tailnet=try ts(online:true,accept:true)
        let manualEvidence=evidence
        var mixed=manual
        evidence["profileLan"]=[profile.officeCIDR,"192.168.51.0/24"]
        mixed.genericProfile=try generic()
        mixed.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:fake.table+"\n192.168.51/24 link#4 UCS en0",acceptRoutes:true,via:"utun7")
        let partial=RouteMap(mixed,profile:profile)
        precondition(mixed.receivedLAN==[profile.officeCIDR] && partial.path(to:.lan)==[.mac,.link,.base,.lan])
        precondition(partial.status(.lan,in:mixed)=="部分接收 · 部分冲突" && partial.lanFailure==nil)
        let lanText=ModePresentation(reading:mixed).rows[2].detail
        precondition(lanText.contains(profile.officeCIDR+" 已接收") && lanText.contains("192.168.51.0/24 冲突"))
        precondition(lanText.contains(mixed.lanDetail))
        precondition(mixed.lanStatus(profile.officeCIDR)=="已接收" && mixed.lanStatus("192.168.51.0/24")=="冲突")
        evidence["profileLan"]=["192.168.51.0/24",profile.officeCIDR]
        mixed.genericProfile=try generic()
        precondition(RouteMap(mixed,profile:profile).status(.lan,in:mixed)==partial.status(.lan,in:mixed))
        precondition(mixed.receivedLAN==[profile.officeCIDR])
        let mixedStore=Store()
        mixedStore.observe(mixed)
        mixed.tailnet=manual.tailnet
        mixedStore.observe(mixed)
        precondition(mixedStore.last.receivedLAN==[profile.officeCIDR] && mixedStore.last.lanStatus("192.168.51.0/24")=="冲突待复核")
        precondition(mixedStore.last.lanStatus(profile.officeCIDR)=="已接收")
        precondition(RouteMap(mixedStore.last,profile:profile).lanSummary=="部分接收 · 冲突待复核")
        // A location conflict blocks private routing globally. Only an actual
        // overlap identifies which signed prefix conflicts with the local LAN.
        evidence["profileLocation"]="conflict"
        for overlap in ["192.168.76.0/23","192.168.77.128/25"] {
            for cidrs in [[overlap,profile.officeCIDR],[profile.officeCIDR,overlap]] {
                evidence["profileLan"]=cidrs
                mixed.genericProfile=try generic()
                precondition(mixed.lanStatus(overlap)=="网段冲突" && mixed.lanStatus(profile.officeCIDR)=="待确认")
                precondition(mixed.lanDetail.contains(overlap+" 网段冲突") && mixed.lanDetail.contains(profile.officeCIDR+" 待确认"))
                precondition(mixed.receivedLAN.isEmpty && !mixed.hasRemoteLAN && RouteMap(mixed,profile:profile).subnet == .unknown)
                precondition(RouteMap(mixed,profile:profile).status(.lan,in:mixed)=="部分网段冲突")
                precondition(ModePresentation(reading:mixed).rows[2].detail.contains(mixed.lanDetail))
            }
        }
        evidence=manualEvidence
        var heldFault=manual
        heldFault.recordRoutes([probe.sample(observed,.baidu,includeSkipped:true)!])
        precondition(heldFault.runtime == .degraded && ModePresentation(reading:heldFault).policy=="手动管理")
        precondition(heldFault.overviewStatus?.contains("手动")==true && ModePresentation(reading:heldFault).guidance.contains("路径"))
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
        let passive=PathProbe(run:{fake.run($0,$1,$2)})
        precondition(passive.sample(observed,.baidu)==nil && fake.requests==previous)
        fake.viaTunnel=true
        fake.shadow="1.1.1.0/24"
        precondition(probe.sample(observed,.baidu)==nil && fake.requests==previous)
        fake.shadow=nil;fake.address="192.168.77.1"
        let skipped=await scheduler.collect(observed,using:probe,includeSkipped:true)
        precondition(skipped.count==2 && skipped.allSatisfy{!$0.failed && $0.label=="公网解析未确认"} && fake.requests==previous)
        let skippedBaidu=skipped.first{$0.target == .baidu}!
        precondition(skippedBaidu.milliseconds==nil && RouteMap(manual,profile:profile).domestic == .tunnel)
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
        for (accepted,tunnel,table,status) in [
            (false as Bool?,"utun7" as String?,fake.table,"未接收"),
            (nil,"utun7",fake.table,"待确认"), (true,nil,fake.table,"待确认"),
            (true,"—",fake.table,"待确认"), (true,"en0",fake.table,"待确认"),
            (true,"utun7","","待确认"), (true,"utun7","192.168.50/24 bad","待确认"),
            (true,"utun7","192.168.50/24 link#8 CS en0","待确认"),
            (true,"utun7",fake.table,"冲突")
        ] {
            var remote=manual
            remote.tailnet=Tailnet.parse(Data(fake.json.utf8),routes:table,acceptRoutes:accepted,via:tunnel)
            precondition(remote.lanStatus(profile.officeCIDR)==status)
            let map=RouteMap(remote,profile:profile)
            precondition(map.subnet == .unknown && !remote.hasRemoteLAN && ProbePlan(remote,epoch:2)?.target(.lan)==nil)
            precondition((map.lanFailure != nil)==(status=="冲突"))
            if accepted==false {
                precondition(map.status(.lan,in:remote)=="未接收子网路由")
                precondition(ModePresentation(reading:remote).rows[2].detail.contains("未接收"))
            }
        }
        precondition(RouteMap(manual,profile:profile).subnet == .unknown && ProbePlan(manual,epoch:2)?.target(.lan)==nil)
        let lanStore=Store()
        lanStore.observe(manual)
        var incompleteLAN=manual
        incompleteLAN.tailnet.tunnel="—"
        lanStore.observe(incompleteLAN)
        lanStore.observe(incompleteLAN)
        precondition(lanStore.last.lanStatus(profile.officeCIDR)=="冲突待复核" && lanStore.last.receivedLAN.isEmpty)
        incompleteLAN=manual;incompleteLAN.subnet="—"
        lanStore.observe(incompleteLAN)
        precondition(lanStore.last.lanStatus(profile.officeCIDR)=="冲突待复核" && !lanStore.last.hasRemoteLAN)
        // The CLI omits a disputed probe router even if the prefix itself
        // remains installed. This does not verify the disputed host route.
        let registered=evidence
        evidence["trustedRouter"]=nil;evidence["routerLan"]=nil
        incompleteLAN.genericProfile=try generic()
        lanStore.observe(incompleteLAN)
        precondition(lanStore.last.lanStatus(profile.officeCIDR)=="冲突待复核" && !lanStore.last.hasRemoteLAN)
        evidence=registered
        manual.subnet="utun7"
        lanStore.observe(manual)
        precondition(lanStore.last.lanStatus(profile.officeCIDR)=="已接收" && lanStore.last.hasRemoteLAN)
        let withRouter=ProbePlan(manual,epoch:2)!
        precondition(withRouter.target(.base)==router && withRouter.target(.lan)==router)
        precondition(probe.sample(withRouter,router)?.milliseconds==3.2)
        // The approved gateway may deny ICMP while its verified management
        // port is reachable. TCP is measured only on that exact endpoint.
        evidence["routerTCPPort"]=2222;manual.genericProfile=try generic()
        let tcpPlan=ProbePlan(manual,epoch:2)!
        let tcpProbe=PathProbe(run:{fake.run($0,$1,$2)},connectTCP:{ip,device,port in
            precondition(ip==profile.officeGateway && device=="utun7" && port==2222)
            fake.tcpRequests+=1
            return 37
        })
        precondition(tcpProbe.sample(tcpPlan,router)?.transport == .icmp && fake.tcpRequests==0)
        fake.pingBlocked=true
        let tcpSample=tcpProbe.sample(tcpPlan,router)!
        precondition(tcpSample.transport == .tcp && tcpSample.label=="TCP 37 ms" && fake.tcpRequests==1)
        let topologyBefore=RouteMap(manual,profile:profile).links
        manual.recordRoutes([tcpSample])
        precondition(RouteMap(manual,profile:profile).links==topologyBefore,
                     "latency sample changed verified topology geometry")

        precondition(!tcpSample.matchesDisplay(withRouter,at:tcpSample.at),"changed port reused stale timing")
        precondition(tcpProbe.sample(withRouter,router)?.milliseconds==nil && fake.tcpRequests==1,"guessed an unauthorized TCP port")
        var badRouter=manual;badRouter.subnet="en0"
        precondition(ProbePlan(badRouter,epoch:2)?.target(.lan)==nil,"wrong route admitted TCP fallback")
        fake.pingBlocked=false
        evidence["routerTCPPort"]=nil;manual.genericProfile=try generic()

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

    @MainActor private static func checkManualLatency(_ reading:Reading) async {
        let screen=Store()
        screen.preview=false
        let fake=FakeProbe()
        screen.latencyProbe=PathProbe(run:{fake.run($0,$1,$2)})
        screen.observe(reading)
        await screen.waitForLatency()
        precondition(fake.requests==2 && fake.pings==1 && screen.latencySamples.count==3,
                     "startup must issue exactly one round")
        let original=screen.latencySamples.map(\.at)
        // Navigation, ordinary health observations, and time passing do not
        // trigger another measurement or clear the last values.
        for page in [Page.mode,.office,.overview,.overview] {
            screen.page=page
            screen.observe(reading)
            await screen.waitForLatency()
        }
        precondition(fake.requests==2 && fake.pings==1 && screen.latencySamples.map(\.at)==original)
        screen.refreshWithLatency()
        await screen.waitForLatency()
        precondition(fake.requests==4 && fake.pings==2 && screen.latencySamples.count==3)
        precondition(screen.latencySamples.map(\.at) != original)
        let last=screen.latencySamples
        let plan=ProbePlan(screen.last,epoch:screen.measurementEpoch)!
        precondition(last.allSatisfy{$0.matchesDisplay(plan,at:$0.at.addingTimeInterval(120))},
                     "last timing must remain available without periodic sampling")
        print("PASS startup/explicit refresh exactly once; health and navigation retain timing")
    }

    @MainActor private static func checkHealthRecovery(_ r:Reading,signed:[String:Any]) async throws {
        let profile=Profile()
        // A visible overview finds the fault. Only normal Store health
        // refreshes may recover it once the user has switched to Mode.
        let crossed=FakeProbe()
        crossed.address="1.1.1.80"
        let crossProbe=PathProbe(run:{crossed.run($0,$1,$2)})
        let screen=Store()
        screen.preview=false
        screen.observe(r)
        let visible=ProbePlan(screen.last,epoch:screen.measurementEpoch)!
        screen.recordRoutes([crossProbe.sample(visible,.baidu,includeSkipped:true)!])
        screen.page = .mode
        var evidence=signed
        for name in ["ruleSample","ruleExpires","ruleRevision","ruleCount","ruleDigest","ruleIssued","rulesApplied","directPrefixes"] {
            evidence.removeValue(forKey:name)
        }
        evidence.merge(["workerRuleDigest":"signed","workerRuleRevision":7,"workerRulesApplied":true]){_,new in new}
        let healthy=try JSONDecoder().decode(GenericProfileStatus.self,from:JSONSerialization.data(withJSONObject:evidence))
        screen.healthReport={args in
            precondition(args==["inspect","--health"])
            return healthy
        }
        let network=FakeProbe()
        screen.healthOutput={file,args in
            if file=="/usr/sbin/scutil" {return "Connected"}
            if args.last=="1.1.1.0" {return "interface: en0\ngateway: 192.168.77.1"}
            return network.run(file,args,3)?.1 ?? ""
        }
        screen.routeProbe=PathProbe(run:{file,args,limit in
            precondition(!["/usr/bin/curl","/sbin/ping","/usr/bin/dscacheutil"].contains(file))
            return crossed.run(file,args,limit)
        })
        network.extraARP="\n? (192.168.77.1) at 2:0:0:0:50:2 on en0"
        for _ in 0..<2 {
            screen.refresh(healthOnly:true)
            await screen.waitForRefresh()
            precondition(NetworkDecision(screen.last)==nil && screen.last.routeFaults==[.foreign],
                         "incomplete physical sample erased a confirmed fault")
        }
        network.extraARP=""
        let signedStatus=r.genericProfile!
        screen.healthReport={_ in nil}
        for _ in 0..<2 {
            screen.refresh(healthOnly:true)
            await screen.waitForRefresh()
            let latest=screen.last
            precondition(latest.genericProfile==nil && latest.routeFaults==[.foreign] && latest.actualMode==nil && !latest.good)
            let presentation=ModePresentation(reading:latest)
            precondition(latest.overviewTitle.contains("智能分流") && presentation.heading.contains("智能分流"))
            precondition(presentation.shown == .split && presentation.actual==nil && presentation.state(.split,focus:nil) != .active)
            precondition(ProbePlan(latest,epoch:screen.measurementEpoch)==nil && latest.workerHealth == .unknown)
            let offline=RouteMap(latest,profile:profile)
            precondition(offline.egress == .unknown && offline.links.first{$0.to == .internet}?.from == .base)
        }
        screen.healthReport={args in args.last=="--health" ? healthy:signedStatus}
        screen.refresh(healthOnly:true)
        await screen.waitForRefresh()
        precondition(screen.last.runtime == .degraded && screen.last.routeFaults==[.foreign])
        crossed.viaTunnel=true
        crossed.extraARP="\n? (192.168.77.1) at 2:0:0:0:50:2 on en0"
        screen.refresh(healthOnly:true)
        await screen.waitForRefresh()
        precondition(screen.last.publicPathConflict,"unknown evidence cleared confirmed mismatch")
        let beforeWake=ProbePlan(screen.last,epoch:screen.measurementEpoch)!
        let oldTiming=PathSample(plan:beforeWake,target:.baidu,ip:"1.1.1.8",interface:"en0",at:Date(),milliseconds:12)
        precondition(oldTiming.matchesDisplay(beforeWake,at:oldTiming.at.addingTimeInterval(120)))
        screen.scheduleNetworkRefresh(wake:true)
        await screen.waitForRefresh()
        precondition(screen.last.publicPathConflict && screen.networkEpoch==0)
        let afterWake=ProbePlan(screen.last,epoch:screen.measurementEpoch)
        precondition(afterWake != nil && oldTiming.matchesDisplay(afterWake,at:Date()))
        precondition(afterWake?.scope != beforeWake.scope,"wake must still invalidate in-flight route evidence")
        crossed.extraARP=""
        screen.refresh(healthOnly:true)
        await screen.waitForRefresh()
        precondition(screen.page == .mode && ModePresentation(reading:screen.last).actual == .split)
        precondition(screen.networkEpoch==0 && crossed.requests==0 && crossed.pings==0)
        screen.routeProbe=PathProbe(run:{_,_,_ in preconditionFailure("healthy page polled for latency")})
        screen.refresh(healthOnly:true)
        await screen.waitForRefresh()
        crossed.viaTunnel=false
        screen.recordRoutes([crossProbe.sample(visible,.baidu,includeSkipped:true)!])
        precondition(!screen.last.publicPathConflict,"pre-wake result changed current evidence")
        await checkAddressRotation(r,screen:screen)
    }

    @MainActor private static func checkAddressRotation(_ r:Reading,screen:Store) async {
        let plan=ProbePlan(r,epoch:screen.measurementEpoch)!
        // One hostname can fail on both policy paths and on several addresses.
        var rotating=r
        let dns=FakeProbe()
        let rotation=PathProbe(run:{dns.run($0,$1,$2)})
        func route(_ ip:String,tunnel:Bool,target:ProbePlan.Target = .google)->PathSample {
            dns.address=ip;dns.viaTunnel=tunnel
            return rotation.sample(plan,target,includeSkipped:true)!
        }
        let remote=route("1.1.1.80",tunnel:false)
        let local=route("1.1.1.8",tunnel:true)
        rotating.recordRoutes([remote,local])
        precondition(rotating.routeFaults==[.domestic,.foreign],"DNS rotation replaced a policy branch")
        rotating.recordRoutes([route("1.1.1.81",tunnel:false),route("1.1.1.80",tunnel:false,target:.baidu)])
        precondition(rotating.conflicts.count==4)
        rotating.recordRoutes([PathSample(plan:plan,target:.google,ip:remote.ip,interface:plan.tunnel,
                                         at:remote.at.addingTimeInterval(-1),milliseconds:5)])
        precondition(rotating.conflicts.count==4,"older verification cleared a newer conflict")
        rotating.recordRoutes([route("1.1.1.8",tunnel:false)])
        precondition(rotating.routeFaults==[.foreign] && rotating.conflicts.count==3)
        rotating.recordRoutes([route("1.1.1.80",tunnel:true),route("1.1.1.81",tunnel:true)])
        precondition(rotating.routeFaults==[.foreign] && rotating.conflicts.count==1)
        rotating.recordRoutes([route("1.1.1.80",tunnel:true,target:.baidu)])
        precondition(rotating.actualMode == .split)
        // A full bucket keeps all known addresses and defers new ones.
        var capped=r
        for suffix in 80...83 {capped.recordRoutes([route("1.1.1."+String(suffix),tunnel:false)])}
        let saturated=ProbePlan(capped,epoch:screen.measurementEpoch)!
        dns.address="1.1.1.84"
        let deferred=rotation.sample(saturated,.google,includeSkipped:true)!
        precondition(!deferred.routeMismatch && deferred.branch == .foreign && deferred.skippedReason != nil && capped.conflicts.count==4)
        precondition(RouteMap(capped,profile:Profile()).sample(for:.china,from:[deferred],plan:saturated,now:Date())==nil)
        capped.recordRoutes([route("1.1.1.8",tunnel:true),route("1.1.1.80",tunnel:false,target:.baidu)])
        precondition(capped.conflicts.count==6 && capped.routeFaults==[.domestic,.foreign])
        // Missing or unrelated evidence must not clear either branch. The
        // two-address health budget must eventually reach every recorded IP.
        screen.observe(capped)
        let checker=FakeProbe()
        checker.address="1.1.1.80"
        screen.routeProbe=PathProbe(run:{file,args,limit in
            precondition(!["/usr/bin/curl","/sbin/ping","/usr/bin/dscacheutil"].contains(file))
            return checker.run(file,args,limit)
        })
        for _ in 0..<3 {
            screen.refresh(healthOnly:true)
            await screen.waitForRefresh()
        }
        precondition(screen.last.conflicts.count==3 && screen.last.routeFaults==[.domestic,.foreign])
        checker.viaTunnel=true
        for _ in 0..<2 {
            screen.refresh(healthOnly:true)
            await screen.waitForRefresh()
        }
        precondition(screen.last.routeFaults==[.domestic] && screen.last.conflicts.count==1)
        checker.address="1.1.1.8";checker.viaTunnel=false
        screen.refresh(healthOnly:true)
        await screen.waitForRefresh()
        precondition(screen.last.actualMode == .split && screen.networkEpoch==0)
    }
}

private final class FakeProbe:@unchecked Sendable {
    let lock=NSLock()
    var active=0,peak=0,pings=0
    var drift=false,failure=false,viaTunnel=false,changePublisher=false
    var pingBlocked=false,tcpRequests=0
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
                if pingBlocked {return (2,"Destination Port Unreachable")}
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
            if badCertificate {return (60,"204 "+address+" 0.043 0")}
            if driftGateway {targetGateway="\ngateway: 100.101.102.8"}
            if changeExit {direct=true}
            if drift {failure=true}
            return failure ? (28,"000  5.0"):(0,"204 "+address+" 0.043 0")
        default:preconditionFailure(file)
        }
    }
}
