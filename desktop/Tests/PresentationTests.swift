import Foundation

// RENDER prevents Store from subscribing to live events or reading preferences.
@main struct PresentationTests {
    static let profile = Profile()
    static let now = Int64(Date().timeIntervalSince1970)
    static func status(_ changes:[String:Any] = [:]) throws -> GenericProfileStatus {
        var fields:[String:Any] = [
            "protocol":1, "profileStatus":"profile-saved", "profileRole":"team-member",
            "profileExitId":profile.exitID, "profileExitIPv4":profile.exitIP,
            "routeCoverage":["managed":0,"covered":1,"conflicts":0],"rulesApplied":true,"ownedExit":true,"networkGeneration":1,"profileRevision":4,
            "observedPrefix":profile.officeCIDR,"observedInterface":"en0","observedSource":"192.168.50.8","networkPolicy":true,
            "profileMode":"split", "runtimeState":"route-active", "agentState":"split lease published",
            "workerObservedAt":now, "agentObservedAt":now, "profileLocation":"away",
            "profileObservedGateway":profile.officeGateway, "profileObservedMac":profile.officeMAC,
            "ruleSample":"1.1.1.0", "ruleRevision":7, "ruleCount":1, "ruleExpires":now + 3600
        ]
        fields.merge(changes) { _, new in new }
        return try JSONDecoder().decode(GenericProfileStatus.self, from:JSONSerialization.data(withJSONObject:fields))
    }
    static func reading(selected:Bool = true,online:Bool = true) throws -> Reading {
        var r = Reading()
        r.stamp = Date()
        r.device = "en0"; r.branch = "en0"; r.internet = selected ? "utun7":"en0"
        r.physicalPrefix=profile.officeCIDR;r.here="192.168.50.8";r.branchGateway=profile.officeGateway;r.defaultGateway=profile.officeGateway
        r.gateway = profile.officeGateway; r.mac = profile.officeMAC
        r.exit = selected ? profile.exitID:""
        var root:[String:Any] = ["BackendState":"Running","Self":["ID":"me","Online":true],
            "Peer":["p":["ID":profile.exitID,"ExitNodeOption":true,"AllowedIPs":["0.0.0.0/0","::/0"],"TailscaleIPs":[profile.exitIP],"Online":online]]]
        if selected { root["ExitNodeStatus"] = ["ID":profile.exitID,"Online":online] }
        r.tailnet = Tailnet.parse(try JSONSerialization.data(withJSONObject:root),via:"utun7")
        return r
    }
    @MainActor static func main() throws {
        let store = Store()
        store.last = try reading()
        var failures = [String]()
        func check(_ ok:Bool, _ message:String) {
            if !ok { failures.append(message) }
        }
        store.last.genericProfile = try status(["agentState":"degraded-full"])
        check(!store.genericRuntimeReady, "degraded agent presented as ready")
        store.last.genericProfile = try status(["runtimeState":"route-not-authorized"])
        check(!store.genericRuntimeReady, "rejected route presented as ready")
        store.last.genericProfile = try status(["profileRole":"shared-exit","profileLan":[profile.officeCIDR]])
        check(store.evidenceProfile.officeCIDR.isEmpty, "shared exit exposed a LAN")
        check(!store.canConfigureGateway && store.genericProfile?.canTrustEntrance == false, "shared exit permissions")
        store.last.genericProfile = try status(["profileLan":[profile.officeCIDR]])
        check(!store.canConfigureGateway && store.genericProfile?.canTrustEntrance == true, "team member permissions")
        check(store.evidenceProfile.officeCIDR == profile.officeCIDR, "team member lost approved LAN")
        store.last.genericProfile = try status(["profileRole":"administrator"])
        check(store.canConfigureGateway && store.genericProfile?.administrator == true, "administrator permissions")
        store.last.genericProfile = try status(["profileRole":"administrator","profileStatus":"identity-or-profile-invalid"])
        check(!store.canConfigureGateway && store.genericProfile?.administrator == false, "invalid identity inherited administrator")
        store.last.genericProfile = nil
        check(!store.canConfigureGateway, "missing inspection allowed deployment")
        store.last.genericProfile = try status(["profileStatus":"unbound","profileRole":NSNull()])
        check(store.canConfigureGateway && store.genericProfile?.administrator == false, "first setup")
        store.last.genericProfile = try status(["profileStatus":"unbound"])
        check(!store.canConfigureGateway, "contradictory member role allowed deployment")

        store.last.genericProfile = try status()
        check(store.genericRuntimeReady && store.last.split && store.last.headline == "智能分流", "active split")
        let valid = store.genericProfile!
        let oldWorker = Date(timeIntervalSince1970:Double(now+21))
        check(valid.runtime(in:store.last,now:oldWorker) == .unconfirmed, "agent no longer accepts this worker")
        let expired = Date(timeIntervalSince1970:Double(now+26))
        check(valid.runtime(in:store.last,now:expired) == .unconfirmed, "stale runtime still active")
        store.last.stamp=Date().addingTimeInterval(-91)
        check(!store.last.usingExit && store.last.exitDisplay != "使用中" && !store.last.headline.contains("正在使用"), "old snapshot still claimed an active exit")
        store.last.stamp=Date()
        let invalid:[[String:Any]] = [
            ["workerObservedAt":now-26], ["agentObservedAt":now-26], ["agentObservedAt":now+300],
            ["workerObservedAt":now+300], ["profileObservedMac":"02:00:00:00:50:02"],
            ["profileObservedGateway":"192.0.2.2"], ["profileExitId":"nOther"], ["profileExitIPv4":"100.64.0.2"],
            ["agentState":"respect-manual"], ["profileMode":"direct"], ["profileLocation":"base"],
            ["ruleSample":NSNull()], ["ruleRevision":0], ["ruleCount":0], ["ruleExpires":now],
            ["runtimeState":"attestation-changed"], ["runtimeState":"stopped"], ["runtimeState":"unknown"],
            ["routeCoverage":NSNull()], ["routeCoverage":["managed":1,"covered":0,"conflicts":1]],
            ["profileRole":"unknown"], ["rulesApplied":false], ["ownedExit":false], ["networkGeneration":0], ["observedSource":"192.168.50.9"], ["observedPrefix":"192.168.50.0/25"]
        ]
        for (index, fields) in invalid.enumerated() {
            store.last.genericProfile = try status(fields)
            check(!store.last.split && !store.genericRuntimeReady,"contradictory split evidence #\(index)")
        }
        store.last.genericProfile = try status(["profileMode":"preserve-exit","allowPreservedExit":true,"profileLocation":"conflict"])
        check(!store.last.split && store.last.runtime == .manual, "preservation never implies ownership")
        store.last.internet="en0"
        check(!store.last.split && store.last.exitDisplay == "已选择", "selected was reported active")
        store.last.internet="utun7"
        store.last.genericProfile = try status(["agentState":"degraded-full","runtimeState":"profile-or-lease-unavailable"])
        check(store.last.autoStatus.contains("降级") && !store.last.split && store.last.usingExit, "degradation erased actual tunnel evidence")
        var lost=try reading(online:false)
        lost.genericProfile=try status(["agentState":"degraded-full","runtimeState":"profile-or-lease-unavailable"])
        let releaseArgs=try ModePresentation(reading:lost).request(.direct)
        check(releaseArgs.contains("direct") && releaseArgs.contains(lost.gateway),"offline owned exit blocked local request")
        lost.genericProfile=try status(["agentState":"respect-manual","ownedExit":false])
        check((try? ModePresentation(reading:lost).request(.direct))==nil,"offline manual exit was released")
        let release = try status(["agentState":"releasing owned exit","runtimeState":"profile-or-lease-unavailable","profileFallback":true])
        check(release.runtime(in:store.last) == .releasing, "release intent claimed success")
        store.last = try reading(selected:false)
        check(release.runtime(in:store.last) == .releasing, "legacy fallback must not be claimed")
        var offline = try reading(selected:false)
        offline.genericProfile = try status(["profileStatus":"location-only","profileRole":NSNull(),"locationObservedAt":now,"profileLocation":"base","locationReason":"entrance-match","agentObservedAt":NSNull()])
        check(offline.isOffice && !offline.good && offline.actualMode==nil && offline.receivedLAN.isEmpty && offline.overviewTitle=="网络模式待确认","offline location implied authorization")
        offline.mac = "02:00:00:00:aa:bb"
        check(!offline.isOffice,"stale offline physical path")
        offline.genericProfile = try status(["profileLocation":"waiting","locationReason":"physical-settling","trustedSampleCount":0])
        check(offline.overviewLocation.contains("采样") && !offline.overviewLocation.contains("可信入口"),"UI guessed location from sample count")
        let pendingIdentity = try status(["identityDigest":String(repeating:"a",count:64),
            "proposedBase":["name":"Example","exitId":"nExample","exitIPv4":"100.101.102.1","lan":["192.168.50.0/24"],
                "samples":[["gateway":"192.168.50.9","mac":"02:00:00:00:50:01"]]]])
        check(pendingIdentity.proposedBase?.details.contains("192.168.50.9") == true && pendingIdentity.profileLocation=="away","proposal was hidden or replaced actual location")
        let home = try status(["agentState":"releasing owned exit","profileLocation":"base","profileFallback":true])
        check(home.runtime(in:store.last) == .releasing, "release not confirmed")
        let local = try status(["routesCleared":true,"agentState":"wait","profileLocation":"base","runtimeState":"profile-or-lease-unavailable"])
        check(local.runtime(in:store.last) == .direct, "base direct path")
        store.last.genericProfile = try status(["profileLocation":"base","runtimeState":"stopped"])
        check(!store.last.isOffice, "stopped worker confirmed Base location")
        store.last.genericProfile = try status(["agentState":"wait","profileFallback":true])
        check(!store.last.autoStatus.contains("回退"), "fallback preference alone claimed recovery")
        for location in ["base","away","conflict","waiting"] {
            var network=try reading(selected:location != "base")
            var fields:[String:Any]=["profileLocation":location,"profileMode":"auto"]
            if location=="base" {fields.merge(["agentState":"wait","runtimeState":"profile-or-lease-unavailable","routesCleared":true,"ownedExit":false]){_,v in v}}
            network.genericProfile=try status(fields)
            var model=ModePresentation(reading:network)
            let expected:NetMode?=location=="base" ? .direct:location=="waiting" ? nil:.split
            check(model.actual==expected && model.shown==expected,"actual mode "+location)
            for choice in ModePresentation.cards {
                model.hover=choice
                check(model.shown==choice && model.actual==expected && model.heading.contains("模式预览"),"hover changed mode")
                check(model.rows.map(\.symbol)==["globe.asia.australia","globe.americas","server.rack","arrow.triangle.2.circlepath","arrow.uturn.backward"],"row layout")
                if location=="conflict" {check(model.rows[2].detail.contains("冲突"),"overlap")}
                if location=="base" && choice == .split {check(model.rows[0].detail.contains("Base"),"Base preview")}
                if location=="waiting" && choice == .direct {check((try? model.request(choice))==nil,"ambiguous direct")}
                model.hover=nil
                check(model.shown==expected,"hover did not restore")
            }
        }
        store.last=try reading()
        store.last.genericProfile=try status(["runtimeState":"route-partial","rulesApplied":false,
            "routeCoverage":["managed":0,"covered":0,"conflicts":1]])
        check(store.last.runtime == .degraded && store.last.workerHealth == .failed && store.last.actualMode==nil && store.last.usingExit,"partial split")
        var complete=try reading()
        complete.internet6="utun7";complete.public6="utun7";complete.defaultGateway=""
        let full:[String:Any]=["rulesApplied":false,"routeCoverage":NSNull(),"profileMode":"full","agentState":"full-exit","runtimeState":"mode-does-not-authorize-split","routesCleared":true]
        complete.genericProfile=try status(full)
        check(complete.runtime == .degraded && complete.actualMode==nil,"physical exception must veto full")
        complete.branch="—";complete.branchGateway=""
        check(complete.actualMode==nil,"unknown IPv4 path")
        complete.branch="utun7"
        check(complete.actualMode == .full && complete.headline=="全量出口","verified full")
        complete.publicPathConflict=true
        check(complete.actualMode==nil,"topology conflict still presented as full")
        complete.publicPathConflict=false
        complete.defaultGateway=complete.gateway
        check(complete.actualMode==nil,"contradictory default gateway")
        complete.defaultGateway=""
        for change in [["ownedExit":false],["routesCleared":false]] {
            complete.genericProfile=try status(full.merging(change){_,new in new})
            check(complete.actualMode==nil,"unverified full")
        }
        complete.genericProfile=try status(full)
        complete.public6="en0"
        check(complete.actualMode==nil,"physical IPv6 exception")
        complete.public6="—"
        check(complete.actualMode==nil,"missing IPv6 route")
        complete.public6="utun7"
        complete.internet6="en0"
        check(complete.actualMode==nil && complete.agentHealth == .normal && complete.workerHealth == .normal,"green service cannot prove a path")
        complete.genericProfile=try status(["runtimeState":"cleanup-failed"])
        check(complete.actualMode==nil && complete.workerHealth == .failed,"cleanup")
        var manual=try reading(selected:false)
        manual.genericProfile=try status(["agentState":"respect-manual"])
        var held=try reading()
        held.defaultGateway="";held.branch="utun7";held.branchGateway=""
        let heldFields:[String:Any]=["deviceId":"me","profileMode":"auto","profileLocation":"away","trustedSampleCount":0,
            "profileLan":["192.168.77.0/24"],"agentState":"respect-manual","runtimeState":"profile-or-lease-unavailable",
            "routesCleared":true,"ownedExit":false,"rulesApplied":false,"routeCoverage":NSNull()]
        held.genericProfile=try status(heldFields)
        check(held.overviewTitle=="智能分流未生效" && held.actualMode==nil && !held.good,"manual selection claimed a mode or hid the intended split")
        check(held.overviewStatus=="当前公网经出口 · 保留手动选择","manual route omitted")
        held.branch="—"
        check(held.overviewStatus=="默认路由经出口 · 保留手动选择","default alone claimed both paths")
        check(held.agentHealth == .normal && held.workerHealth == .normal,"manual standby is service health only")
        check((try? ModePresentation(reading:held).request(.split))==nil,"manual selection silently taken over")
        let offer=String(repeating:"a",count:64)
        let offered=heldFields.merging(["takeoverOffer":offer,"profileLocation":"waiting","ruleRevision":0,"ruleExpires":0]){_,v in v}
        held.genericProfile=try status(offered)
        let choice=ModePresentation(reading:held,hover:.split)
        check(choice.actual==nil && choice.guidance.contains("智能分流"),"preview must remain manual")
        check((try? choice.request(.direct))==nil && (try? choice.request(.full))==nil,"takeover bypassed smart mode")
        let args=["mode","--mode","auto","--expected-revision","4","--takeover",offer]
        check((try? choice.request(.split))==args,"manual target should allow confirmation before rules/location")
        store.preview=false
        store.last=held
        store.chooseMode(.split)
        check(store.alert?.title=="接管现有出口？" && store.alert?.confirmation?.action=="确认接管" && store.submittedModes.isEmpty,"missing explicit confirmation")
        store.alert=nil
        check(store.submittedModes.isEmpty && store.last.actualMode==nil,"cancelled request ran")
        store.chooseMode(.split)
        let stale=store.alert?.confirmation
        store.alert=nil
        store.last.genericProfile=try status(offered.merging(["profileRevision":5]){_,v in v})
        stale?.body()
        check(store.submittedModes.isEmpty && store.alert?.confirmation==nil,"accepted a stale prompt")
        store.last=held
        store.alert=nil
        store.chooseMode(.split)
        let accepted=store.alert?.confirmation
        store.alert=nil
        accepted?.body()
        check(store.submittedModes==[args] && store.last.actualMode==nil,"confirmation did not submit exactly once or claimed success")
        for key in ["deviceId","profileExitId","profileExitIPv4","agentState","takeoverOffer"] {
            var mismatch=held
            mismatch.genericProfile=try status(offered.merging([key:"different"]){_,v in v})
            check((try? ModePresentation(reading:mismatch).request(.split))==nil,"takeover despite "+key)
        }
        held.genericProfile=try status(heldFields.merging(["pendingTakeover":offer,"agentState":"takeover waiting for rules"]){_,v in v})
        let pending=ModePresentation(reading:held)
        check(pending.actual==nil && pending.guidance.contains("签名规则") && (try? pending.request(.split))?.contains("--cancel-takeover")==true,"pending takeover cannot be revoked")
        store.preview=true
        held.genericProfile=try status(heldFields.merging(["profileLocation":"waiting"]){_,v in v})
        check(held.overviewLocation.contains("可信入口") && held.overviewTitle != "智能分流","missing entrance left unexplained")
        for (mode,title) in [("direct","本地直连未生效"),("full","全量出口未生效")] {
            held.genericProfile=try status(heldFields.merging(["profileMode":mode]){_,v in v})
            check(held.overviewTitle==title && held.actualMode==nil,"unverified manual preference "+mode)
        }
        let resume=try ModePresentation(reading:manual).request(.split)
        check(resume.contains("--resume") && resume.contains("auto"),"explicit resume")
        store.last=complete
        store.invalidateNetwork()
        check(store.last.actualMode==nil && store.networkEpoch==1,"wake invalidation")
        let start = Date(timeIntervalSince1970:1000)
        var fin = FinPlayback()
        for (system, app) in [(true,false),(false,true),(true,true)] {
            fin.play(reduced:FinPlayback.reduced(system:system, app:app), at:start)
            check(fin.start == nil, "reduced motion allowed playback")
        }
        let reduced = FinPlayback.reduced(system:false, app:false)
        fin.play(reduced:reduced, at:start)
        let next = start.addingTimeInterval(0.5)
        fin.play(reduced:reduced, at:next)
        check(fin.start == start && fin.elapsed(at:next,reduced:false) == 0.5, "overlap restarted fin")
        check(fin.elapsed(at:next,reduced:true) == 0, "system reduction left a moving frame")
        fin.stop()
        fin.play(reduced:reduced, at:next)
        fin.finish(start)
        check(fin.start == next, "cancelled animation stopped a later run")
        check(fin.elapsed(at:next.addingTimeInterval(1.4),reduced:false) == 0, "animation exceeded its deadline")
        fin.finish(next)
        check(fin.start == nil, "fin did not reset")
        if !failures.isEmpty {
            FileHandle.standardError.write(Data(("FAIL  "+failures.joined(separator:", ")+"\n").utf8))
            exit(1)
        }
        print("PASS  generic route evidence, member permissions, reduced motion and overlapping fin playback")
    }
}
