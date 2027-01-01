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
            "observedInterface":"en0","observedSource":"192.168.50.8","networkPolicy":true,
            "profileMode":"split", "runtimeState":"route-active", "agentState":"split lease published",
            "workerObservedAt":now, "agentObservedAt":now, "profileLocation":"away",
            "profileObservedGateway":profile.officeGateway, "profileObservedMac":profile.officeMAC,
            "ruleSample":"1.1.1.0", "ruleRevision":7, "ruleCount":1, "ruleExpires":now + 3600
        ]
        fields.merge(changes) { _, new in new }
        return try JSONDecoder().decode(GenericProfileStatus.self, from:JSONSerialization.data(withJSONObject:fields))
    }
    static func reading(selected:Bool = true) throws -> Reading {
        var r = Reading()
        r.stamp = Date()
        r.device = "en0"; r.branch = "en0"; r.internet = selected ? "utun7":"en0"
        r.here="192.168.50.8";r.branchGateway=profile.officeGateway;r.defaultGateway=profile.officeGateway
        r.gateway = profile.officeGateway; r.mac = profile.officeMAC
        r.exit = selected ? profile.exitID:""
        var root:[String:Any] = ["BackendState":"Running","Self":["ID":"me","Online":true],
            "Peer":["p":["ID":profile.exitID,"ExitNodeOption":true,"AllowedIPs":["0.0.0.0/0","::/0"],"TailscaleIPs":[profile.exitIP],"Online":true]]]
        if selected { root["ExitNodeStatus"] = ["ID":profile.exitID,"Online":true] }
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
            ["profileRole":"unknown"], ["rulesApplied":false], ["ownedExit":false], ["networkGeneration":0], ["observedSource":"192.168.50.9"]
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
        let release = try status(["agentState":"releasing owned exit","runtimeState":"profile-or-lease-unavailable","profileFallback":true])
        check(release.runtime(in:store.last) == .releasing, "release intent claimed success")
        store.last = try reading(selected:false)
        check(release.runtime(in:store.last) == .releasing, "legacy fallback must not be claimed")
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
