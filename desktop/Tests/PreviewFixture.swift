import Foundation
import SwiftUI

@MainActor func populatePreview(_ store:Store){
        let profile=Profile()
        let me:[String:Any]=[
            "ID":"local-demo", "UserID":5, "Online":true, "OS":"macOS",
            "HostName":"Demo Mac", "DNSName":"mac.example.invalid.",
            "TailscaleIPs":["100.101.102.10","fd7a:115c:a1e0::102"]
        ]
        let gateway:[String:Any]=[
            "ID":profile.exitID, "HostName":"Studio Gateway", "OS":"linux", "Online":true,
            "ExitNodeOption":true, "PrimaryRoutes":[profile.officeCIDR], "TailscaleIPs":[profile.exitIP]
        ]
        let peer:[String:Any]=[
            "ID":"server-demo","HostName":"Demo Server","OS":"linux","Online":true,"TailscaleIPs":["100.101.102.12"]
        ]
        let obj:[String:Any]=[
            "Self":me, "BackendState":"Running",
            "CurrentTailnet":["Name":"Example Studio","MagicDNSSuffix":"example.invalid","MagicDNSEnabled":true],
            "Peer":["1":gateway,"2":peer],"User":["5":["DisplayName":"Demo User","LoginName":"demo@example.invalid"]]
        ]
        var r=Reading()
        r.tailnet=Tailnet.parse(try! JSONSerialization.data(withJSONObject:obj),acceptRoutes:false,acceptDNS:true)
        r.localLink=LocalLink(ssid:"Studio Wi-Fi",interfaceLabel:"Wi-Fi",linkDNS:[profile.officeGateway],systemDNS:["100.100.100.100",profile.officeGateway])
        r.device="en0"; r.tsIP=r.tailnet.local?.ipv4 ?? "—"; r.stamp=Reading.evidenceTime
        r.online=true; r.worker=true; r.running=true; r.version="current"
        r.link="Base Network"; r.internet="en0"; r.branch="en0"; r.subnet="en0"
        r.physicalPrefix=profile.officeCIDR;r.here="192.168.50.23"; r.gateway=profile.officeGateway; r.mac=profile.officeMAC
        r.nodes=[Node(id:profile.exitID,name:"Studio Gateway",ip:profile.exitIP,online:true,
                      isExit:true,offers:[profile.officeCIDR],path:"在线 · 空闲")]
        r.genericProfile = try! JSONDecoder().decode(GenericProfileStatus.self,from:Data(#"{"protocol":1,"profileStatus":"unbound"}"#.utf8))
        store.last=r
        store.page = .overview
    }


@MainActor func populateGenericPreview(_ store:Store,administrator:Bool=true,mode:NetMode = .direct,manualLocation:String?=nil,roamingDirect:Bool=false){
    populatePreview(store)
    let now=Int64(Reading.evidenceTime.timeIntervalSince1970)
    store.last.defaultGateway=store.last.gateway
    var data:[String:Any]=["protocol":1,"profileStatus":"profile-saved","profileName":"Example Studio","profileMode":"auto","profileRole":administrator ? "administrator":"shared-exit","profileRevision":1,"profileFallback":false,"runtimeState":"route-active","agentState":"split lease published","agentBuild":"fixture","profileExitId":Profile().exitID,"profileExitIPv4":Profile().exitIP,"profileLan":administrator ? [Profile().officeCIDR]:[],"profileLocation":administrator ? "base":"away","profileObservedGateway":store.last.gateway,"profileObservedMac":store.last.mac,"workerObservedAt":now,"agentObservedAt":now,"ruleRevision":7,"ruleCount":4302,"ruleExpires":now+3600,"ruleSample":"1.1.1.0","enrollmentStatus":"locally-verified"]
    data.merge(["networkGeneration":1,"observedPrefix":store.last.physicalPrefix,"observedInterface":"en0","observedSource":store.last.here,
        "routesCleared":true,"networkPolicy":true,"runtimeState":"profile-or-lease-unavailable","agentState":"wait"]){_,v in v}
    data["deviceId"]="local-demo"
    if administrator {
        data["identityRevision"]=2
        data["trustedSampleCount"]=1
        data["locationReason"] = mode == .direct ? "entrance-match":"disjoint-lan"
        data["trustedRouter"]=store.last.gateway;data["routerLan"]=Profile().officeCIDR}
    if roamingDirect || mode == .split || mode == .full {
        store.last.physicalPrefix="192.168.77.0/24";store.last.here="192.168.77.2";store.last.gateway="192.168.77.1";store.last.mac="02:00:00:00:77:01"
        data.merge(["profileLocation":"away","observedPrefix":store.last.physicalPrefix,"observedSource":store.last.here,
            "profileObservedGateway":store.last.gateway,"profileObservedMac":store.last.mac]){_,new in new}
    }
    if roamingDirect {
        precondition(mode == .direct && manualLocation==nil)
        store.last.defaultGateway=store.last.gateway
        store.last.subnet="—"
        data["profileMode"]="direct"
        data["locationReason"]="disjoint-lan"
    }
    if mode == .split || mode == .full {
        let profile=Profile()
        let peer:[String:Any]=["ID":profile.exitID,"HostName":"Studio Gateway","Online":true,
            "ExitNodeOption":true,"TailscaleIPs":[profile.exitIP],"PrimaryRoutes":[profile.officeCIDR],
            "AllowedIPs":["0.0.0.0/0","::/0"]]
        let status:[String:Any]=["BackendState":"Running","Self":["ID":"local-demo","Online":true],
            "ExitNodeStatus":["ID":profile.exitID,"Online":true],"Peer":["gateway":peer]]
        store.last.tailnet=Tailnet.parse(try! JSONSerialization.data(withJSONObject:status),
            routes:"192.168.50/24 link#8 UCS utun7",acceptRoutes:true,acceptDNS:true,via:"utun7")
        store.last.internet="utun7";store.last.internet6="utun7";store.last.public6="utun7";store.last.subnet="utun7"
        store.last.branch=mode == .split ? "en0":"utun7";store.last.branchGateway=mode == .split ? store.last.gateway:""
        if mode == .split {
            data["routeCoverage"]=["managed":4302,"covered":4302,"conflicts":0]
            data["directPrefixes"]=(1...4302).map{"1.\(1+$0/256).\($0%256).0/24"}
        }
        store.last.defaultGateway="";store.last.exit=profile.exitID
        data.merge(["ownedExit":true,"routesCleared":mode == .full,
            "profileMode":mode == .split ? "auto":"full","rulesApplied":mode == .split,
            "runtimeState":mode == .split ? "route-active":"mode-does-not-authorize-split",
            "agentState":mode == .split ? "split lease published":"full-exit"]){_,new in new}
    }
    if let manualLocation {
        store.last.subnet="—"
        data["locationReason"] = manualLocation=="away" ? "disjoint-lan":"entrance-missing"
        data["identityMissing"]=[Profile().officeCIDR]
        data["takeoverOffer"]=String(repeating:"a",count:64)
        data.merge(["profileMode":"auto","agentState":"respect-manual","profileLocation":manualLocation,
                    "runtimeState":"profile-or-lease-unavailable","ownedExit":false,"rulesApplied":false,
                    "routesCleared":true,"trustedSampleCount":0]){_,new in new}
        for key in ["routerLan","trustedRouter","routeCoverage"] {data.removeValue(forKey:key)}
        if manualLocation=="pending" {
            data["pendingTakeover"]=data.removeValue(forKey:"takeoverOffer")
            data["profileLocation"]="waiting"
            data["agentState"]="takeover waiting for location"
        }
        if manualLocation=="waiting" || manualLocation=="pending" {
            data.removeValue(forKey:"profileObservedGateway")
            data.removeValue(forKey:"profileObservedMac")
        }
    }
    store.last.genericProfile=try! JSONDecoder().decode(GenericProfileStatus.self,from:JSONSerialization.data(withJSONObject:data))
    store.last.total=4302
    store.last.managed=0
}
