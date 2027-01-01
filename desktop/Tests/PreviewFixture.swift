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
        r.device="en0"; r.tsIP=r.tailnet.local?.ipv4 ?? "—"; r.stamp=Date()
        r.online=true; r.worker=true; r.running=true; r.version="current"
        r.link="Base Network"; r.internet="en0"; r.branch="en0"; r.subnet="en0"
        r.here="192.168.50.23"; r.gateway=profile.officeGateway; r.mac=profile.officeMAC
        r.nodes=[Node(id:profile.exitID,name:"Studio Gateway",ip:profile.exitIP,online:true,
                      isExit:true,offers:[profile.officeCIDR],path:"在线 · 空闲")]
        r.genericProfile = try! JSONDecoder().decode(GenericProfileStatus.self,from:Data(#"{"protocol":1,"profileStatus":"unbound"}"#.utf8))
        store.last=r
        store.page = .overview
    }


@MainActor func populateGenericPreview(_ store:Store,administrator:Bool=true){
    populatePreview(store)
    let now=Int64(Date().timeIntervalSince1970)
    let data:[String:Any]=["protocol":1,"profileStatus":"profile-saved","profileName":"Example Studio","profileMode":"auto","profileRole":administrator ? "administrator":"shared-exit","profileRevision":1,"profileFallback":false,"runtimeState":"route-active","agentState":"split lease published","agentBuild":"fixture","profileExitId":Profile().exitID,"profileExitIPv4":Profile().exitIP,"profileLan":administrator ? [Profile().officeCIDR]:[],"profileLocation":administrator ? "base":"away","profileObservedGateway":store.last.gateway,"profileObservedMac":store.last.mac,"workerObservedAt":now,"agentObservedAt":now,"ruleRevision":7,"ruleCount":4302,"ruleExpires":now+3600,"ruleSample":"1.1.1.0","enrollmentStatus":"locally-verified"]
    store.last.genericProfile=try! JSONDecoder().decode(GenericProfileStatus.self,from:JSONSerialization.data(withJSONObject:data))
    store.last.total=4302
    store.last.managed=0
}
