import Foundation
import SwiftUI

// Isolated, synthetic office screenshot. No observed network or routing claims.
@main struct DesktopPreview: App {
    @StateObject var store=Store()
    var body:some Scene{
        Window("Roamfin Preview",id:"preview"){
            Dashboard().environmentObject(store).onAppear{populatePreview(store)}
        }.defaultSize(width:991,height:745).windowToolbarStyle(.unified)
    }

}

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
        r.device="en0"; r.tsIP=r.tailnet.local?.ipv4 ?? "—"; r.stamp=Date(timeIntervalSince1970:36000)
        r.online=true; r.worker=true; r.running=true; r.version="current"
        r.link="办公室"; r.internet="en0"; r.branch="en0"; r.subnet="en0"
        r.here="192.168.50.23"; r.gateway=profile.officeGateway; r.mac=profile.officeMAC
        r.nodes=[Node(id:profile.exitID,name:"Studio Gateway",ip:profile.exitIP,online:true,
                      isExit:true,offers:[profile.officeCIDR],path:"在线 · 空闲")]
        store.last=r
        store.page = .overview
    }
