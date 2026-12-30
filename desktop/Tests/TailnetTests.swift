import Foundation
@main struct TailnetTests {
    static func main() throws {
        let selfInfo: [String:Any] = [
            "ID":"my-device", "UserID":7, "HostName":"My Mac", "Online":true, "OS":"macOS",
            "TailscaleIPs":["fd7a:115c:a1e0::123","100.99.1.2"], "DNSName":"mac.test.ts.net.",
            "KeyExpiry":"2028-10-12T02:02:03.333Z"
        ]
        let gateway:[String:Any] = [
            "ID":"gw", "HostName":"office", "TailscaleIPs":["100.103.1.2"], "Online":true, "Relay":"lax",
            "ExitNodeOption":true,"PrimaryRoutes":["192.168.50.0/24"],"AllowedIPs":["100.103.1.2/32","192.168.50.0/24","0.0.0.0/0","::/0"]
        ]
        let peer:[String:Any] = [
            "ID":"vm", "HostName":"Example VM", "Online":true, "OS":"linux", "TailscaleIPs":["100.69.0.2"],
            "CurAddr":"192.168.50.88:1234", "Relay":"lax", "LastSeen":"0001-01-01T00:00:00Z"
        ]
        let fake:[String:Any] = ["ID":"not-a-machine","HostName":"funnel-ingress-node","TailscaleIPs":["100.64.7.1"]]
        var root:[String:Any]=[
            "Version":"1.106.7-t123","BackendState":"Running","Self":selfInfo,
            "CurrentTailnet":["Name":"Team","MagicDNSSuffix":"test.ts.net","MagicDNSEnabled":true],
            "User":["8":["LoginName":"wrong@invalid"],"7":["LoginName":"owner@example.invalid","DisplayName":"Sample","ProfilePicURL":"https://lh3.googleusercontent.com/test"]],
            "Peer":["a":gateway,"b":peer,"c":fake]]
        let table="default link#8 UCSg utun8\n192.168.50 link#15 UC en0\n192.168.50/24 link#8 UCS utun8\n"
        func decode(_ accepted:Bool?=true)throws->Tailnet {
            let data=try JSONSerialization.data(withJSONObject:root)
            return Tailnet.parse(data, routes:table, acceptRoutes:accepted, acceptDNS:true)
        }
        let t=try decode()
        precondition(t.state == .running && t.login=="owner@example.invalid" && t.displayName=="Sample" && t.name=="Team")
        precondition(t.version=="1.106.7" && t.photo != nil && t.local?.expiry != nil && t.local?.dnsName=="mac.test.ts.net")
        precondition(t.local?.ipv4=="100.99.1.2" && t.local?.ipv6=="fd7a:115c:a1e0::123" && t.magic==true)
        precondition(t.devices.count==3 && t.devices[0].isLocal && t.exit==nil)
        precondition(t.exitState == .inactive && t.devices.contains(where: \.exitCapable))
        precondition(t.devices.first{$0.id=="gw"}?.path == "在线 · 空闲")
        precondition(t.devices.first{$0.id=="vm"}?.path == "P2P 直连")
        precondition(t.devices.first{$0.id=="vm"}?.seen == nil)
        precondition(t.routes.count==1 && t.routes.first?.installed==true)
        let disabled=try decode(false)
        precondition(disabled.routes.first?.installed==false)
        precondition(Tailnet.matchRoute("192.168.50.0/24",table:"192.168.50 link#15 UCSI en0\n")==nil)
        precondition(Tailnet.matchRoute("192.168.50.0/24",table:"192.168.50 link#9 UCS utun5\n")=="utun5")
        precondition(Tailnet.matchRoute("192.168.50.0/24",table:"192.168.50.12 link#9 UH utun5\n")==nil)
        root["ExitNodeStatus"]=["ID":"gw","Online":true]
        let dedicated=try decode(false)
        precondition(dedicated.exitState == .active && dedicated.exit?.id=="gw" && !dedicated.unlistedExit)
        root["ExitNodeStatus"]=NSNull()
        let cleared=try decode();precondition(cleared.exitState == .inactive && cleared.exit==nil)
        root.removeValue(forKey:"ExitNodeStatus")
        var gw=gateway;gw["ExitNode"]=true;gw["Active"]=true
        root["Peer"]=["x":gw,"y":peer]
        let active=try decode();precondition(active.exit?.id=="gw" && active.exitState == .active)
        // The dedicated exit status wins even when a different peer has a stale selection flag.
        root["ExitNodeStatus"]=["ID":"vm","Online":false]
        let conflict=try decode()
        precondition(conflict.exit?.id=="vm" && conflict.devices.filter(\.selected).count==1)
        precondition(conflict.exitState == .unreachable && conflict.exit?.online==false)
        root["ExitNodeStatus"]=["ID":"gw"]
        let fromPeer=try decode();precondition(fromPeer.exitState == .active)
        root["ExitNodeStatus"]=["ID":"other","Online":true]
        let hidden=try decode()
        precondition(hidden.exit==nil && hidden.unlistedExit && hidden.exitState == .active)
        root["ExitNodeStatus"]=["ID":"other","Online":false]
        let down=try decode();precondition(down.unlistedExit && down.exitState == .unreachable)
        root["ExitNodeStatus"]=["ID":"other"]
        let pending=try decode();precondition(pending.unlistedExit && pending.exitState == .selected)
        var me=selfInfo;me["Online"]=false;root["Self"]=me
        let disconnected=try decode()
        precondition(disconnected.state == .offline && disconnected.exitState == .disconnected && !disconnected.unlistedExit)
        root["Self"]=selfInfo
        root.removeValue(forKey:"ExitNodeStatus")
        gw.removeValue(forKey:"Online");root["Peer"]=["x":gw]
        let uncertain=try decode();precondition(uncertain.exitState == .selected)
        gw["Online"]=false;root["Peer"]=["x":gw]
        let peerDown=try decode();precondition(peerDown.exitState == .unreachable)
        root["BackendState"]="Stopped"
        let offline=try decode();precondition(offline.state == .stopped && offline.exit==nil)
        precondition(offline.exitState == .disconnected && Tailnet(state:.stopped).exitState == .disconnected)
        root["BackendState"]="NeedsLogin"
        let lost=try decode();precondition(lost.login.isEmpty && lost.photo==nil && lost.devices.isEmpty)
        precondition(lost.exitState == .disconnected && Tailnet(state:.starting).exitState == .unknown)
        root["BackendState"]="Running";root.removeValue(forKey:"Self")
        let noSelf=try decode();precondition(noSelf.login.isEmpty && noSelf.exitState == .unknown)
        root["Self"]=selfInfo;root["Peer"]=["x":gateway];root["ExitNodeStatus"]=[String:Any]()
        let incomplete=try decode();precondition(incomplete.exitState == .unknown)
        precondition(Tailnet.parse(Data("bad".utf8)).state == .unavailable)
        precondition(Tailnet.parse(Data("bad".utf8)).exitState == .unknown)
        for v in ["file:///tmp/photo","http://lh3.googleusercontent.com/a","https://localhost/img","https://lh3.googleusercontent.com.evil.invalid/a","https://foo@avatars.githubusercontent.com/a"] {precondition(Tailnet.photoURL(v)==nil)}
        precondition(TailPing.read("pong from dev (100.65.3.4) via DERP(lax) in 371ms\ndirect connection not established").path=="DERP · LAX")
        precondition(TailPing.read("pong from mac via DERP(lax) in 1.2s\npong from mac via 10.0.0.2:41641 in 4ms").ms==4)
        precondition(TailPing.read("pong from mac via DERP(sfo) in 1.245s").ms==1245)
        precondition(TailPing.read("timeout").ms==nil)
        print("PASS  Tailnet identity, dual-stack device inventory, exit selection and availability, route evidence, state transitions, safe avatar origins, latency and relay")
    }
}
