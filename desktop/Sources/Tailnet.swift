import Foundation
import Darwin

// Keep only presentation fields. In particular do not retain the JSON payload,
// its AuthURL, the peer map keys, or network endpoints of other devices.
struct TailDevice: Identifiable, Equatable {
    let id, name, dnsName, os, ipv4, ipv6: String
    let isLocal, online, exitCapable, selected: Bool
    let path: String
    let seen, expiry, handshake: Date?
    let primary, allowed: [String]
    var ip: String { ipv4.isEmpty ? ipv6:ipv4 }
    var expired: Bool { expiry.map { $0 < Date() } ?? false }
    var role: String {
        if isLocal { return "这台 Mac" }
        var roles: [String] = []
        if selected || exitCapable { roles.append(selected ? "当前出口":"出口节点") }
        if !primary.isEmpty {roles.append("子网路由")}
        return roles.isEmpty ? "普通设备":roles.joined(separator:" · ")
    }
    var symbol: String {
        if isLocal {return "laptopcomputer"}
        if selected || exitCapable || !primary.isEmpty {return "wifi.router"}
        switch os.lowercased() {
        case "ios":return "iphone"
        case "android":return "smartphone"
        case "macos","windows":return "desktopcomputer"
        default:return "server.rack"
        }
    }
}

struct SubnetRecord: Identifiable {
    let cidr, deviceName, peerID: String
    let interface: String?
    var installed: Bool { interface != nil }
    var id: String { peerID+"|"+cidr }
}

struct IPv4Prefix:Hashable,Sendable {
    let base:UInt32
    let bits:Int
    static func address(_ text:String)->UInt32? {
        var a=in_addr()
        guard !text.utf8.contains(0),inet_pton(AF_INET,text,&a)==1 else{return nil}
        return UInt32(bigEndian:a.s_addr)
    }
    init?(_ text:String,compact:Bool=false) {
        let parts=text.split(separator:"/",omittingEmptySubsequences:false)
        guard parts.count==2 || (compact && parts.count==1) else{return nil}
        var ip=String(parts[0])
        let n=ip.split(separator:".",omittingEmptySubsequences:false).count
        guard (1...4).contains(n) else{return nil}
        if compact {ip+=String(repeating:".0",count:4-n)}
        guard let bits=parts.count==2 ? Int(parts[1]):n*8,(0...32).contains(bits),
              let base=Self.address(ip),base & (UInt32.max << (32-bits)) == base else{return nil}
        self.bits=bits;self.base=base
    }
    func contains(_ address:UInt32)->Bool {address & (UInt32.max << (32-bits)) == base}
    func overlaps(_ other:Self)->Bool {contains(other.base) || other.contains(base)}
}


// macOS creates scoped per-host caches from a cloning route. The W flag
// identifies a kernel clone. XNU's IPv4 route lifecycle uses RTPRF_OURS
// (PROTO3) on released host caches while they await expiry; a subsequent
// lookup clears that marker. Accept both lifecycle states, never a static
// or reject route, and require the same verified parent and tunnel.
// Apple XNU: bsd/netinet/in_rmx.c (in_clsroute and in_validate).
struct KernelIPv4Route {
    let prefix:IPv4Prefix
    let gateway,flags,device:String
    var usable:Bool {flags.contains("U") && !flags.contains(where:{"RBI".contains($0)}) && !device.isEmpty}
    var linkGateway:Bool {
        let number=gateway.dropFirst(5)
        return gateway.hasPrefix("link#") && !number.isEmpty && number.allSatisfy{$0.isASCII && $0.isNumber}
    }
    var isScopedClone:Bool {
        let chars=Set(flags)
        return prefix.bits==32 && linkGateway && chars.count==flags.count &&
            (chars==Set("UHWIi") || chars==Set("UHWIig") ||
             chars==Set("UHW3I") || chars==Set("UHW3Ig"))
    }
    func derived(from parent:Self)->Bool {
        isScopedClone && parent.usable && parent.linkGateway && parent.flags.contains("C") &&
            parent.prefix.bits<32 && parent.prefix.contains(prefix.base) &&
            parent.gateway==gateway && parent.device==device
    }
}

struct Tailnet {
    init(state:State = .checking) {self.state=state}
    enum State: String {
        case unavailable="状态不可用", missing="未安装", stopped="未连接", login="需要登录", approval="等待授权"
        case starting="连接中", running="已连接", offline="暂时离线", checking="正在读取"
    }
    // Availability reported by Tailscale, independent of route preferences or a ping result.
    enum ExitState {
        case inactive, active, unreachable, selected, disconnected, unknown
    }
    var state: State = .checking
    private(set) var runningExitState: ExitState = .unknown
    var exitState: ExitState {
        switch state {
        case .running: return runningExitState
        case .offline, .stopped, .login, .approval, .missing: return .disconnected
        case .starting, .checking, .unavailable: return .unknown
        }
    }
    var login="", displayName="", name="", suffix="", version=""
    var photo: URL?
    var magic: Bool?
    var acceptDNS: Bool?
    var acceptRoutes: Bool?
    var unlistedExit=false
    var tunnel:String?
    var declinedRouteNotice=false
    var warnings=0
    var devices:[TailDevice]=[]
    var routes:[SubnetRecord]=[]
    private(set) var routingUnambiguous=true
    private var installedIPv4=[KernelIPv4Route]()

    // An interface is shared by many peers. The winning kernel prefix and
    // the winning primary publisher must both be the authorized route.
    func authorizedRouter(_ ip:String,cidr:String,peerID:String,peerIP:String,via device:String)->Bool {
        guard let address=IPv4Prefix.address(ip),IPv4Prefix(cidr)?.contains(address)==true else{return false}
        return authorizedLAN(cidr,peerID:peerID,peerIP:peerIP,via:device,router:ip)
    }

    // Without an explicit router, verify the entire prefix. A more specific
    // route anywhere inside it rules out claiming a single unambiguous path.
    enum LANEvidence:String {
        case verified="已接收",unknown="待确认",disabled="未接收",unavailable="不可用"
        case overlap="网段冲突",conflict="冲突",pendingConflict="冲突待复核"
    }
    func authorizedLAN(_ cidr:String,peerID:String,peerIP:String,via device:String,router:String?=nil)->Bool {
        lanEvidence(cidr,peerID:peerID,peerIP:peerIP,via:device,router:router) == .verified
    }
    func lanEvidence(_ cidr:String,peerID:String,peerIP:String,via device:String?,router:String?=nil)->LANEvidence {
        guard state == .running,local?.online==true else{return .unknown}
        if acceptRoutes==false {return .disabled}
        guard routingUnambiguous,acceptRoutes==true,let device,
              tunnel==device,device.hasPrefix("utun"),let expected=IPv4Prefix(cidr) else{return .unknown}
        let address=router.flatMap(IPv4Prefix.address)
        func competes(_ prefix:IPv4Prefix)->Bool {
            prefix.bits>=expected.bits && (address.map(prefix.contains) ?? expected.contains(prefix.base))
        }
        let installed=installedIPv4.filter{competes($0.prefix)}
        guard !installed.isEmpty else{return .unknown}
        let parents=installed.filter{$0.prefix==expected}
        guard parents.count==1,let parent=parents.first else{return .conflict}
        guard parent.usable else{return .unknown}
        guard parent.device==device else{return .conflict}
        var children=Set<IPv4Prefix>()
        for route in installed where route.prefix != expected {
            if route.isScopedClone {
                guard children.insert(route.prefix).inserted,route.derived(from:parent) else{return .conflict}
            }else{
                // No exemption for static or non-cloned more-specific routes.
                return route.usable ? .conflict:.unknown
            }
        }
        var primaryCount=0
        for peer in devices {
            if peer.ipv4==router || (peer.ipv4==peerIP && peer.id != peerID) {return .conflict}
            for route in Set(peer.primary+peer.allowed) where !route.contains(":") {
                guard let prefix=IPv4Prefix(route) else{return .unknown}
                guard competes(prefix) else{continue}
                guard prefix==expected,peer.id==peerID,peer.ipv4==peerIP,!peer.isLocal else{return .conflict}
                guard peer.online,!peer.expired else{return .unavailable}
                if peer.primary.contains(cidr) {primaryCount+=1}
            }
        }
        return primaryCount==1 ? .verified:.unknown
    }
    var local:TailDevice? {devices.first(where:\.isLocal)}
    var exit:TailDevice? {devices.first(where:\.selected)}
    var title:String {
        if !displayName.isEmpty {return displayName}
        if !login.isEmpty {return login}
        return state == .missing || state == .login ? "Tailscale" : (local?.name ?? "Tailscale")
    }
    var contextKey:String { [name,login,local?.id ?? "",state.rawValue].joined(separator:"|") }

    static func photoURL(_ raw:String) -> URL? {
        guard let u=URL(string:raw),u.scheme?.lowercased()=="https",
              let h=u.host?.lowercased(),u.user==nil,u.password==nil,u.port==nil,
              ["lh3.googleusercontent.com","lh4.googleusercontent.com","lh5.googleusercontent.com","lh6.googleusercontent.com",
               "avatars.githubusercontent.com","secure.gravatar.com","www.gravatar.com"].contains(h) else {return nil}
        return u
    }
    static func parseDate(_ raw:String) -> Date? {
        guard !raw.isEmpty,!raw.hasPrefix("0001-") else{return nil}
        let f=ISO8601DateFormatter()
        if let val=f.date(from:raw){return val}
        f.formatOptions.insert(.withFractionalSeconds)
        return f.date(from:raw)
    }
    static func ipFamily(_ text:String) -> Int? {
        guard !text.utf8.contains(0) else{return nil}
        var v4=in_addr(),v6=in6_addr()
        if inet_pton(AF_INET,text,&v4)==1{return 4}
        if inet_pton(AF_INET6,text,&v6)==1{return 6}
        return nil
    }
    static func matchRoute(_ cidr:String,table:String,via expected:String?=nil)->String? {
        let parts=cidr.split(separator:"/")
        guard parts.count==2,let bits=Int(parts[1]),bits>0,let family=ipFamily(String(parts[0])) else{return nil}
        var variants:Set<String>=[cidr]
        if family==4 {
            var oct=parts[0].split(separator:".")
            if bits==32 {variants.insert(String(parts[0]))}
            while oct.count>1 && oct.last=="0" && bits <= (oct.count-1)*8 {
                oct.removeLast()
                variants.insert(oct.joined(separator:".")+"/\(bits)")
                if bits==oct.count*8 {variants.insert(oct.joined(separator:"."))}
            }
        }else if bits==128{variants.insert(String(parts[0]))}
        for line in table.split(separator:"\n") {
            let f=line.split(whereSeparator:\.isWhitespace)
            if f.count>=4 && variants.contains(String(f[0])) && f[2].contains("U") && f[3].hasPrefix("utun")
                && (expected==nil || String(f[3])==expected) {return String(f[3])}
        }
        return nil
    }

    static func parse(_ data:Data,routes table:String="",acceptRoutes:Bool?=nil,acceptDNS:Bool?=nil,via device:String?=nil) -> Tailnet {
        typealias Map=[String:Any]
        var t=Tailnet()
        t.state = .unavailable
        guard let d=try? JSONSerialization.jsonObject(with:data) as? Map else{return t}
        func text(_ v:Any?) -> String { (v as? String ?? "").trimmingCharacters(in:.whitespacesAndNewlines) }
        t.version=String(text(d["Version"]).prefix(while:{$0 != "-"}))
        switch text(d["BackendState"]) {
        case "NeedsLogin","NoState":t.state = .login;return t
        case "NeedsMachineAuth":t.state = .approval
        case "Stopped":t.state = .stopped
        case "Starting":t.state = .starting
        case "Running":t.state = .running
        default:return t
        }
        let me=d["Self"] as? Map ?? [:]
        if t.state == .running && (me["Online"] as? Bool)==false {t.state = .offline}
        let tn=d["CurrentTailnet"] as? Map
        t.name=text(tn?["Name"])
        t.suffix=text(tn?["MagicDNSSuffix"] ?? d["MagicDNSSuffix"])
        t.magic=tn?["MagicDNSEnabled"] as? Bool
        t.acceptDNS=acceptDNS;t.acceptRoutes=acceptRoutes
        t.tunnel=device
        let health=d["Health"] as? [String] ?? []
        t.warnings=health.count
        t.declinedRouteNotice=acceptRoutes==false && health.contains("Some peers are advertising routes but --accept-routes is false")
        if let userKey=me["UserID"],let profile=(d["User"] as? Map)?[String(describing:userKey)] as? Map {
            t.login=text(profile["LoginName"])
            t.displayName=text(profile["DisplayName"])
            t.photo=photoURL(text(profile["ProfilePicURL"]))
        }
        let status=d["ExitNodeStatus"] as? Map
        let activeExit=text(status?["ID"])
        var exitOnline=status?["Online"] as? Bool
        let running=t.state == .running
        func decode(_ p:Map,local:Bool)->TailDevice? {
            let id=text(p["ID"])
            let host=text(p["HostName"])
            let os=text(p["OS"])
            let dns=text(p["DNSName"]).trimmingCharacters(in:CharacterSet(charactersIn:"."))
            guard !id.isEmpty,local || host.lowercased() != "funnel-ingress-node" else { return nil }
            let ips=(p["TailscaleIPs"] as? [String]) ?? (local ? d["TailscaleIPs"] as? [String] : nil) ?? []
            let v4=ips.first{ipFamily($0)==4} ?? ""
            let v6=ips.first{ipFamily($0)==6} ?? ""
            if !local && v4.isEmpty && v6.isEmpty{return nil}
            // Prefer the dedicated selection even if the selected device is not listed.
            // Older clients can expose only the per-peer flag.
            let selected = running && !local && (activeExit.isEmpty ? p["ExitNode"] as? Bool==true : activeExit==id)
            let peerOnline=p["Online"] as? Bool
            if selected && exitOnline == nil {exitOnline=peerOnline}
            let online=running && (selected ? exitOnline : peerOnline)==true
            let active=p["Active"] as? Bool==true
            let path:String
            if local {path="本机"}
            else if !running {path="未连接"}
            else if !online {path="离线"}
            else if !text(p["CurAddr"]).isEmpty {path="P2P 直连"}
            else if !text(p["PeerRelay"]).isEmpty && active {path="设备中继"}
            else if !active {path="在线 · 空闲"}
            else {path="在线 · 待测"}
            let primary=((p["PrimaryRoutes"] as? [String]) ?? []).filter{!$0.hasSuffix("/0") && !ips.contains(String($0.prefix(while:{$0 != "/"})))}
            let name=host.isEmpty ? (dns.isEmpty ? (local ? "这台 Mac":"未命名设备"):dns) : host
            return TailDevice(id:id,name:name,dnsName:dns,os:os,ipv4:v4,ipv6:v6,isLocal:local,online:online,
                              exitCapable:p["ExitNodeOption"] as? Bool==true,selected:selected,path:path,
                              seen:parseDate(text(p["LastSeen"])),expiry:parseDate(text(p["KeyExpiry"])),
                              handshake:parseDate(text(p["LastHandshake"])),primary:primary,
                              allowed:p["AllowedIPs"] as? [String] ?? [])
        }
        if let m=decode(me,local:true){ t.devices=[m] }
        var unique=Set(t.devices.map(\.id))
        for v in (d["Peer"] as? Map ?? [:]).values {
            guard let p=v as? Map,let peer=decode(p,local:false),unique.insert(peer.id).inserted else{
                t.routingUnambiguous=false
                continue
            }
            for field in ["PrimaryRoutes","AllowedIPs"] {
                if let raw=p[field],!(raw is NSNull),!(raw is [String]) {t.routingUnambiguous=false}
            }
            t.devices.append(peer)
        }
        t.devices.sort { a,b in
            if a.isLocal != b.isLocal {return a.isLocal}
            if a.selected != b.selected {return a.selected}
            if a.exitCapable != b.exitCapable {return a.exitCapable}
            if a.online != b.online {return a.online}
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
        t.unlistedExit = running && status != nil && t.exit == nil
        if t.local?.online==true {
            if t.exit != nil || !activeExit.isEmpty {
                t.runningExitState = exitOnline.map { $0 ? .active : .unreachable } ?? .selected
            } else if d["ExitNodeStatus"] == nil || d["ExitNodeStatus"] is NSNull {
                t.runningExitState = .inactive
            }
        }
        if acceptRoutes==true {
            for line in table.split(separator:"\n") {
                let f=line.split(whereSeparator:\.isWhitespace)
                guard let dst=f.first,dst.first?.isNumber==true,!dst.contains(":") else{continue}
                guard f.count>=4,let prefix=IPv4Prefix(String(dst),compact:true) else{
                    t.routingUnambiguous=false
                    continue
                }
                t.installedIPv4.append(KernelIPv4Route(prefix:prefix,gateway:String(f[1]),flags:String(f[2]),device:String(f[3])))
            }
        }
        for p in t.devices where !p.isLocal {
            for cidr in Set(p.primary).sorted() {
                let iface=(running && acceptRoutes == true) ? matchRoute(cidr,table:table,via:device) : nil
                t.routes.append(SubnetRecord(cidr:cidr,deviceName:p.name,peerID:p.id,interface:iface))
            }
        }
        return t
    }
}

struct TailPing:Equatable {
    let ms:Double?
    let path:String
    var summary:String {
        guard let ms else{return path}
        return "\(path) · \(ms < 1 ? "<1":String(Int(ms.rounded()))) ms"
    }
    static func read(_ raw:String) -> TailPing {
        // A relayed pong remains useful even when --until-direct returns nonzero.
        guard let line=raw.components(separatedBy:.newlines).last(where:{$0.hasPrefix("pong from ")}) else{
            return TailPing(ms:nil,path:"未收到响应")
        }
        let via=line.components(separatedBy:" via ").last ?? ""
        var path="已响应"
        if via.hasPrefix("DERP("),let stop=via.firstIndex(of:")") {
            path="DERP · "+String(via[..<stop].dropFirst(5)).uppercased()
        }else if via.lowercased().contains("peer-relay"){path="设备中继"}
        else if line.contains(" via "){path="P2P 直连"}
        let value=(line.components(separatedBy:" in ").last ?? "").trimmingCharacters(in:.whitespacesAndNewlines)
        for (unit,mul) in [("ms",1.0),("µs",0.001),("s",1000.0)] where value.hasSuffix(unit) {
            if let n=Double(value.dropLast(unit.count)),n.isFinite,n>=0,n<86400 {return TailPing(ms:n*mul,path:path)}
        }
        return TailPing(ms:nil,path:path)
    }
}
