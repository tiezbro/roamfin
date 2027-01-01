import Foundation

// Targets come from the bound profile and exact installed paths. Base and
// LAN can share a physical router, in which case they share one observation.
struct ProbePlan:Hashable,Sendable {
    enum Target:Hashable,Sendable {
        case baidu,google,router(String)
        var host:String {
            switch self {case .baidu:"www.baidu.com";case .google:"www.google.com";case .router(let ip):ip}
        }
        var isRouter:Bool {if case .router=self {return true};return false}
    }
    let epoch:Int
    let generation,revision:UInt64
    let device,gateway,mac,source,tunnel,selected,defaultInterface,defaultGateway:String
    let router,routerInterface,lan,prefix:String
    // nil only observes a manually selected, authorized IPv4 exit. It is
    // neither a full-exit assertion nor permission to change that selection.
    let mode:NetMode?
    let localID,peerID,peerIP:String
    let directPrefixes:[String]?
    let expires:Int64?
    let rules:UInt64?
    let targets:[Target]
    init?(_ r:Reading,epoch:Int) {
        guard let p=r.genericProfile,p.matchesNetwork(r),let generation=p.networkGeneration,let revision=p.profileRevision,
              r.tailnet.state == .running,let local=r.tailnet.local,local.online,
              p.deviceId==nil || p.deviceId==local.id,
              let peer=p.profileExitId,let ip=p.profileExitIPv4 else{return nil}
        let actual=r.actualMode
        if actual == nil {
            guard r.runtime == .manual,p.agentState=="respect-manual",p.ownedExit != true,
                  r.isOffice || r.link=="外部网络",
                  p.routesCleared==true,p.rulesApplied != true,
                  p.runtimeState=="profile-or-lease-unavailable" || p.runtimeState=="mode-does-not-authorize-split",
                  p.deviceId==local.id,r.usingExit,r.defaultGateway != r.gateway,
                  r.exit==peer,let exit=r.tailnet.exit,exit.id==peer,exit.ipv4==ip,
                  exit.exitCapable,!exit.expired,exit.allowed.contains("0.0.0.0/0") else{return nil}
        }
        self.epoch=epoch;self.generation=generation;self.revision=revision
        localID=local.id;peerID=peer;peerIP=ip
        rules=p.ruleRevision
        device=r.device;gateway=r.gateway;mac=r.mac;source=r.here;prefix=r.physicalPrefix
        tunnel=r.tailnet.tunnel ?? "";selected=r.exit;defaultInterface=r.internet;defaultGateway=r.defaultGateway
        mode=actual
        directPrefixes=actual == .split && p.directPrefixes?.count==p.ruleCount ? p.directPrefixes:nil
        expires=actual == .split ? p.ruleExpires:nil
        let nearby=r.isOffice && r.subnet==r.device && p.trustedRouter==r.gateway && p.routerLan==r.physicalPrefix
        if p.trustedSampleCount != 0,let ip=p.trustedRouter,let cidr=p.routerLan,p.profileLan?.contains(cidr)==true,
           ip != p.profileExitIPv4,Self.privateHost(ip,in:cidr),!r.lanConflict,nearby || r.hasRemoteLAN {
            router=ip;routerInterface=r.subnet;lan=cidr
            targets=[.baidu,.google,.router(ip)]
        } else {
            router="";routerInterface="";lan="";targets=[.baidu,.google]
        }
    }
    static func reason(for point:RouteMap.Point,in r:Reading)->String {
        if let p=r.genericProfile,p.profileStatus=="location-only" { return "连接待确认" }
        guard let p=r.genericProfile,p.saved else{return "尚未绑定"}
        if p.profileLocation=="waiting",p.locationReason != nil {return p.locationDetail}
        if point == .base || point == .lan {
            if !p.canTrustEntrance {return "无内网授权"}
            if r.lanConflict {return "内网冲突"}
            if p.trustedSampleCount==0 {return "未登记路由器"}
            if p.trustedRouter==nil {return "路由器待确认"}
        }
        if !p.matchesNetwork(r) {return "网络待确认"}
        if let id=p.deviceId,id != r.tailnet.local?.id {return "设备待确认"}
        if r.tailnet.state != .running {return "连接待确认"}
        if !r.exit.isEmpty && (r.exit != p.profileExitId || r.tailnet.exit?.ipv4 != p.profileExitIPv4) {return "出口未授权"}
        if r.publicPathConflict {return "路径不符"}
        return "路径待确认"
    }
    func target(_ point:RouteMap.Point)->Target? {
        switch point {
        case .china:.baidu
        case .internet:.google
        case .base,.lan:router.isEmpty ? nil:.router(router)
        default:nil
        }
    }
    func publicInterface(_ ip:String)->String? {
        guard Self.publicHost(ip),let address=IPv4Prefix.address(ip) else{return nil}
        switch mode {
        case .direct:return device
        case .full:return tunnel
        case nil:return tunnel // The manual observation permits only the verified IPv4 tunnel.
        case .split:
            guard let directPrefixes,!directPrefixes.isEmpty,let expires,Double(expires)>Date().timeIntervalSince1970 else{return nil}
            var direct=false
            for text in directPrefixes {
                guard let prefix=IPv4Prefix(text),(8...32).contains(prefix.bits) else{return nil}
                if prefix.contains(address) {direct=true}
            }
            return direct ? device:tunnel
        case .auto:return nil
        }
    }
    static func privateHost(_ ip:String,in cidr:String)->Bool {
        let parts=cidr.split(separator:"/")
        guard parts.count==2,let bits=Int(parts[1]),(1...30).contains(bits),
              let a=IPv4Prefix.address(ip),let base=IPv4Prefix.address(String(parts[0])),
              a>>24==10 || a>>20==0xac1 || a>>16==0xc0a8 else{return false}
        let mask=UInt32.max << (32-bits)
        return a & mask == base && a != base && a != base | ~mask
    }
    static func publicHost(_ ip:String)->Bool {
        guard let a=IPv4Prefix.address(ip) else{return false}
        return ![0,10,127].contains(a>>24) && a>>24<224 && a>>22 != 0x191 &&
            a>>16 != 0xa9fe && a>>20 != 0xac1 && a>>16 != 0xc0a8 && a>>15 != 0x18c24 &&
            ![0xc00000,0xc00002,0xc05863,0xc63364,0xcb0071].contains(a>>8)
    }
}

struct PathSample:Sendable {
    let plan:ProbePlan
    let target:ProbePlan.Target
    let ip,interface:String
    let at:Date
    let milliseconds:Double?
    var skippedReason:String?=nil
    var failed:Bool {skippedReason==nil && milliseconds==nil}
    func fresh(_ current:ProbePlan?,at now:Date)->Bool {
        plan==current && (0..<20).contains(now.timeIntervalSince(at))
    }
    var label:String {
        guard let milliseconds else{return skippedReason ?? "探测失败"}
        return (target.isRouter ? "RTT ":"HTTPS ")+String(format:"%.0f ms",milliseconds)
    }
}

struct PathProbe:Sendable {
    typealias Target=ProbePlan.Target
    typealias Runner=@Sendable (String,[String],Double) -> (Int32,String)?
    let run:Runner
    var onMismatch:(@Sendable (ProbePlan)->Void)?
    private struct Path:Equatable {
        let device:String
        let gateway:String?
    }
    func sample(_ plan:ProbePlan,_ target:Target,includeSkipped:Bool=false)->PathSample? {
        guard !Task.isCancelled,plan.targets.contains(target) else{return nil}
        func skipped(_ reason:String)->PathSample? {
            guard includeSkipped,!Task.isCancelled else{return nil}
            return PathSample(plan:plan,target:target,ip:"",interface:"",at:Date(),milliseconds:nil,skippedReason:reason)
        }
        let ip:String
        if target.isRouter {ip=plan.router}
        else {
            guard case let (0,dns)?=run("/usr/bin/dscacheutil",["-q","host","-a","name",target.host],3),
                  let address=Local.field(dns,"ip_address:"),ProbePlan.publicHost(address) else{return skipped("公网解析未确认")}
            ip=address
        }
        func currentSelection(_ json:String)->Bool {
            let remote=target.isRouter && plan.routerInterface==plan.tunnel
            var table=""
            if remote {
                guard case let (0,prefs)?=run(Local.ts,["get","--json","accept-routes"],2),
                      (try? JSONDecoder().decode([String:Bool].self,from:Data(prefs.utf8)))?["accept-routes"]==true,
                      case let (0,routes)?=run("/usr/sbin/netstat",["-rn","-f","inet"],2) else{return false}
                table=routes
            }
            let live=Tailnet.parse(Data(json.utf8),routes:table,acceptRoutes:remote,via:plan.tunnel)
            guard live.state == .running,live.local?.id==plan.localID,live.local?.online==true else{return false}
            if remote {
                guard live.authorizedRouter(ip,cidr:plan.lan,peerID:plan.peerID,peerIP:plan.peerIP,via:plan.tunnel) else{return false}
            }
            if plan.selected.isEmpty {return live.exitState == .inactive}
            guard live.exitState == .active,let exit=live.exit,exit.id==plan.selected,exit.id==plan.peerID,exit.ipv4==plan.peerIP,
                  exit.exitCapable,!exit.expired else{return false}
            if !target.isRouter && plan.publicInterface(ip)==plan.tunnel {
                // Sharing the same utun does not prove which peer carries this IP.
                guard live.routingUnambiguous,exit.allowed.contains("0.0.0.0/0"),
                      let address=IPv4Prefix.address(ip) else{return false}
                for peer in live.devices {
                    if peer.ipv4==ip || (peer.ipv4==plan.peerIP && peer.id != plan.peerID) {return false}
                    for text in Set(peer.allowed+peer.primary) where !text.contains(":") {
                        guard let prefix=IPv4Prefix(text) else{return false}
                        if prefix.contains(address) && (prefix.bits>0 || peer.id != plan.peerID) {return false}
                    }
                }
            }
            return plan.mode != .full || (exit.allowed.contains("0.0.0.0/0") && exit.allowed.contains("::/0"))
        }
        func path()->Path? {
            guard !Task.isCancelled,
                  case let (0,json)?=run(Local.ts,["status","--json"],3),
                  currentSelection(json),
                  case let (0,table)?=run("/usr/sbin/netstat",["-rn","-f","inet"],2),
                  Local.defaultMatches(table,gateway:plan.gateway,device:plan.device),
                  case let (0,arp)?=run("/usr/sbin/arp",["-n",plan.gateway],2),
                  Local.gatewayMAC(arp,gateway:plan.gateway,device:plan.device)==plan.mac,
                  case let (0,addresses)?=run("/sbin/ifconfig",[plan.device],2),
                  Local.onLinkPrefix(addresses,source:plan.source,gateway:plan.gateway)==plan.prefix,
                  case let (0,source)?=run("/usr/sbin/ipconfig",["getifaddr",plan.device],2),source==plan.source,
                  case let (0,def)?=run("/sbin/route",["-n","get","default"],2),Local.field(def,"interface:")==plan.defaultInterface,
                  (Local.field(def,"gateway:") ?? "")==plan.defaultGateway,
                  case let (0,route)?=run("/sbin/route",["-n","get",ip],2),let dev=Local.field(route,"interface:") else{return nil}
            if dev==plan.tunnel {
                guard case let (0,ts)?=run("/sbin/route",["-n","get","100.100.100.100"],2),
                      Local.field(ts,"interface:")==dev else{return nil}
            }
            let gateway=Local.field(route,"gateway:")
            let observed=Path(device:dev,gateway:gateway)
            if target.isRouter {
                guard dev==plan.routerInterface else{return nil}
                if dev==plan.device {
                    guard ip==plan.gateway,plan.lan==plan.prefix,
                          Local.directNeighbor(route,mac:plan.mac) else{return nil}
                } else if dev != plan.tunnel {return nil}
                return observed
            }
            guard let expected=plan.publicInterface(ip) else{return nil}
            guard dev==expected, dev==plan.device ? gateway==plan.gateway :
                    (dev==plan.tunnel && dev==plan.defaultInterface && !plan.selected.isEmpty && gateway != plan.gateway) else{
                if plan.mode != nil {onMismatch?(plan)}
                return nil
            }
            if plan.mode == .full {
                guard case let (0,v6)?=run("/sbin/route",["-n","get","-inet6","default"],2),
                      Local.field(v6,"interface:")==plan.tunnel else{onMismatch?(plan);return nil}
            }
            return observed
        }
        guard let before=path(),!Task.isCancelled else{return skipped("路径待确认")}
        let start=Date()
        var ms:Double?
        if target.isRouter {
            guard let (rc,text)=run("/sbin/ping",["-n","-b",before.device,"-c","1","-W","1500",ip],3) else{return skipped("ICMP 未执行")}
            if rc==0 {
                guard let line=text.split(separator:"\n").first(where:{$0.contains("from "+ip+":")}),
                      line.contains("time="),let value=line.components(separatedBy:"time=").last?.split(separator:" ").first,
                      let elapsed=Double(value) else{return skipped("ICMP 响应异常")}
                ms=elapsed
            }else if rc != 2 {return skipped("ICMP 未完成")}
        }else{
            let url="https://"+target.host+(target == .google ? "/generate_204":"/")
            let args=["-q","--noproxy","*","--interface","if!"+before.device,"-4","-s","--max-time","5","--connect-timeout","3",
                      "--resolve",target.host+":443:"+ip,"-o","/dev/null","-w","%{http_code} %{remote_ip} %{time_total}",url]
            guard let (rc,text)=run("/usr/bin/curl",args,6) else{return skipped("HTTPS 未执行")}
            let fields=text.split(separator:" ")
            if rc==0 {
                guard fields.count==3,let seconds=Double(fields[2]) else{return skipped("HTTPS 响应异常")}
                guard fields[1]==ip else{return skipped("目标地址不符")}
                if ["200","204","301","302","307","308"].contains(fields[0]) {ms=seconds*1000}
            }
        }
        guard path()==before,!Task.isCancelled,(0..<10).contains(Date().timeIntervalSince(start)) else{return skipped("路径复核未通过")}
        if let ms, !ms.isFinite || ms<0 || ms>6000 {return skipped("耗时无效")}
        return PathSample(plan:plan,target:target,ip:ip,interface:before.device,at:start,milliseconds:ms)
    }
}

// One shared scheduler also bounds work during rapid page or network changes.
actor ProbeScheduler {
    static let shared=ProbeScheduler()
    private var active=Set<ProbePlan.Target>()
    func collect(_ plan:ProbePlan,using probe:PathProbe,includeSkipped:Bool=false) async -> [PathSample] {
        var pending=plan.targets
        return await withTaskGroup(of:(ProbePlan.Target,PathSample?).self){ group in
            var result=[PathSample]()
            while !Task.isCancelled {
                while active.count<2,!pending.isEmpty {
                    let target=pending.removeFirst()
                    guard active.insert(target).inserted else{continue}
                    group.addTask(priority:.utility){(target,probe.sample(plan,target,includeSkipped:includeSkipped))}
                }
                guard let (target,value)=await group.next() else{break}
                active.remove(target)
                if let value {result.append(value)}
            }
            group.cancelAll()
            for await (target,_) in group {active.remove(target)}
            return Task.isCancelled ? []:result
        }
    }
}

#if !RENDER
// This scope owns only the short-lived commands of a single visible
// overview. Never cancel an agent or a diagnostic started elsewhere.
final class ProbeCommands:@unchecked Sendable {
    private let lock=NSLock()
    private var running=[ObjectIdentifier:Process]()
    private var cancelled=false
    func cancel() {
        let processes=lock.withLock {
            cancelled=true
            return Array(running.values)
        }
        for process in processes where process.isRunning {process.terminate()}
    }
    func run(_ file:String,_ args:[String],_ seconds:Double)->(Int32,String)? {
        let process=Process()
        let id=ObjectIdentifier(process)
        guard !Task.isCancelled,lock.withLock({
            if cancelled {return false}
            running[id]=process
            return true
        }) else{return nil}
        defer {lock.withLock{running[id]=nil}}
        return try? Local.call(file,args,timeout:seconds,process:process)
    }
}
#endif
