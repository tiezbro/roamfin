import Foundation
import Darwin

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
    let pending:Set<Reading.RouteConflict>
    let generation,revision:UInt64
    let device,gateway,mac,source,tunnel,selected,defaultInterface,defaultGateway:String
    let router,routerInterface,lan,prefix:String
    let routerTCPPort:UInt16?
    // nil only observes a manually selected, authorized IPv4 exit. It is
    // neither a full-exit assertion nor permission to change that selection.
    let mode:NetMode?
    let localID,peerID,peerIP:String
    let directPrefixes:[IPv4Prefix]?
    let expires:Int64?
    let validUntil:Date
    // Refresh credentials on every round. Only a change to what is measured
    // or how it is routed cancels an in-flight round.
    struct Scope:Equatable {
        let plan:ProbePlan
        static func ==(a:Self,b:Self)->Bool {
            let x=a.plan,y=b.plan
            return x.epoch==y.epoch && x.generation==y.generation && x.revision==y.revision &&
                x.sameMeasurementPath(as:y)
        }
    }
    // Last measurements are historical, not fresh authority. Keep the value
    // across heartbeats or wake on the same verified path, but never attribute
    // one network's measurement to a different path or target.
    func sameMeasurementPath(as y:ProbePlan)->Bool {
        let x=self
        return x.localID==y.localID && x.peerID==y.peerID && x.peerIP==y.peerIP && x.mode==y.mode &&
            x.device==y.device && x.source==y.source && x.gateway==y.gateway && x.mac==y.mac &&
            x.prefix==y.prefix && x.tunnel==y.tunnel && x.selected==y.selected &&
            x.defaultInterface==y.defaultInterface && x.defaultGateway==y.defaultGateway &&
            x.router==y.router && x.routerInterface==y.routerInterface && x.lan==y.lan &&
            x.routerTCPPort==y.routerTCPPort &&
            x.directPrefixes==y.directPrefixes
    }
    var scope:Scope {Scope(plan:self)}
    let targets:[Target]
    init?(_ reading:Reading,epoch:Int) {
        let r=reading.forPathCheck
        pending=Set(reading.conflicts.keys)
        guard let p=r.genericProfile,p.matchesNetwork(r),let generation=p.networkGeneration,let revision=p.profileRevision,
              r.tailnet.state == .running,let local=r.tailnet.local,local.online,
              p.deviceId==local.id,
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
        guard let agent=p.agentObservedAt,let worker=p.workerObservedAt else{return nil}
        validUntil=Date(timeIntervalSince1970:min(Double(agent)+15,Double(worker)+20,Double(p.activeUntil ?? .max)))
        device=r.device;gateway=r.gateway;mac=r.mac;source=r.here;prefix=r.physicalPrefix
        tunnel=r.tailnet.tunnel ?? "";selected=r.exit;defaultInterface=r.internet;defaultGateway=r.defaultGateway
        mode=actual
        directPrefixes=actual == .split && p.directPrefixes?.values.count==p.ruleCount ? p.directPrefixes?.values:nil
        expires=actual == .split ? p.ruleExpires:nil
        let nearby=r.isOffice && r.subnet==r.device && p.trustedRouter==r.gateway && p.routerLan==r.physicalPrefix
        if p.trustedSampleCount != 0,let ip=p.trustedRouter,let cidr=p.routerLan,p.profileLan?.contains(cidr)==true,
           ip != p.profileExitIPv4,Self.privateHost(ip,in:cidr),!r.lanConflict,nearby || r.hasRemoteLAN {
            router=ip;routerInterface=r.subnet;lan=cidr
            routerTCPPort=p.routerTCPPort.flatMap{$0>0 ? $0:nil}
            targets=[.baidu,.google,.router(ip)]
        } else {
            router="";routerInterface="";lan="";routerTCPPort=nil;targets=[.baidu,.google]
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
            guard let directPrefixes,!directPrefixes.isEmpty,let expires,Double(expires)>Reading.evidenceTime.timeIntervalSince1970 else{return nil}
            return directPrefixes.contains{$0.contains(address)} ? device:tunnel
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
    private static let benchmark=IPv4Prefix("198.18.0.0/15")!
    // Only a fixed HTTPS target resolved by the system may use this exception.
    // This never converts a benchmark address into an ordinary public host.
    fileprivate func dnsInterface(_ ip:String,for target:Target)->String? {
        guard !target.isRouter,let address=IPv4Prefix.address(ip) else{return nil}
        if !Self.benchmark.contains(address) {return publicInterface(ip)}
        guard mode != .direct,selected==peerID,!selected.isEmpty,tunnel.hasPrefix("utun"),
              defaultInterface==tunnel,defaultGateway != gateway else{return nil}
        if mode == .split {
            guard let directPrefixes,!directPrefixes.isEmpty,let expires,Double(expires)>Reading.evidenceTime.timeIntervalSince1970 else{return nil}
            guard !directPrefixes.contains(where:{$0.contains(address)}) else{return nil}
        }
        return tunnel
    }
    func route(for target:Target,ip:String)->Reading.RouteConflict? {
        guard let expected=dnsInterface(ip,for:target) else{return nil}
        let domestic=mode == .split ? expected==device:target == .baidu
        return .init(target:target,branch:domestic ? .domestic:.foreign,ip:ip,viaExit:expected==tunnel)
    }
    static func publicHost(_ ip:String)->Bool {
        guard let a=IPv4Prefix.address(ip) else{return false}
        return ![0,10,127].contains(a>>24) && a>>24<224 && a>>22 != 0x191 &&
            a>>16 != 0xa9fe && a>>20 != 0xac1 && a>>16 != 0xc0a8 && !benchmark.contains(a) &&
            ![0xc00000,0xc00002,0xc05863,0xc63364,0xcb0071].contains(a>>8)
    }
}

// Only three triggers: first verified mode, a different verified mode, or
// explicit refresh. A missing health observation or a tick cannot rearm it.
struct LatencyRequest {
    private var started=false
    private var mode:NetMode?
    private var requested=false
    mutating func request(){requested=true}
    mutating func claim(_ plan:ProbePlan?)->Bool {
        guard let plan else{return false}
        guard !started || mode != plan.mode || requested else{return false}
        started=true;mode=plan.mode;requested=false
        return true
    }
}

struct PathSample:Sendable {
    let plan:ProbePlan
    let target:ProbePlan.Target
    let ip,interface:String
    let at:Date
    let milliseconds:Double?
    let transport:Transport?
    enum Transport:Sendable {case icmp,tcp,https}
    let skippedReason:String?
    let routeMismatch:Bool
    let route:Reading.RouteConflict?
    var branch:Reading.PublicBranch? {route?.branch}
    init(plan:ProbePlan,target:ProbePlan.Target,ip:String,interface:String,at:Date,milliseconds:Double?,
         skippedReason:String?=nil,routeMismatch:Bool=false,transport:Transport?=nil) {
        self.plan=plan;self.target=target;self.ip=ip;self.interface=interface;self.at=at
        self.milliseconds=milliseconds;self.skippedReason=skippedReason;self.routeMismatch=routeMismatch
        self.transport=transport ?? (milliseconds == nil ? nil:target.isRouter ? .icmp:.https)
        // Keep the policy path at resolution time, independently of the
        // observed interface. Only split has distinct public routes.
        route=plan.route(for:target,ip:ip)
    }
    var failed:Bool {skippedReason==nil && milliseconds==nil}
    func matchesDisplay(_ current:ProbePlan?,at now:Date)->Bool {
        guard let current,plan.sameMeasurementPath(as:current),at<=now else{return false}
        return current.expires.map{Double($0)>now.timeIntervalSince1970} ?? true
    }
    var label:String {
        guard let milliseconds else{return skippedReason ?? "探测失败"}
        return transport == .tcp ? String(format:"TCP %.0f ms",milliseconds):String(format:"%.0f ms",milliseconds)
    }
}

extension PathSample {
    // Historic values are not evidence of current connectivity. Keep them
    // visible (explicitly labelled) during a health gap on the same network.
    // A different peer, physical network or registered router cannot inherit them.
    func historicalMatch(_ point:RouteMap.Point,in r:Reading,at now:Date)->Bool {
        guard milliseconds != nil,at<=now,let p=r.genericProfile,p.saved,
              p.deviceId==plan.localID,p.profileExitId==plan.peerID,p.profileExitIPv4==plan.peerIP,
              !plan.mac.isEmpty,!plan.prefix.isEmpty,r.mac==plan.mac,r.physicalPrefix==plan.prefix,
              r.device==plan.device else{return false}
        switch point {
        case .china:return target == .baidu && branch == .domestic
        case .internet:return target == .google && branch == .foreign
        case .base,.lan:
            guard !plan.router.isEmpty,p.canTrustEntrance,p.trustedRouter==plan.router,p.routerLan==plan.lan,
                  p.profileLan?.contains(plan.lan)==true,target == .router(plan.router) else{return false}
            return true
        default:return false
        }
    }
}

extension RouteMap {
    func historicalSample(for point:Point,from samples:[PathSample],in reading:Reading,now:Date)->PathSample? {
        samples.filter{$0.historicalMatch(point,in:reading,at:now)}.max{$0.at<$1.at}
    }

    func sample(for point:Point,from samples:[PathSample],plan:ProbePlan,now:Date)->PathSample? {
        guard let target=plan.target(point),
              let value=samples.filter({$0.target==target && $0.matchesDisplay(plan,at:now)}).max(by:{$0.at<$1.at}) else{return nil}
        if value.target.isRouter {
            if point == .lan && (subnet == .unknown || (subnet == .tunnel && !receivedCIDRs.contains(plan.lan))) {return nil}
            return value
        }
        if value.ip.isEmpty {return value.skippedReason == nil ? nil:value}
        guard value.branch == (point == .china ? .domestic:.foreign) else{return nil}
        if value.skippedReason != nil {return value.routeMismatch ? nil:value}
        let kind=point == .china ? domestic:egress
        guard kind != .unknown,value.interface == (kind == .local ? plan.device:plan.tunnel) else{return nil}
        return value
    }
}

extension Reading.RouteConflict {
    // Stop probing new addresses in a full bucket. Never evict an unresolved
    // mismatch or let a rotating hostname starve another target or branch.
    func admitted(in pending:Set<Self>)->Bool {
        pending.contains(self) || pending.lazy.filter{$0.target==target && $0.branch==branch}.count < Self.addressLimit
    }
}

extension Reading {
    mutating func recordRoutes(_ values:[PathSample]) {
        for value in values {
            guard let route=value.route, value.at >= (conflicts[route] ?? .distantPast) else{continue}
            if value.routeMismatch {
                if route.admitted(in:Set(conflicts.keys)) {conflicts[route]=value.at}
            } else if value.skippedReason==nil,value.interface==(route.viaExit ? value.plan.tunnel:value.plan.device) {
                conflicts[route]=nil
            }
        }
    }
}

struct PathProbe:Sendable {
    typealias Target=ProbePlan.Target
    typealias Runner=@Sendable (String,[String],Double) -> (Int32,String)?
    let run:Runner
    typealias TCPConnector=@Sendable (String,String,UInt16) -> Double?
    let connectTCP:TCPConnector?
    init(run:@escaping Runner,connectTCP:TCPConnector?=nil) {self.run=run;self.connectTCP=connectTCP}
    private struct Path:Equatable {
        let device:String
        let gateway:String?
    }
    private enum Evidence {case verified,conflict,unknown}
    private static func overrides(_ ip:String,in table:String,tunnel:String,route:String)->Evidence {
        guard let address=IPv4Prefix.address(ip) else{return .unknown}
        var result=Evidence.verified
        var parents=[String](), clones=[String]()
        for line in table.split(separator:"\n") {
            let fields=line.split(whereSeparator:\.isWhitespace)
            guard let dst=fields.first else{continue}
            if dst=="default" {
                guard fields.count>=4 else{return .unknown}
                if fields[3]==tunnel,fields[1].hasPrefix("link#"),fields[2].contains("U"),fields[2].contains("C"),
                   !fields[2].contains(where:{"RBI".contains($0)}) {parents.append(String(fields[1]))}
                continue
            }
            guard dst.first?.isNumber==true,!dst.contains(":") else{continue}
            guard fields.count>=4,let prefix=IPv4Prefix(String(dst),compact:true) else{return .unknown}
            guard prefix.contains(address) && prefix.bits>0 else{continue}
            if prefix.bits==1,fields[3]==tunnel,fields[2].contains("U"),
               !fields[2].contains(where:{"RBI".contains($0)}) {
                if fields[1].hasPrefix("link#"),fields[2].contains("C") {parents.append(String(fields[1]))}
                continue
            }
            // A kernel WASCLONED host-cache entry is only exempt from a
            // conflict when its parent and independent route lookup agree.
            // Do not exempt an arbitrary /32, scoped override, or peer route.
            let entry=KernelIPv4Route(prefix:prefix,gateway:String(fields[1]),flags:String(fields[2]),device:String(fields[3]))
            if entry.device==tunnel,entry.isScopedClone,entry.flags.contains("g") {
                clones.append(entry.gateway)
            }else{result = .conflict}
        }
        if result == .conflict || clones.count>1 {return .conflict}
        guard let clone=clones.first else{return result}
        guard !parents.isEmpty else{return .unknown}
        guard parents.allSatisfy({$0==clone}) else{return .conflict}
        guard let destination=Local.field(route,"destination:"),
              let flags=Local.field(route,"flags:") else{return .unknown}
        guard destination==ip,Local.field(route,"interface:")==tunnel else{return .conflict}
        guard flags.hasPrefix("<"),flags.hasSuffix(">") else{return .unknown}
        let observed=Set(flags.dropFirst().dropLast().split(separator:",").map(String.init))
        guard !observed.contains("STATIC"),!observed.contains("REJECT"),
              !observed.contains("BLACKHOLE"),!observed.contains("GATEWAY") else{return .conflict}
        let expected:Set<String>=["UP","HOST","DONE","WASCLONED","IFSCOPE","IFREF","GLOBAL"]
        guard observed==expected else{return .unknown}
        if let gateway=Local.field(route,"gateway:"),gateway != clone {return .conflict}
        return .verified
    }
    private enum Result {case checked, sample(PathSample)}
    func sample(_ plan:ProbePlan,_ target:Target,includeSkipped:Bool=false)->PathSample? {
        guard case let .sample(value)?=evaluate(plan,target,includeSkipped:includeSkipped,recheck:nil) else{return nil}
        return value
    }
    // Health refresh checks only the exact conflicting address, without
    // resolving a name or sending HTTP/ICMP traffic.
    func recovered(_ plan:ProbePlan,_ route:Reading.RouteConflict)->Bool {
        guard plan.route(for:route.target,ip:route.ip)==route,
              case .checked?=evaluate(plan,route.target,includeSkipped:false,recheck:route.ip) else{return false}
        return true
    }
    private func evaluate(_ plan:ProbePlan,_ target:Target,includeSkipped:Bool,recheck:String?)->Result? {
        guard !Task.isCancelled,Date()<=plan.validUntil,plan.targets.contains(target) else{return nil}
        var mismatch=false,ip="",observedDevice=""
        func conflict()->Bool {
            mismatch=true
            return false
        }
        func skipped(_ reason:String)->Result? {
            guard includeSkipped,!Task.isCancelled else{return nil}
            return .sample(PathSample(plan:plan,target:target,ip:ip,interface:observedDevice,at:Date(),milliseconds:nil,skippedReason:mismatch ? "路径不符":reason,routeMismatch:mismatch))
        }
        if let recheck {
            guard plan.dnsInterface(recheck,for:target) != nil else{return nil}
            ip=recheck
        }else if target.isRouter {ip=plan.router}
        else {
            guard case let (0,dns)?=run("/usr/bin/dscacheutil",["-q","host","-a","name",target.host],3),
                  let address=Local.field(dns,"ip_address:"),let route=plan.route(for:target,ip:address) else{return skipped("公网解析未确认")}
            ip=address
            guard route.admitted(in:plan.pending) else{return skipped("正在复核")}
        }
        let synthetic = !target.isRouter && !ProbePlan.publicHost(ip)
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
            if !target.isRouter && plan.dnsInterface(ip,for:target)==plan.tunnel {
                // Sharing the same utun does not prove which peer carries this IP.
                guard live.routingUnambiguous,exit.allowed.contains("0.0.0.0/0"),
                      let address=IPv4Prefix.address(ip) else{return false}
                for peer in live.devices {
                    if peer.ipv4==ip || (peer.ipv4==plan.peerIP && peer.id != plan.peerID) {return conflict()}
                    for text in Set(peer.allowed+peer.primary) where !text.contains(":") {
                        guard let prefix=IPv4Prefix(text) else{return false}
                        if prefix.contains(address) && (prefix.bits>0 || peer.id != plan.peerID) {return conflict()}
                    }
                }
            }
            return plan.mode != .full || (exit.allowed.contains("0.0.0.0/0") && exit.allowed.contains("::/0"))
        }
        func noOverride(_ table:String,route:String)->Bool {
            guard synthetic else{return true}
            switch Self.overrides(ip,in:table,tunnel:plan.tunnel,route:route) {
            case .verified:return true
            case .conflict:return conflict()
            case .unknown:return false
            }
        }
        func path()->Path? {
            guard !Task.isCancelled,Date()<=plan.validUntil,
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
                  case let (0,route)?=run("/sbin/route",["-n","get",ip],2),let dev=Local.field(route,"interface:"),
                  noOverride(table,route:route) else{return nil}
            observedDevice=dev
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
            guard let expected=plan.dnsInterface(ip,for:target) else{return nil}
            if dev==plan.device && gateway==nil {return nil}
            guard dev==expected, dev==plan.device ? gateway==plan.gateway :
                    (dev==plan.tunnel && dev==plan.defaultInterface && !plan.selected.isEmpty && gateway != plan.gateway) else{
                mismatch=true
                return nil
            }
            if plan.mode == .full {
                guard case let (0,v6)?=run("/sbin/route",["-n","get","-inet6","default"],2),
                      let iface=Local.field(v6,"interface:") else{return nil}
                guard iface==plan.tunnel else{mismatch=true;return nil}
            }
            return observed
        }
        guard let before=path(),!Task.isCancelled,Date()<=plan.validUntil else{return skipped("路径待确认")}
        if recheck != nil {return .checked}
        let start=Date()
        var ms:Double?
        var transport:PathSample.Transport?
        if target.isRouter {
            var icmpFailed=false
            if let (rc,text)=run("/sbin/ping",["-n","-b",before.device,"-c","1","-W","1500",ip],3) {
                icmpFailed=rc==2
                if rc==0,let line=text.split(separator:"\n").first(where:{$0.contains("from "+ip+":")}),
                   line.contains("time="),let value=line.components(separatedBy:"time=").last?.split(separator:" ").first,
                   let elapsed=Double(value) {ms=elapsed;transport = .icmp}
            }
            // Only the port observed on this exact pinned SSH entrance is
            // eligible. Re-check the route before fallback and after I/O.
            if ms == nil,let port=plan.routerTCPPort,let connectTCP {
                guard path()==before,!Task.isCancelled,Date()<=plan.validUntil else{return skipped("路径复核未通过")}
                ms=connectTCP(ip,before.device,port)
                if ms != nil {transport = .tcp}
            }else if ms==nil && !icmpFailed {return skipped("ICMP 未确认")}
        }else{
            let url="https://"+target.host+(target == .google ? "/generate_204":"/")
            let args=["-q","--noproxy","*","--interface","if!"+before.device,"-4","-s","--max-time","5","--connect-timeout","3",
                      "--resolve",target.host+":443:"+ip,"-o","/dev/null","-w","%{http_code} %{remote_ip} %{time_total} %{ssl_verify_result}",url]
            guard let (rc,text)=run("/usr/bin/curl",args,6) else{return skipped("HTTPS 未执行")}
            let fields=text.split(separator:" ")
            if rc==0 {
                guard fields.count==4,fields[3]=="0",let seconds=Double(fields[2]) else{return skipped("HTTPS 响应异常")}
                guard fields[1]==ip else{return skipped("目标地址不符")}
                if ["200","204","301","302","307","308"].contains(fields[0]) {ms=seconds*1000}
            }
        }
        guard path()==before,!Task.isCancelled,Date()<=plan.validUntil,(0..<10).contains(Date().timeIntervalSince(start)) else{return skipped("路径复核未通过")}
        if let ms, !ms.isFinite || ms<0 || ms>6000 {return skipped("耗时无效")}
        return .sample(PathSample(plan:plan,target:target,ip:ip,interface:before.device,at:Date(),milliseconds:ms,transport:transport))
    }
}

// Bound a numeric TCP handshake to the already verified interface. A
// successful connection is a TCP timing, never an ICMP RTT. No SSH login,
// payload, credentials, or discovery of other ports is performed.
enum GatewayTCPProbe {
    static func connect(_ ip:String,_ device:String,_ port:UInt16)->Double? {
        #if RENDER
        return nil
        #else
        guard !Task.isCancelled,port>0,!ip.utf8.contains(0),!device.utf8.contains(0) else{return nil}
        var address=sockaddr_in()
        address.sin_len=UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family=sa_family_t(AF_INET)
        address.sin_port=port.bigEndian
        guard inet_pton(AF_INET,ip,&address.sin_addr)==1 else{return nil}
        var index=device.withCString{if_nametoindex($0)}
        guard index != 0 else{return nil}
        let fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)
        guard fd>=0 else{return nil}
        defer {Darwin.close(fd)}
        guard setsockopt(fd,IPPROTO_IP,IP_BOUND_IF,&index,socklen_t(MemoryLayout<UInt32>.size))==0,
              fcntl(fd,F_SETFL,O_NONBLOCK)==0 else{return nil}
        let start=DispatchTime.now().uptimeNanoseconds
        let result=withUnsafePointer(to:&address){p in
            p.withMemoryRebound(to:sockaddr.self,capacity:1){Darwin.connect(fd,$0,socklen_t(MemoryLayout<sockaddr_in>.size))}
        }
        if result != 0 {
            guard errno==EINPROGRESS else{return nil}
            var event=pollfd(fd:fd,events:Int16(POLLOUT),revents:0)
            guard poll(&event,1,1500)==1,!Task.isCancelled else{return nil}
            var status:Int32=0
            var length=socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd,SOL_SOCKET,SO_ERROR,&status,&length)==0,status==0 else{return nil}
        }
        return Double(DispatchTime.now().uptimeNanoseconds-start)/1_000_000
        #endif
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
