import Foundation
import Darwin
import CryptoKit

enum NetMode: String, Codable, CaseIterable, Identifiable {
    case auto, direct, split, full
    var id: Self { self }
    var title: String { switch self {
    case .auto: "自动切换"; case .direct: "本地直连"; case .split: "智能分流"; case .full: "全量出口"
    }}
    var detail: String { switch self {
    case .auto: "在 Base Network 使用本地网关，离开后自动启用智能分流。"
    case .direct: "互联网使用当前网络，仍可通过 Tailscale 访问已授权的设备。"
    case .split: "异地时国内 IPv4 走当地网关，其余公网流量交给远端出口。"
    case .full: "将公网流量全部送到远端出口，包括国内网站。"
    }}
}

struct Profile: Codable, Equatable {
    var mode: NetMode = .auto
    var officeGateway = "192.168.50.2"
    var officeMAC = "02:00:00:00:50:01"
    var officeCIDR = "192.168.50.0/24"
    var exitIP = "100.101.102.1"
    var exitID = "nExampleGateway"
    var autoSync = true
    var syncHours = 6
    var fallback = false
    var failures = 3
    var retrySeconds = 90
    var lanEnabled = true
    var viaOffice: [String] = []
}

struct Node: Identifiable, Equatable {
    var id: String
    var name: String
    var ip: String
    var online: Bool
    var isExit: Bool
    var offers: [String]
    var path: String
}
// IP addresses, tunnel names, leases and rule serials are observations.
// Only a verified physical identity and a saved choice define the policy.
struct NetworkDecision:Equatable {
    let mac,prefix,local,peer,peerIP,role,policy:String
    let home:Bool
    var mode:NetMode? {
        switch policy {
        case "auto","split":return home ? .direct:.split
        case "direct":return .direct
        case "full":return .full
        default:return nil
        }
    }
    init?(_ r:Reading) {
        guard let p=r.genericProfile,p.matchesNetwork(r),
              let location=p.profileLocation,["base","away","conflict"].contains(location),
              let local=p.deviceId,!local.isEmpty,local==r.tailnet.local?.id,let peer=p.profileExitId,!peer.isEmpty,
              let ip=p.profileExitIPv4,IPv4Prefix.address(ip) != nil,
              let role=p.profileRole,let policy=p.profileMode,
              ["auto","split","full","direct","preserve-exit"].contains(policy),
              p.profileRevision != nil else{return nil}
        mac=r.mac;prefix=r.physicalPrefix;home=location=="base"
        self.local=local;self.peer=peer;peerIP=ip;self.role=role;self.policy=policy
    }
    func sameNetwork(as other:Self)->Bool {
        mac==other.mac && prefix==other.prefix && local==other.local && home==other.home
    }
    func samePublisher(as other:Self)->Bool {
        peer==other.peer && peerIP==other.peerIP && role==other.role
    }
}

struct Reading {
    #if RENDER
    // Offline snapshots can freeze evidence ages without changing expiry rules.
    static var fixtureTime:Date?
    #endif
    static var evidenceTime:Date {
        #if RENDER
        if let fixtureTime {return fixtureTime}
        #endif
        return Date()
    }
    var physicalPrefix=""
    var tailnet=Tailnet()
    var localLink=LocalLink()
    private var siteLink = "等待网络"
    var link:String {
        get {
            guard let profile=genericProfile else{return siteLink}
            if profile.profileStatus=="location-only" {
                guard profile.matchesPhysical(self) else{return "识别中"}
            } else if !profile.saved { return profile.profileStatus=="unbound" ? siteLink:"识别中" }
            guard profile.profileStatus=="location-only" || profile.matchesNetwork(self) else{return "识别中"}
            switch profile.profileLocation {
            case "base" where profile.canTrustEntrance || profile.profileStatus=="location-only":return "Base Network"
            case "away":return "外部网络"
            case "conflict":return "网段冲突"
            default:return "识别中"
            }
        }
        set {siteLink=newValue}
    }
    var device = "—"
    var gateway = "—"
    var mac = ""
    var here = "—"
    var tsIP = "—"
    var running = false
    var online = false
    var worker = false
    var userEnabled = false
    var version = "loading"
    var paused = false
    var branch = "—"
    var subnet = "—"
    var internet = "—"
    var internet6 = "—"
    var public6 = "—"
    // Presentation context only. Never reuse it as current authorization.
    var decision:NetworkDecision?
    enum PublicBranch:Hashable,Sendable {case domestic,foreign}
    struct RouteConflict:Hashable,Sendable {
        static let addressLimit=4
        let target:ProbePlan.Target
        let branch:PublicBranch
        let ip:String
        let viaExit:Bool
    }
    var conflicts=[RouteConflict:Date]()
    var routeFaults:Set<PublicBranch> {Set(conflicts.keys.map(\.branch))}
    var publicPathConflict:Bool {!conflicts.isEmpty}
    // Eligibility for a fresh route check still requires all other live
    // evidence. A previous mismatch must never block its own verification.
    var forPathCheck:Reading {
        var check=self
        check.conflicts=[:]
        return check
    }
    var branchGateway = ""
    var defaultGateway = ""
    var exit = ""
    // An unreadable status is distinct from a confirmed release.
    var confirmedExit:String? {
        guard tailnet.local?.online==true,tailnet.local?.id==genericProfile?.deviceId,
              tailnet.routingUnambiguous else{return nil}
        switch tailnet.exitState {
        case .inactive:return exit.isEmpty ? "":nil
        case .active,.selected,.unreachable:
            guard let peer=tailnet.exit,peer.id==exit,!peer.ipv4.isEmpty else{return nil}
            return peer.id+"|"+peer.ipv4
        default:return nil
        }
    }
    var exitName = ""
    var stateLine = ""
    var total = 0
    var managed = 0
    var listDate: Date?
    var rules: [String] = []
    var nodes: [Node] = []
    var dns = "—"
    var stamp: Date?
    var report = ""
    var testTime: Date?
    var testing = false
    var configProblem = false
    var genericProfile:GenericProfileStatus?
    var split: Bool {
        if let profile=genericProfile, profile.saved {return profile.runtime(in:self) == .split}
        return decision==nil && !exit.isEmpty && managed > 0 && branch == device && usingExit
    }
    var isOffice: Bool { link == "Base Network" }
    // A configured gateway can be online without carrying this Mac's traffic.
    func exitPeer(_ profile:Profile) -> TailDevice? {
        guard tailnet.exitState == .inactive else{return tailnet.exit}
        let candidates=tailnet.devices.filter{!$0.isLocal && $0.exitCapable}
        return candidates.first{$0.id==profile.exitID && $0.ipv4==profile.exitIP} ?? candidates.first
    }
    func fresh(at now:Date=Reading.evidenceTime)->Bool {
        stamp.map{(0...90).contains(now.timeIntervalSince($0))} == true
    }
    var usingExit:Bool {usingExit(at:Self.evidenceTime)}
    func usingExit(at now:Date)->Bool {
        fresh(at:now) && tailnet.exitState == .active && internet.hasPrefix("utun") && internet == tailnet.tunnel
    }
    var exitDisplay:String {
        if stamp != nil && !fresh() {return "状态待刷新"}
        switch tailnet.exitState {
        case .inactive:return "未启用"
        case .active:return usingExit ? "使用中":"已选择"
        case .selected:return "已选择"
        case .unreachable:return "节点离线"
        case .disconnected:return "未连接"
        case .unknown:return tailnet.state == .checking || tailnet.state == .starting ? "读取中":"状态未知"
        }
    }
    var displayWarnings:Int {
        // The subnet section already reports this exact notice during office direct access.
        let expected=isOffice && tailnet.exitState == .inactive && internet==device && device != "—" && tailnet.declinedRouteNotice
        return max(0,tailnet.warnings - (expected ? 1:0))
    }
    var isCurrent: Bool { version == "current" }
    var generationLabel: String {
        switch version { case "readonly": "未绑定"; case "current": "图形版"; case "legacy": "原有服务"; case "missing": "未安装"; case "loading": "正在读取"; default: "版本未知" }
    }
    var runtime:GenericProfileStatus.Runtime {
        guard let p=genericProfile,p.saved else{return .unconfirmed}
        return p.runtime(in:self)
    }
    var manualSelection:Bool {
        guard let p=genericProfile,p.saved,p.agentFresh(),p.ownedExit != true else{return false}
        return p.agentState=="respect-manual" || p.profileMode=="preserve-exit"
    }
    var actualMode:NetMode? {runtime.mode}
    var exitSummary:String {
        if usingExit,let peer=tailnet.exit {return "出口节点  ·  "+peer.name+"  ·  "+peer.ip}
        if actualMode == .direct {return "本地网关  ·  "+gateway}
        return "出口路径  ·  待确认"
    }
    var locationSummary:String {
        switch runtime {
        case .switching,.releasing:return "切换中"
        case .degraded:return "路径异常 · 自动重试中"
        default:break
        }
        if isOffice {return "位于 Base Network"}
        if lanConflict {return "网关或网段冲突 · 内网受限"}
        if link == "外部网络" {return "位于外部网络"}
        return "网络位置识别中"
    }
    var overviewLocation:String {
        if let p=genericProfile,p.profileLocation=="waiting",p.locationReason != nil {return p.locationDetail}
        if let p=genericProfile,p.canTrustEntrance,p.trustedSampleCount==0,p.profileLocation=="waiting" {
            return "位置待确认 · 缺少 Base 可信入口"
        }
        return locationSummary
    }
    var lanConflict:Bool {link=="网段冲突"}
    // A missing read cannot grant LAN access or resolve a prior conflict.
    // The signed LAN list bounds this set. Store supplies only the same decision.
    private enum LANFault {case prefix,router(String,UInt64?)}
    private var lanConflicts=[String:LANFault]()
    mutating func retainLANConflicts(from prior:Reading?,confirmed:Bool) {
        lanConflicts=prior?.lanConflicts ?? [:]
        guard confirmed,let p=genericProfile,let cidrs=p.profileLan else{return}
        let allowed=Set(cidrs)
        lanConflicts=lanConflicts.filter{allowed.contains($0.key)}
        for cidr in cidrs {
            // A disputed router can disappear from inspect without a change
            // to the signed identity. Its prefix alone cannot clear that fault.
            if case let .router(ip,revision)=lanConflicts[cidr] {
                if let router=p.trustedRouter,let lan=p.routerLan,router != ip || lan != cidr {
                    lanConflicts[cidr]=nil
                }else if p.trustedRouter==nil,let revision,let current=p.identityRevision,current != revision {
                    lanConflicts[cidr]=nil
                }
            }
            switch liveLANState(cidr,profile:p) {
            case .conflict,.overlap:
                if let router=p.trustedRouter,p.routerLan==cidr {
                    lanConflicts[cidr] = .router(router,p.identityRevision)
                }else if lanConflicts[cidr]==nil {lanConflicts[cidr] = .prefix}
            case .verified:lanConflicts[cidr]=nil
            default:break
            }
        }
    }
    private func liveLANState(_ cidr:String,profile p:GenericProfileStatus)->Tailnet.LANEvidence {
        if p.profileLocation=="conflict" {
            guard let local=IPv4Prefix(physicalPrefix),let authorized=IPv4Prefix(cidr),
                  local.overlaps(authorized) else{return .unknown}
            return .overlap
        }
        guard p.profileLocation=="away",let peer=p.profileExitId,let ip=p.profileExitIPv4,
              let local=p.deviceId,local==tailnet.local?.id else{return .unknown}
        let state=tailnet.lanEvidence(cidr,peerID:peer,peerIP:ip,via:tailnet.tunnel)
        // A default interface is expected when the subnet wasn't received.
        // Only compare the router lookup against a proven installed path.
        guard state == .verified else{return state}
        guard p.trustedRouter != nil,p.routerLan==cidr else{
            if case .router=lanConflicts[cidr] {return .unknown}
            return .verified
        }
        guard !subnet.isEmpty,subnet != "—" else{return .unknown}
        return subnet==tailnet.tunnel ? .verified:.conflict
    }
    private func lanState(_ cidr:String,matched:GenericProfileStatus?)->Tailnet.LANEvidence {
        let state=matched.map{liveLANState(cidr,profile:$0)} ?? .unknown
        return state == .unknown && lanConflicts[cidr] != nil ? .pendingConflict:state
    }
    var lanEvidence:[(cidr:String,state:Tailnet.LANEvidence)] {
        guard let p=genericProfile,let cidrs=p.profileLan else{return []}
        let matched=p.matchesNetwork(self) ? p:nil
        if matched?.profileLocation=="base" {return []}
        return cidrs.map{($0,lanState($0,matched:matched))}
    }
    var lanDetail:String {
        lanEvidence.map{$0.cidr+" "+$0.state.rawValue}.joined(separator:"，")
    }
    func lanStatus(_ cidr:String)->String {
        guard let p=genericProfile,p.profileLan?.contains(cidr)==true else{return "待确认"}
        if isOffice && cidr==physicalPrefix && subnet==device {return "Base 本地网络"}
        return lanState(cidr,matched:p.matchesNetwork(self) ? p:nil).rawValue
    }
    var receivedLAN:[String] {lanEvidence.compactMap{$0.state == .verified ? $0.cidr:nil}}
    var verifiedLAN:Bool {!receivedLAN.isEmpty}
    var hasRemoteLAN:Bool {
        guard let p=genericProfile,p.matchesNetwork(self),p.profileLocation=="away",
              p.trustedSampleCount != 0,p.deviceId==nil || p.deviceId==tailnet.local?.id,
              let cidr=p.routerLan,p.profileLan?.contains(cidr)==true,let router=p.trustedRouter,
              let peer=p.profileExitId,let ip=p.profileExitIPv4 else{return false}
        return tailnet.authorizedRouter(router,cidr:cidr,peerID:peer,peerIP:ip,via:subnet)
    }
    // Only actualMode can light a card. A preference needs a qualifier until verified.
    private var expectedMode:NetMode? {
        if let decision {return decision.mode}
        switch genericProfile?.profileMode {
        case "direct":return .direct
        case "full":return .full
        case "split","auto":return isOffice ? .direct:link=="外部网络" ? .split:nil
        default:return nil
        }
    }
    var overviewStatus:String? {
        guard actualMode==nil else{return nil}
        if publicPathConflict {return manualSelection ? "公网路径不符 · 保留手动选择":"公网路径不符"}
        guard genericProfile?.saved==true else{return nil}
        if runtime == .switching || runtime == .releasing {return runtime.rawValue}
        if usingExit,defaultGateway != gateway,tailnet.exit != nil {
            let path=branch==internet && branchGateway != gateway ? "当前公网经出口":"默认路由经出口"
            return runtime == .manual ? path+" · 保留手动选择":path
        }
        if runtime == .manual {return "保留手动选择 · 公网路径待确认"}
        if runtime == .degraded {return "出口或分流异常"}
        return nil
    }
    var overviewTitle:String {
        guard let p=genericProfile,p.saved else{
            if let mode=decision?.mode {return mode.title+"待确认"}
            return headline
        }
        if let actualMode {return actualMode.title}
        guard let expectedMode else{return runtime == .degraded ? "网络路径异常":"网络模式待确认"}
        switch runtime {
        case .manual,.degraded:return expectedMode.title+"未生效"
        case .switching,.releasing:return expectedMode.title+"切换中"
        case .waiting where expectedMode == .split && p.routesCleared==true:return "智能分流未生效"
        default:return expectedMode.title+"待确认"
        }
    }
    var headline: String {
        if genericProfile?.profileStatus=="location-only" {return "网络模式待确认"}
        if genericProfile?.saved == true {
            switch runtime {
            case .manual:return "手动出口管理"
            case .degraded:return "网络路径异常"
            case .releasing,.switching:return "正在切换"
            default:return actualMode?.title ?? "网络模式待确认"
            }
        }
        if decision != nil || version=="readonly" {return "网络模式待确认"}
        guard stamp != nil else { return "正在读取网络" }
        guard fresh() else {return "网络状态待刷新"}
        if device == "—" {return "等待网络连接"}
        if !exit.isEmpty {
            if tailnet.exitState == .unreachable {return "出口节点离线"}
            if !usingExit {return "正在切换出口"}
            return split ? "智能分流" : "正在使用出口节点"
        }
        if internet==device {return isOffice ? "Base Network 直连":"本地直连"}
        return "其他网络路径"
    }
    var autoStatus: String {
        if let profile=genericProfile, profile.saved {return profile.runtime(in:self).rawValue}
        if stamp == nil { return "正在读取" }
        if version=="readonly" { return "只读模式" }
        if testing { return "验收中" }
        if paused { return "自动切换已暂停" }
        if !running { return "用户服务未运行" }
        if !online { return "Tailscale 未连接" }
        if tailnet.exitState == .unreachable {return "出口不可用"}
        if !exit.isEmpty && !usingExit {return "正在确认出口"}
        return "已连接"
    }
    var good: Bool {
        if genericProfile?.profileStatus=="location-only" {return false}
        if let profile=genericProfile, profile.saved {return profile.runtime(in:self).ready}
        return decision==nil && fresh() && running && online && !paused && !testing && device != "—" && (exit.isEmpty || usingExit)
    }
}

struct Notice: LocalizedError {
    let text: String
    init(_ s: String) { text = s }
    var errorDescription: String? { text }
}

// A log row retains its source and unmodified line for search/export. Only
// recognized timestamps become a separate visual field; unknown text is intact.
enum RuntimeLogSource: Int, CaseIterable, Sendable {
    case agent=1, installation=2, worker=3, diagnostic=4
    var title:String {
        switch self {case .agent:"自动切换";case .installation:"安装验收";case .worker:"路由服务";case .diagnostic:"本次诊断"}
    }
}

struct RuntimeLogRow: Equatable, Sendable {
    let source:RuntimeLogSource
    let raw:String
    var timestamp:String? {
        guard let end=raw.range(of:#"^\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?=\s|$)|^\d{2}:\d{2}:\d{2}(?=\s|$)"#,options:.regularExpression) else{return nil}
        return String(raw[end])
    }
    var message:String {
        guard let stamp=timestamp else{return raw}
        let value=String(raw.dropFirst(stamp.count)).trimmingCharacters(in:.whitespaces)
        return value.isEmpty ? raw : value
    }
    var hasWarningTerm:Bool {["fail","killed","error","超时","失败","异常"].contains{raw.localizedCaseInsensitiveContains($0)}}
    var sortTimestamp:String? {
        guard let stamp=timestamp,stamp.count==19 else{return nil}
        return stamp.replacingOccurrences(of:"/",with:"-").replacingOccurrences(of:"T",with:" ")
    }
}
enum RuntimeLogCatalog {
    static let limit=500
    static func timestamp(_ date:Date,timeZone:TimeZone = .current)->String {
        String(ISO8601DateFormatter.string(from:date,timeZone:timeZone,formatOptions:[.withFullDate,.withTime,.withSpaceBetweenDateAndTime,.withColonSeparatorInTime]).prefix(19))
    }
    static func rows(_ sources:[RuntimeLogSource:String])->[RuntimeLogRow] {
        let records=RuntimeLogSource.allCases.flatMap{source in
            (sources[source] ?? "").split(whereSeparator:\.isNewline).reversed().prefix(limit).map{RuntimeLogRow(source:source,raw:String($0))}
        }
        return recent(records)
    }
    static func recent(_ records:[RuntimeLogRow])->[RuntimeLogRow] {
        records.enumerated().map{(offset:$0.offset,element:$0.element,stamp:$0.element.sortTimestamp)}.sorted{a,b in
            switch(a.stamp,b.stamp){
            case let (x?,y?) where x != y:return x>y
            case (_?,nil):return true
            case (nil,_?):return false
            default:return a.offset<b.offset
            }
        }.map(\.element)
    }
    static func category(_ records:[RuntimeLogRow],type:Int)->[RuntimeLogRow] {
        Array(records.filter{type==0 || $0.source.rawValue==type}.prefix(limit))
    }
    static func exportText(_ records:[RuntimeLogRow])->String {
        records.map{"[\($0.source.title)] \($0.raw)"}.joined(separator:"\n")
    }
    static func matching(_ records:[RuntimeLogRow],query:String)->[RuntimeLogRow] {
        let term=query.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !term.isEmpty else{return records}
        return records.filter{$0.raw.localizedCaseInsensitiveContains(term) || $0.source.title.localizedCaseInsensitiveContains(term)}
    }
}

enum Local {
    static let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/roamfin/auto",isDirectory:true)
    static let profileDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/roamfin/profile-v1",isDirectory:true)
    static let ts = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    static let fm = FileManager.default
    static func path(_ s:String)->URL { dir.appendingPathComponent(s) }
    static func resource(_ s:String) -> URL { (Bundle.main.resourceURL ?? Bundle.main.bundleURL).appendingPathComponent(s) }
    static var agent: String { resource("agent-v2").path }
    static func info(_ file:URL)->Date? { try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate }
    static func exists(_ file:URL) -> Bool { fm.fileExists(atPath:file.path) }

    static func call(_ file:String, _ args:[String], stdin:Data?=nil, timeout:Double=5, process p:Process=Process()) throws -> (Int32,String) {
        let output=Pipe(), inp=Pipe()
        var environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","HOME":NSHomeDirectory(),"TAILSCALE_BE_CLI":"1"]
        let identityCommand = file==resource("roamfinctl").path && ["init-admin","refresh-identity","management-aliases","trust-sample"].contains(args.first ?? "")
        if file==resource("roamfinctl").path, let action=args.first, action.hasPrefix("gateway-") || action=="inspect-gateway" || identityCommand, let sock=ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"] {environment["SSH_AUTH_SOCK"]=sock}
        p.environment=environment
        p.executableURL=URL(fileURLWithPath:file);p.arguments=args
        p.standardOutput=output
        p.standardError = file==agent || identityCommand ? output : FileHandle.nullDevice
        p.standardInput = stdin == nil ? FileHandle.nullDevice : inp
        try p.run()
        let timer=DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline:.now()+timeout,execute:timer)
        defer{timer.cancel()}
        if let stdin {
            DispatchQueue.global().async {
                try? inp.fileHandleForWriting.write(contentsOf:stdin)
                try? inp.fileHandleForWriting.close()
            }
        }
        let bytes=output.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus,String(decoding:bytes,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines))
    }
    static func output(_ exe:String,_ args:[String]) -> String {
        guard let (code,s)=try? call(exe,args),code==0 else {return ""}
        return s
    }
    static func lastLines(_ url:URL,limit:UInt64=96*1024) -> String {
        guard let h=try? FileHandle(forReadingFrom:url) else{return ""}
        defer{try? h.close()}
        guard let end=try? h.seekToEnd() else{return ""}
        try? h.seek(toOffset:end>limit ? end-limit : 0)
        return String(decoding:(try? h.read(upToCount:Int(limit))) ?? Data(),as:UTF8.self)
    }
    static func job(_ service:String)->Bool {
        output("/bin/launchctl",["print",service]).split(separator:"\n").contains{ $0.trimmingCharacters(in:.whitespaces)=="state = running" }
    }
    static func field(_ text:String, _ key:String) ->String? {
        for line in text.components(separatedBy:.newlines) {
            let fields=line.split(whereSeparator:\.isWhitespace)
            if fields.count>=2 && fields.first==Substring(key) {return String(fields.last!)}
        }
        return nil
    }
    static func iface(_ ip:String)->String { field(output("/sbin/route",["-n","get",ip]),"interface:") ?? "—" }
    static func canonical(_ mac:String)->String {
        let words=mac.split(separator:":",omittingEmptySubsequences:false)
        guard words.count==6 && words.allSatisfy({(1...2).contains($0.count) && $0.allSatisfy{ $0.isASCII && $0.isHexDigit }}) else{return ""}
        let octets=words.compactMap{UInt8($0,radix:16)}
        return octets.count==6 ? octets.map{String(format:"%02x",$0)}.joined(separator:":") : ""
    }
    // Darwin can display either the link address or no gateway for a
    // directly connected neighbor. An IP next hop is never a direct route.
    static func directNeighbor(_ route:String,mac:String)->Bool {
        let rows=route.split(separator:"\n").map{$0.split(whereSeparator:\.isWhitespace)}
        guard rows.filter({$0.first=="interface:"}).count==1,
              rows.filter({$0.first=="flags:"}).count==1,
              let flags=Local.field(route,"flags:"),flags.first=="<",flags.last==">" else{return false}
        let names=Set(flags.dropFirst().dropLast().split(separator:",").map(String.init))
        guard names.contains("UP"),names.isDisjoint(with:["GATEWAY","REJECT","BLACKHOLE","LOCAL"]) else{return false}
        let hops=rows.filter{$0.first=="gateway:"}
        if hops.isEmpty {return true}
        guard hops.count==1,hops[0].count==2 else{return false}
        let hop=String(hops[0][1])
        return Local.canonical(hop)==mac || (hop.hasPrefix("link#") && (UInt32(hop.dropFirst(5)) ?? 0)>0)
    }
    static func defaultMatches(_ table:String,gateway:String,device:String)->Bool {
        var found=false
        for line in table.split(separator:"\n") {
            let f=line.split(whereSeparator:\.isWhitespace)
            guard f.count>=4,f[0]=="default",f[3].hasPrefix("en"),f[2].contains("U") else{continue}
            guard f[1]==gateway,f[3]==device,f[2].contains("G"),!f[2].contains("R"),!f[2].contains("B") else{return false}
            found=true
        }
        return found
    }
    static func gatewayMAC(_ text:String,gateway:String,device:String)->String {
        var mac=""
        for line in text.split(separator:"\n") {
            let f=line.split(whereSeparator:\.isWhitespace)
            guard f.count>=6,f[1]=="("+gateway+")",f[2]=="at",f[4]=="on",f[5]==device else{continue}
            let value=canonical(String(f[3]))
            guard !value.isEmpty,mac.isEmpty || value==mac else{return ""}
            mac=value
        }
        return mac
    }
    static func onLinkPrefix(_ text:String,source:String,gateway:String)->String {
        guard let gw=IPv4Prefix.address(gateway),source != gateway else{return ""}
        var prefix=""
        for line in text.split(separator:"\n") {
            let f=line.split(whereSeparator:\.isWhitespace)
            guard f.first=="inet" else{continue}
            guard f.count>=4,f[2]=="netmask",f[3].hasPrefix("0x"),
                  let mask=UInt32(f[3].dropFirst(2),radix:16),let ip=IPv4Prefix.address(String(f[1])) else{return ""}
            let bits=mask.nonzeroBitCount
            guard mask==UInt32.max << (32-bits) else{return ""}
            let base=ip & mask
            guard gw & mask == base else{continue}
            guard (1...30).contains(bits),prefix.isEmpty,f[1]==source,gw != base,gw != base | ~mask,
                  ip != base,ip != base | ~mask else{return ""}
            prefix=[24,16,8,0].map{String((base >> $0) & 255)}.joined(separator:".")+"/\(bits)"
        }
        return prefix
    }
    typealias Output = (String,[String])->String
    static func inspect(_ settings:Profile,generic:GenericProfileStatus?=nil,healthOf previous:Reading?=nil,
                        output:Output=Local.output) -> Reading {
        #if RENDER
        precondition(previous != nil,"fixtures cannot read service state")
        #endif
        var r=Reading()
        r.genericProfile=generic
        let bound=ServiceController.canManage
        if let previous {
            r.version=previous.version;r.userEnabled=previous.userEnabled
            r.running=previous.running;r.worker=previous.worker
            r.paused=previous.paused;r.testing=previous.testing;r.stateLine=previous.stateLine
            r.configProblem=previous.configProblem
        }else{
            r.version=bound ? ServiceController.generation() : "readonly"
            r.userEnabled=bound && ServiceController.enabled()
            r.running=job("gui/\(getuid())/io.github.tiezbro.roamfin.agent")
            r.worker=job("system/io.github.tiezbro.roamfin.routes")
            r.paused=exists(path("pause"))
            r.testing=info(path("testing")).map{ Date().timeIntervalSince($0)<90 } ?? false
            r.stateLine=lastLines(path("status")).trimmingCharacters(in:.whitespacesAndNewlines).split(separator:" ",maxSplits:1).last.map(String.init) ?? ""
        }
        let table=output("/usr/sbin/netstat",["-rn","-f","inet"])
        for line in table.split(separator:"\n") {
            let fields=line.split(whereSeparator:\.isWhitespace)
            guard fields.count>=4 else{continue}
            if fields[0]=="default" && fields[3].hasPrefix("en") && fields[2].contains("U") && r.device=="—" {
                r.gateway=String(fields[1]); r.device=String(fields[3])
            }
            if fields[2].contains("1") && fields[2].contains("2") && fields[1]==Substring(r.gateway) {r.managed+=1}
        }
        if r.device != "—" {
            let result=output("/usr/sbin/arp",["-n",r.gateway])
            r.mac=gatewayMAC(result,gateway:r.gateway,device:r.device)
            let ip=output("/usr/sbin/ipconfig",["getifaddr",r.device])
            r.here=ip.isEmpty ? "—" : ip
            if generic != nil && defaultMatches(table,gateway:r.gateway,device:r.device) {
                r.physicalPrefix=onLinkPrefix(output("/sbin/ifconfig",[r.device]),source:r.here,gateway:r.gateway)
            }
            if !bound {r.link="未绑定 Base Network"}
            else if settings.officeGateway==r.gateway && r.mac.isEmpty {r.link="识别中"}
            else { r.link = settings.officeGateway==r.gateway && canonical(settings.officeMAC)==r.mac ? "Base Network":"外部网络" }
        }
        let current=output("/sbin/route",["-n","get","default"])
        r.internet=field(current,"interface:") ?? "—"
        r.defaultGateway=field(current,"gateway:") ?? ""
        r.internet6=field(output("/sbin/route",["-n","get","-inet6","default"]),"interface:") ?? "—"
        if let generic,generic.saved {
            // Route lookups only. Full must remain verifiable without a rule cache.
            let full=generic.profileMode=="full"
            if full {r.public6=field(output("/sbin/route",["-n","get","-inet6","2606:4700:4700::1111"]),"interface:") ?? "—"}
            if let sample=generic.ruleSample ?? (full ? "1.1.1.1":nil),
               full || (generic.ruleExpires ?? 0)>Int64(Reading.evidenceTime.timeIntervalSince1970) {
                let route=output("/sbin/route",["-n","get",sample])
                r.branch=field(route,"interface:") ?? "—"
                r.branchGateway=field(route,"gateway:") ?? ""
            }
            if let router=generic.trustedRouter, generic.canTrustEntrance {
                let route=output("/sbin/route",["-n","get",router])
                if generic.profileLocation != "base" || (router==r.gateway && generic.routerLan==r.physicalPrefix && directNeighbor(route,mac:r.mac)) {
                    r.subnet=field(route,"interface:") ?? "—"
                }
            }
        }else{
            r.branch=field(output("/sbin/route",["-n","get","180.101.49.44"]),"interface:") ?? "—"
            let first=settings.officeCIDR.split(separator:"/").first.map(String.init) ?? ""
            if bound && !first.isEmpty {r.subnet=field(output("/sbin/route",["-n","get",first]),"interface:") ?? "—"}
        }
        if let previous,previous.device==r.device,previous.mac==r.mac,previous.physicalPrefix==r.physicalPrefix {
            r.dns=previous.dns;r.localLink=previous.localLink
            r.testTime=previous.testTime;r.report=previous.report
            r.total=generic?.ruleCount ?? 0;r.managed=generic?.routeCoverage?.managed ?? 0
        }else{
            #if !RENDER
            let dns=output("/usr/sbin/scutil",["--dns"])
            r.dns=field(dns,"nameserver[0]") ?? "—"
            if let generic,generic.saved {
                r.total=generic.ruleCount ?? 0;r.managed=generic.routeCoverage?.managed ?? 0
            }else{
                r.listDate=info(path("cn4.txt"))
                r.rules=lastLines(path("cn4.txt"),limit:400000).split(separator:"\n").map(String.init)
                r.total=r.rules.count
            }
            let file=path("install-verify.log")
            r.testTime=info(file)
            if let ln=lastLines(file).split(separator:"\n").last {
                r.report=ln.hasSuffix("acceptance PASS") ? "通过":(ln.hasSuffix("acceptance FAIL") ? "未通过":"未完成")
            }
            r.localLink=LocalLink.read(device:r.device,resolvers:dns)
            #endif
        }
        r.tailnet = tailnetSnapshot(routes:table,output:output)
        r.online=r.tailnet.state == .running
        if let ip=r.tailnet.local?.ip, !ip.isEmpty {r.tsIP=ip}
        if let x=r.tailnet.exit {r.exit=x.id;r.exitName=x.name}
        else if r.tailnet.unlistedExit {r.exit="other";r.exitName="其他出口"}
        // Only gateways belong in the office configuration picker. The Tailscale
        // page uses the full list, including ordinary peers such as Example VM.
        for p in r.tailnet.devices where !p.isLocal && !p.ipv4.isEmpty && (p.exitCapable || p.id==(generic?.profileExitId ?? settings.exitID)) {
            r.nodes.append(Node(id:p.id,name:p.name,ip:p.ipv4,online:p.online,isExit:p.exitCapable,offers:p.allowed,path:p.path))
        }
        r.stamp=Reading.evidenceTime
        return r
    }
    static func tailnetSnapshot(routes:String,output:Output) -> Tailnet {
        #if !RENDER
        guard fm.isExecutableFile(atPath:ts) else{return Tailnet(state:.missing)}
        #endif
        let nc=output("/usr/sbin/scutil",["--nc","status","Tailscale"])
        guard nc.hasPrefix("Connected") else {
            return Tailnet(state:nc.hasPrefix("Connecting") ? .starting : nc.hasPrefix("Disconnected") ? .stopped : .unavailable)
        }
        let data=Data(output(ts,["status","--json"]).utf8)
        // Avoid 'debug prefs', which also contains fields we never display.
        func preference(_ key:String)->Bool? {
            let raw=output(ts,["get","--json",key])
            return (try? JSONDecoder().decode([String:Bool].self,from:Data(raw.utf8)))?[key]
        }
        let tunnel=field(output("/sbin/route",["-n","get","100.100.100.100"]),"interface:") ?? "—"
        let v6=output("/usr/sbin/netstat",["-rn","-f","inet6"])
        return Tailnet.parse(data,routes:routes+"\n"+v6,acceptRoutes:preference("accept-routes"),
                             acceptDNS:preference("accept-dns"),via:tunnel)
    }
    static func validated(_ profile:Profile) throws -> Profile {
        let raw=try JSONEncoder().encode(profile)
        let (code,result)=try call(agent,["validate"],stdin:raw)
        guard code==0 else{throw Notice(String(result.prefix(180)))}
        return try JSONDecoder().decode(Profile.self,from:Data(result.utf8))
    }
    static func write(_ content:Data,to file:URL) throws {
        guard ServiceController.canManage else{throw Notice("当前为只读版本。")}
        let parent=file.deletingLastPathComponent()
        try fm.createDirectory(at:parent,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let temp=parent.appendingPathComponent(".msn-\(UUID().uuidString)")
        guard fm.createFile(atPath:temp.path,contents:content,attributes:[.posixPermissions:0o600]) else {throw Notice("无法创建配置文件。")}
        defer{try? fm.removeItem(at:temp)}
        guard Darwin.rename(temp.path,file.path)==0 else{throw Notice("无法保存更改，原有文件已保留。")}
    }
    static func save(_ settings:Profile,expected:Profile) throws {
        let file=path("settings.json")
        let value=try validated(settings)
        if exists(file){
            let data=try Data(contentsOf:file)
            guard let actual=try? JSONDecoder().decode(Profile.self,from:data),actual==expected else {throw Notice("设置在其他位置发生了变化，请刷新后重新编辑。")}
            try write(data,to:dir.appendingPathComponent("settings-backups/\(Int(Date().timeIntervalSince1970))-\(UUID()).json"))
        }else if expected != Profile(){throw Notice("配置已移除，请刷新后重试。")}
        let encoder=JSONEncoder()
        encoder.outputFormatting=[.prettyPrinted,.sortedKeys]
        try write(encoder.encode(value),to:file)
    }
}

struct GenericProfileStatus: Decodable, Sendable {
    let protocolVersion: Int
    let profileStatus: String?
    let profileName: String?
    let profileMode: String?
    let profileRole: String?
    let profileRevision: UInt64?
    let profileFallback: Bool?
    let runtimeState: String?
    let agentState: String?
    let agentBuild: String?
    let takeoverOffer,pendingTakeover:String?
    let profileExitId:String?
    let profileExitIPv4:String?
    private let signedLAN:[String]?
    var saved:Bool {protocolVersion == 1 && profileStatus == "profile-saved"}
    var administrator:Bool {saved && profileRole == "administrator"}
    var canTrustEntrance:Bool {administrator || (saved && profileRole == "team-member")}
    var profileLan:[String]? {canTrustEntrance ? signedLAN:nil}
    let profileLocation:String?
    let identityDigest,locationReason,observedPrefix:String?
    struct ProposedBase: Decodable, Sendable {
        struct Pair: Decodable, Sendable { let gateway,mac:String; let tcpProbePort:UInt16? }
        struct Evidence: Decodable, Sendable { let routerPin,exitPin,probeRouter,probeLan:String? }
        let name,exitId,exitIPv4:String
        let lan:[String]
        let samples:[Pair]?
        let identity:Evidence?
        var details:String {
            let scope=lan.isEmpty ? "无":lan.joined(separator:"、")
            let pairs=(samples ?? []).map{$0.gateway+" · "+$0.mac+($0.tcpProbePort.map{" · TCP "+String($0)} ?? "")}
            let pins=[identity?.routerPin,identity?.exitPin].compactMap{$0}
            let target=["外部延迟探测 · "+(identity?.probeRouter ?? "自动（唯一可信入口）")+(identity?.probeLan.map{" · "+$0} ?? "")]
            return ([name+" · "+exitId+" · "+exitIPv4,"内网范围 · "+scope] + pairs + target + pins.map{"SSH SHA-256 · "+$0}).joined(separator:"\n")
        }
    }
    let proposedBase:ProposedBase?
    let locationObservedAt:Int64?
    let identityRevision:UInt64?
    let identityMissing:[String]?
    var locationDetail:String {
        switch locationReason {
        case "entrance-match":return "物理默认网关 MAC 与已授权网段匹配"
        case "disjoint-lan":return "物理网段与已确认的全部 Base 内网分离"
        case "shared-exit":return "仅共享出口，无 Base 内网权限"
        case "gateway-mismatch":return "网关 IP 相同，MAC 不同"
        case "prefix-mismatch":return "网关 MAC 匹配，物理网段不符"
        case "lan-overlap":return "网段重叠，未匹配可信网关"
        case "entrance-ambiguous":return "当前网段有重复的网关 MAC，请重新核对入口"
        case "entrance-missing":return "当前网段缺少 Base 可信入口"
        case "lan-incomplete":return "尚未确认完整的 Base 内网范围"
        case "physical-settling":return "等待两次一致的物理网络采样"
        case "physical-unavailable":return "未取得可核对的物理网关和网段"
        case "identity-invalid":return "身份档案无效或待重新核验"
        default:return "等待后台核对身份档案与物理网络"
        }
    }
    let deviceId:String?
    let trustedSampleCount:Int?
    struct DirectRules:Decodable,Sendable {
        let values:[IPv4Prefix]
        init(from decoder:Decoder) throws {
            var list=try decoder.unkeyedContainer()
            var prefixes=[IPv4Prefix]()
            while !list.isAtEnd {
                let text=try list.decode(String.self)
                guard let prefix=IPv4Prefix(text),(8...32).contains(prefix.bits) else{
                    throw DecodingError.dataCorruptedError(in:list,debugDescription:"Invalid direct prefix")
                }
                prefixes.append(prefix)
            }
            values=prefixes
        }
    }
    let ruleCacheKey,workerRuleDigest:String?
    let workerRuleRevision:UInt64?
    let workerRulesApplied:Bool?
    private(set) var ruleDigest:String?
    private(set) var ruleRevision:UInt64?
    private(set) var ruleCount:Int?
    private(set) var ruleIssued,ruleExpires:Int64?
    private(set) var ruleSample:String?
    private(set) var directPrefixes:DirectRules?
    struct Coverage:Decodable,Sendable {
        let managed,covered,conflicts:Int
    }
    let routeCoverage:Coverage?
    var coverageDetail:String {
        guard let c=routeCoverage,let total=ruleCount else{return runtimeState ?? "尚未激活"}
        return "已核实覆盖 \(c.covered)/\(total) 条 · 冲突 \(c.conflicts) 条 · 托管 \(c.managed) 条"
    }
    let enrollmentStatus:String?
    let enrollmentExpires:Int64?
    let allowPreservedExit:Bool?
    let activeUntil:Int64?
    let workerObservedAt:Int64?
    let agentObservedAt:Int64?
    let profileObservedGateway:String?
    let profileObservedMac:String?
    let observedInterface,observedSource,trustedRouter,routerLan:String?
    let routerTCPPort:UInt16?
    let routesCleared,ownedExit,networkPolicy:Bool?
    private(set) var rulesApplied:Bool?
    let networkGeneration:UInt64?
    let routerAlias:String?
    let exitAlias:String?
    func workerFresh(now:Date=Reading.evidenceTime)->Bool{
        guard let at=workerObservedAt else{return false}
        let age=now.timeIntervalSince1970-Double(at)
        // Match WorkerStatus.Ready in internal/runtime/root_state.go.
        return age>=0 && age<=20
    }
    func agentFresh(now:Date=Reading.evidenceTime)->Bool{
        guard let at=agentObservedAt else{return false}
        let age=now.timeIntervalSince1970-Double(at)
        return age>=0 && age<=25
    }
    func matchesNetwork(_ r:Reading, now:Date=Reading.evidenceTime)->Bool {
        guard saved, canTrustEntrance || profileRole == "shared-exit" else{return false}
        switch runtimeState {
        case "route-active", "route-partial", "route-unconfirmed", "observing", "profile-or-lease-unavailable", "mode-does-not-authorize-split", "route-not-authorized":break
        default:return false
        }
        return agentFresh(now:now) && matchesPhysical(r,now:now)
    }
    func matchesPhysical(_ r:Reading,now:Date=Reading.evidenceTime)->Bool {
        let observed=profileStatus=="location-only" ? locationObservedAt:agentObservedAt
        guard let observed,now.timeIntervalSince1970>=Double(observed) else{return false}
        return workerFresh(now:now) && r.fresh(at:now) && r.device != "—" &&
            !r.physicalPrefix.isEmpty && observedPrefix==r.physicalPrefix &&
            observedInterface == r.device && observedSource == r.here && r.here != "—" && (networkGeneration ?? 0)>0 &&
            now.timeIntervalSince1970-Double(observed)<=15 &&
            r.gateway != "—" && profileObservedGateway == r.gateway && !r.mac.isEmpty && profileObservedMac == r.mac
    }
    enum Runtime:String {
        case unconfirmed = "路径待确认", waiting = "等待路径确认", manual = "保留 Tailscale 手动选择"
        case split = "智能分流", full = "全量出口", direct = "本地直连"
        case degraded = "出口或分流已降级", releasing = "正在释放托管出口", switching = "正在切换"
        var mode:NetMode? {
            switch self {case .split:.split;case .full:.full;case .direct:.direct;default:nil}
        }
        var ready:Bool {mode != nil}
    }
    func runtime(in r:Reading, now:Date=Reading.evidenceTime)->Runtime {
        guard saved, r.fresh(at:now),workerFresh(now:now) else{return .unconfirmed}
        if r.publicPathConflict || (activeUntil.map{Double($0)<=now.timeIntervalSince1970} ?? false) || runtimeState == "cleanup-failed" || runtimeState == "attestation-changed" {return .degraded}
        guard agentFresh(now:now) else{return .unconfirmed}
        if pendingTakeover != nil {return .waiting}
        if agentState == "respect-manual" || profileMode == "preserve-exit" {return .manual}
        if agentState == "releasing owned exit" {return .releasing}
        if ["selecting authorized exit","waiting for selected exit","restoring automatic policy"].contains(agentState) {return .switching}
        if ["exit retry backoff","exit change not confirmed","degraded-full"].contains(agentState) || runtimeState == "route-not-authorized" || runtimeState == "route-partial" {return .degraded}
        guard matchesNetwork(r,now:now), r.tailnet.state == .running,deviceId==r.tailnet.local?.id,
              profileLocation == "away" || profileLocation == "conflict" || (profileLocation == "base" && canTrustEntrance) else{return .unconfirmed}
        let home=profileLocation == "base"
        let automatic=profileMode == "auto" || profileMode == "split"
        let target=ownedExit == true && r.usingExit(at:now) && !r.exit.isEmpty && r.exit == profileExitId &&
            r.tailnet.exit?.id==r.exit && r.tailnet.exit?.allowed.contains("0.0.0.0/0")==true && r.defaultGateway != r.gateway &&
            r.tailnet.exit?.ipv4 == profileExitIPv4 && r.tailnet.exit?.exitCapable == true && r.tailnet.exit?.expired == false
        if profileMode == "direct" || (home && automatic) {
            guard agentState == "wait", routesCleared == true, runtimeState != "route-active",
                  r.exit.isEmpty, r.tailnet.exitState == .inactive, r.internet == r.device,
                  r.defaultGateway == r.gateway else{return .waiting}
            return .direct
        }
        if profileMode == "full" {
            guard target, agentState == "full-exit", routesCleared == true, runtimeState != "route-active",
                  r.tailnet.exit?.allowed.contains("0.0.0.0/0")==true, r.tailnet.exit?.allowed.contains("::/0")==true,
                  r.defaultGateway != r.gateway, rulesApplied != true else{return .degraded}
            let paths=[r.internet6,r.public6,r.branch]
            if paths.contains(where:{$0 != "—" && $0 != r.internet}) || r.branchGateway==r.gateway {return .degraded}
            guard !paths.contains("—") else{return .waiting}
            return .full
        }
        guard automatic, !home else{return .unconfirmed}
        guard agentState == "split lease published",runtimeState == "route-active", target,
              rulesApplied == true, let coverage=routeCoverage,coverage.conflicts==0,coverage.covered==ruleCount,
              coverage.managed>=0,coverage.managed<=coverage.covered,r.branch == r.device, r.branchGateway == r.gateway,
              let sample=ruleSample, Tailnet.ipFamily(sample) == 4,
              let expires=ruleExpires, Double(expires)>now.timeIntervalSince1970,
              (ruleRevision ?? 0)>0, (ruleCount ?? 0)>0 else{
            let conflict = (routeCoverage?.conflicts ?? 0)>0 ||
                (r.branch != "—" && (r.branch != r.device || (!r.branchGateway.isEmpty && r.branchGateway != r.gateway)))
            return conflict || r.tailnet.exitState == .unreachable || ruleExpires.map{Double($0)<=now.timeIntervalSince1970} == true ? .degraded:.waiting
        }
        return .split
    }
    enum CodingKeys: String, CodingKey {
        case ruleCacheKey,ruleDigest,ruleIssued,workerRuleDigest,workerRuleRevision,workerRulesApplied
        case activeUntil, proposedBase, locationObservedAt, identityDigest, locationReason, identityRevision, identityMissing, observedPrefix
        case protocolVersion = "protocol", profileStatus, profileName, profileMode, profileRole, profileRevision, profileFallback, runtimeState, agentState, agentBuild, takeoverOffer, pendingTakeover, profileExitId, profileExitIPv4, signedLAN = "profileLan", profileLocation, deviceId, trustedSampleCount, ruleRevision, ruleCount, ruleExpires, ruleSample, directPrefixes, routeCoverage, enrollmentStatus, enrollmentExpires, allowPreservedExit, workerObservedAt, agentObservedAt, profileObservedGateway, profileObservedMac, observedInterface, observedSource, trustedRouter, routerLan, routerTCPPort, routesCleared, rulesApplied, ownedExit, networkPolicy, networkGeneration, routerAlias, exitAlias
    }
    // Only reuse the signed list. Worker coverage, ownership, selection and
    // deadlines come from this poll, including negative or missing evidence.
    private mutating func reuseRules(from prior:Self,now:Int64)->Bool {
        guard saved,prior.saved,deviceId==prior.deviceId,let key=ruleCacheKey,!key.isEmpty,key==prior.ruleCacheKey,
              let issued=prior.ruleIssued,issued>0,issued<=now,let expires=prior.ruleExpires,now<expires,
              let digest=prior.ruleDigest,!digest.isEmpty,let revision=prior.ruleRevision,revision>0,
              let count=prior.ruleCount,count>0,count==prior.directPrefixes?.values.count else{return false}
        if runtimeState=="route-active" || runtimeState=="route-partial" {
            guard let worker=workerRuleRevision,worker>0,workerRuleDigest==digest,
                  worker==revision || (worker<revision && (activeUntil ?? 0)>now),
                  let c=routeCoverage,(0...count).contains(c.covered),c.conflicts==count-c.covered,
                  (0...count).contains(c.managed) else{return false}
            rulesApplied=workerRulesApplied==true && runtimeState=="route-active" && c.conflicts==0
        }
        ruleIssued=issued;ruleExpires=expires;ruleRevision=revision;ruleDigest=digest
        ruleCount=count;ruleSample=prior.ruleSample;directPrefixes=prior.directPrefixes
        return true
    }
    static func read(healthOf previous:Self?=nil,inspect:([String])->Self?=inspectCLI) -> Self? {
        if let previous,previous.saved,var live=inspect(["inspect","--health"]) {
            if !live.saved || live.ruleCacheKey==nil {return live}
            if live.reuseRules(from:previous,now:Int64(Reading.evidenceTime.timeIntervalSince1970)) {return live}
        }
        return inspect(["inspect","--include-rules"])
    }
    static func inspectCLI(_ arguments:[String])->Self? {
        guard let (rc,text)=try? Local.call(Local.resource("roamfinctl").path,arguments,timeout:12),rc==0,
              let value=try? JSONDecoder().decode(Self.self,from:Data(text.utf8)),value.protocolVersion==1 else{return nil}
        return value
    }
}

enum ServiceHealth:String {
    case normal="正常", failed="故障", unknown="未确认", standby="待命"
}
extension Reading {
    // Service health is not proof of an applied path. The overview uses the
    // same effective-mode evidence as its topology instead of process presence.
    var splitDisplayHealth:ServiceHealth {
        if workerHealth == .failed {return .failed}
        guard genericProfile?.saved==true else{return .unknown}
        switch runtime {
        case .split:return .normal
        case .direct,.full,.manual:return workerHealth == .normal ? .standby:.unknown
        case .degraded:return .failed
        default:
            if genericProfile?.profileLocation=="away",
               ["auto","split"].contains(genericProfile?.profileMode ?? ""),
               genericProfile?.pendingTakeover != nil || genericProfile?.agentState=="degraded-full" {return .failed}
            return .unknown
        }
    }
    var agentDisplayHealth:ServiceHealth {
        if agentHealth != .normal {return agentHealth}
        if ["exit retry backoff","exit change not confirmed"].contains(genericProfile?.agentState ?? "") {return .failed}
        switch runtime {
        case .direct,.split,.full:return .normal
        case .manual:return .standby
        default:return .unknown
        }
    }
    var agentHealth:ServiceHealth {
        guard let p=genericProfile,p.saved,p.agentFresh(),let state=p.agentState else{return .unknown}
        if state.contains("cannot ") || state.contains("invalid") || state.contains("another policy") || state.contains("exhausted") {return .failed}
        if state.hasPrefix("takeover waiting for ") {return .normal}
        if ["wait","full-exit","split lease published","respect-manual","degraded-full","releasing owned exit",
            "selecting authorized exit","waiting for selected exit","exit retry backoff","exit change not confirmed"].contains(state) {return .normal}
        return .unknown
    }
    var workerHealth:ServiceHealth {
        guard let p=genericProfile,p.saved,p.workerFresh() else{return .unknown}
        switch p.runtimeState {
        case "stopped","attestation-changed","cleanup-failed","status-unavailable","route-not-authorized","route-partial":return .failed
        case "route-active","observing","mode-does-not-authorize-split":return .normal
        case "profile-or-lease-unavailable":return p.routesCleared == true && p.agentState != "split lease published" ? .normal:.unknown
        default:return .unknown
        }
    }
}
