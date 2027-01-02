import SwiftUI
import Network
import AppKit
import ServiceManagement
import UniformTypeIdentifiers

enum Page:String,CaseIterable,Identifiable {
    case overview="概览", mode="网络模式", office="Base Network", rules="分流规则", lan="内网访问", tests="网络诊断", logs="运行日志",settings="设置", tailscale="Tailscale"
    case create="创建 Base Network", join="加入 Base Network"
    static let network:[Page]=[.mode,.tailscale,.office,.rules,.lan]
    static let tools:[Page]=[.tests,.logs]
    static let management:[Page]=[.create,.join,.settings]
    var id:Self{self}
    var icon:String {switch self {
    case .overview:"square.grid.2x2"
    case .mode:"arrow.triangle.branch"
    case .office:"house"
    case .create:"plus.circle"
    case .join:"square.and.arrow.down"
    case .rules:"slider.horizontal.3"
    case .lan:"server.rack"
    case .tests:"waveform.path.ecg"
    case .logs:"list.bullet.rectangle"
    case .tailscale:"circle.grid.3x3"
    case .settings:"gearshape"}}
}
struct Resource:Identifiable,Codable,Equatable {
    var id=UUID()
    var label:String
    var url:String
    var icon:String="globe"
    static let initial: [Resource] = []
    var address:URL? {
        guard let u=URL(string:url), let h=u.host, !h.isEmpty, !h.hasPrefix("-"), !url.hasSuffix(":"), !url.contains("://:"), ["http","https"].contains(u.scheme?.lowercased() ?? ""),u.user==nil,u.password==nil,u.query==nil,u.fragment==nil,(1...65535).contains(u.port ?? 80) else{return nil}
        return u
    }
}
struct Outcome:Identifiable {
    var id:String
    var value:String
    var good:Bool
}
enum Probe {
    static func test(_ entry:Resource) -> Outcome {
        guard let address=entry.address, let host=address.host, !host.hasPrefix("-") else {return Outcome(id:entry.label,value:"地址无效",good:false)}
        let port=address.port ?? (address.scheme=="https" ? 443:80)
        // Only an explicit TCP reachability check, no application data sent.
        let t=Date()
        let ok=(try? Local.call("/usr/bin/nc",["-z","-G","3","-w","3",host,String(port)]).0)==0
        return Outcome(id:entry.label,value:ok ? "可连接 · \(max(1,Int(Date().timeIntervalSince(t)*1000))) ms":"未连通",good:ok)
    }
    // The generic CLI validates the profile against the live local identity.
    // The peer must also still be present at the same IPv4 in the actual tailnet.
    // This grants only a read-only diagnostic, never legacy service authority.
    static func genericGatewayTarget(_ expected:Profile,_ status:GenericProfileStatus?,_ tailnet:Tailnet) -> String? {
        guard let status, status.protocolVersion==1, status.profileStatus=="profile-saved",
              let id=status.profileExitId, !id.isEmpty, id==expected.exitID,
              let ip=status.profileExitIPv4, ip==expected.exitIP,
              Tailnet.ipFamily(ip)==4, tailnet.state == .running, tailnet.local?.online==true else{return nil}
        let oct=ip.split(separator:".").compactMap{UInt8($0)}
        guard oct.count==4, oct[0]==100, (64...127).contains(oct[1]),
              tailnet.devices.contains(where:{!$0.isLocal && $0.id==id && $0.ipv4==ip}) else{return nil}
        return ip
    }
    static func check(_ key:String,_ profile:Profile,generic:Bool=false) -> Outcome {
        var ok=false, value="未连通"
        switch key {
        case "网关连接":
            let target:String
            if generic {
                guard let status=GenericProfileStatus.read(), status.profileStatus=="profile-saved" else{
                    return Outcome(id:key,value:"通用配置或本机身份已变化",good:false)
                }
                guard let (rc,json)=try? Local.call(Local.ts,["status","--json"]),rc==0,
                      let ip=genericGatewayTarget(profile,status,Tailnet.parse(Data(json.utf8))) else{
                    return Outcome(id:key,value:"当前 Tailscale 中未核实网关",good:false)
                }
                target=ip
            }else{
                guard ServiceController.canManage else{return Outcome(id:key,value:"未绑定网关",good:false)}
                target=profile.exitIP
            }
            let raw=(try? Local.call(Local.ts,["ping","--c=2","--timeout=2s",target],timeout:7).1) ?? ""
            let ping=TailPing.read(raw)
            ok=ping.ms != nil;value=ping.summary
        case "DNS 解析":
            let out=Local.output(Local.ts,["dns","query","--json","www.baidu.com","A"])
            if let d=try? JSONSerialization.jsonObject(with:Data(out.utf8)) as? [String:Any],
               let a=d["Answers"] as? [[String:Any]],!a.isEmpty {
                ok=true;value="成功 · \(a.count) 条记录"
            }else{value="没有返回记录"}
        default:
            let url=key=="百度" ? "https://www.baidu.com/" : key=="Google" ? "https://www.google.com/generate_204":"https://chatgpt.com/"
            if let (_,s)=try? Local.call("/usr/bin/curl",["-q","--noproxy","*","-4","-s","-o","/dev/null","-w","%{http_code} %{remote_ip} %{time_total}","--max-time","9","--connect-timeout","6",url],timeout:11) {
                let f=s.split(separator:" ")
                if f.count==3 && f[0] != "000" {
                    ok=["200","204","301","302","307","308"].contains(f[0])
                    let iface=Local.iface(String(f[1]))
                    value="HTTP \(f[0]) · \(iface) · "+String(format:"%.2f s",Double(f[2]) ?? 0)
                }else{value="连接超时或失败"}
            }
        }
        return Outcome(id:key,value:value,good:ok)
    }
    static let keys=(ServiceController.canManage ? ["网关连接"]:[]) + ["DNS 解析","百度","Google","ChatGPT"]
}

struct DashboardAlert:Identifiable {
    struct Confirmation {
        let action:String
        let destructive:Bool
        let body:()->Void
    }
    let id=UUID()
    let title:String
    let message:String
    var confirmation:Confirmation?
}
enum Sheet:Identifiable {
    case network, rules, entry(Resource), ruleList
    var id:String {switch self{case .network:"net";case .rules:"rules";case .entry(let item):item.id.uuidString;case .ruleList:"rulelist"}}
}

@MainActor final class Store:ObservableObject {
    @Published var page:Page? = .overview
    @Published var incomingProfileURL: URL?
    @Published var last=Reading()
    @Published private(set) var latencySamples=[PathSample]()
    @Published private(set) var latencySampling=false
    private var latencyRequest=LatencyRequest()
    private var latencyTask:Task<Void,Never>?
    var genericProfile:GenericProfileStatus? {last.genericProfile}
    @Published var settings=Profile()
    @Published var loading=false
    @Published var busy=false
    // Feedback replaces any pending confirmation. Never queue an action behind it.
    @Published var alert:DashboardAlert?
    @Published var sheet:Sheet?
    @Published var lan:[Resource]=Resource.initial
    @Published var results=[String:Outcome]()
    @Published var diagnosing=false
    @Published var lanResults=[UUID:Outcome]()
    @Published var scanning=false
    @Published var lastTest:Date?
    @Published var uiLogin=false
    @Published var logRows=[RuntimeLogRow]()
    @Published var diagnosticLog=[RuntimeLogRow]()
    @Published var logType=0
    private let pathMonitor=NWPathMonitor()
    private var pathUpdate:Task<Void,Never>?
    private var refreshPending=false
    private var refreshSerial=0
    private var inspection:Task<Void,Never>?
    private var recheck:Task<Void,Never>?
    #if RENDER
    var healthReport:(@Sendable ([String])->GenericProfileStatus?)?
    var healthOutput:(@Sendable (String,[String])->String)?
    var routeProbe:PathProbe?
    var latencyProbe:PathProbe?
    func waitForLatency() async {
        while let latencyTask {await latencyTask.value}
    }
    func waitForRefresh() async {
        await pathUpdate?.value
        while let inspection {await inspection.value}
        await recheck?.value
    }
    #else
    private var routeProbe:PathProbe? {
        guard ProcessInfo.processInfo.environment["CI"]==nil else{return nil}
        return PathProbe(run:{try? Local.call($0,$1,timeout:$2)})
    }
    #endif
    private var selectedExit:String?
    private var recheckQueue=[Reading.RouteConflict]()
    private var needsFullRefresh=false
    var preview=false
    var readOnly:Bool { !preview && !ServiceController.canManage }
    var hasGeneric:Bool {
        genericProfile?.saved == true || genericProfile?.profileStatus == "location-only" || genericProfile?.profileStatus == "identity-renewal-pending"
    }
    var canConfigureGateway:Bool {
        guard let profile=genericProfile, profile.protocolVersion == 1 else{return false}
        return (profile.profileStatus == "unbound" && profile.profileRole == nil) || profile.administrator
    }
    var evidenceProfile:Profile {
        var p=settings
        if hasGeneric{
            p.exitID=genericProfile?.profileExitId ?? ""
            p.exitIP=genericProfile?.profileExitIPv4 ?? ""
            p.officeCIDR=genericProfile?.profileLan?.first ?? ""
        }
        return p
    }
    var evidenceBound:Bool {hasGeneric || !readOnly}
    var selectedNode:Node? {evidenceBound ? last.nodes.first{$0.id==evidenceProfile.exitID && $0.ip==evidenceProfile.exitIP}:nil}
    var diagnosticKeys:[String] {hasGeneric && !evidenceProfile.exitIP.isEmpty ? ["网关连接","DNS 解析","百度","Google","ChatGPT"] : Probe.keys}
    var genericRuntimeReady:Bool {hasGeneric && last.good}
    init(){
        #if RENDER
        preview=true
        #else
        pathMonitor.pathUpdateHandler={ [weak self] path in
            let offline=path.status == .unsatisfied
            Task { @MainActor [weak self] in self?.scheduleNetworkRefresh(offline:offline) }
        }
        pathMonitor.start(queue:DispatchQueue(label:"roamfin.path"))
        if let data=UserDefaults.standard.data(forKey:"bookmarks"),let items=try? JSONDecoder().decode([Resource].self,from:data){lan=items}
        #endif
    }
    deinit {pathMonitor.cancel();pathUpdate?.cancel()}
    @Published private(set) var networkEpoch=0
    @Published private(set) var measurementEpoch=0
    // Keep the decision across gaps, but never copy live health or authority.
    func observe(_ reading:Reading) {
        var live=reading
        let prior=last.decision
        let next=NetworkDecision(reading)
        live.decision=next ?? prior
        var retained=last.conflicts.merging(reading.conflicts,uniquingKeysWith:max)
        var sameLAN=true
        if let next {
            if let prior,prior != next {
                networkEpoch &+= 1
                measurementEpoch &+= 1
                let sameNetwork=prior.sameNetwork(as:next)
                sameLAN=sameNetwork && prior.samePublisher(as:next)
                if !sameNetwork || prior.policy != next.policy {
                    retained.removeAll()
                    selectedExit=nil
                } else if !sameLAN {
                    retained=retained.filter{!$0.key.viaExit}
                }
            }
            if let exit=live.confirmedExit {
                if let selectedExit,selectedExit != exit {
                    retained=retained.filter{!$0.key.viaExit}
                    measurementEpoch &+= 1
                }
                selectedExit=exit
            }
        }
        live.retainLANConflicts(from:sameLAN ? last:nil,confirmed:next != nil)
        // A verified rule change can move a single address between paths.
        // Missing or expired rules cannot retire any mismatch.
        if next != nil,!retained.isEmpty,let plan=ProbePlan(live,epoch:measurementEpoch) {
            retained=retained.filter{route,_ in
                guard let current=plan.route(for:route.target,ip:route.ip) else{return true}
                return route==current
            }
        }
        live.conflicts=retained
        last=live
        sampleLatencyIfRequested()
    }
    // Only the explicit toolbar action requests another measurement; full
    // refreshes from timers, diagnostics and navigation are health-only here.
    func refreshWithLatency() {
        guard !preview else{return}
        latencyRequest.request()
        sampleLatencyIfRequested()
        refresh()
    }
    private func sampleLatencyIfRequested() {
        guard !preview,latencyTask==nil else{return}
        #if RENDER
        guard let probe=latencyProbe else{return}
        #else
        guard ProcessInfo.processInfo.environment["CI"]==nil else{return}
        let commands=ProbeCommands()
        let probe=PathProbe(run:{commands.run($0,$1,$2)},connectTCP:{GatewayTCPProbe.connect($0,$1,$2)})
        #endif
        guard let plan=ProbePlan(last,epoch:measurementEpoch),latencyRequest.claim(plan) else{return}
        latencySampling=true
        latencyTask=Task {
            #if RENDER
            let values=await ProbeScheduler.shared.collect(plan,using:probe,includeSkipped:true)
            #else
            let values=await withTaskCancellationHandler {
                await ProbeScheduler.shared.collect(plan,using:probe,includeSkipped:true)
            } onCancel:{commands.cancel()}
            #endif
            if !Task.isCancelled,let current=ProbePlan(last,epoch:measurementEpoch),current.scope==plan.scope {
                recordRoutes(values)
                // A skipped read is not a new timing. Keep the last real
                // measurement of the same path; an actual failure replaces it.
                let accepted=values.filter{value in
                    value.skippedReason==nil || !latencySamples.contains{
                        $0.target==value.target && $0.milliseconds != nil && $0.matchesDisplay(current,at:Date())
                    }
                }
                if !accepted.isEmpty {
                    latencySamples=accepted+latencySamples.filter{old in current.targets.contains(old.target) && !accepted.contains{$0.target==old.target}}
                }
            }
            latencySampling=false
            latencyTask=nil
            // This only claims an explicit request or a genuinely changed
            // verified mode during the last round, not a failed collection.
            sampleLatencyIfRequested()
        }
    }
    func recordRoutes(_ values:[PathSample]) {
        guard let plan=ProbePlan(last,epoch:measurementEpoch) else{return}
        var checked=last
        checked.recordRoutes(values.filter{$0.plan.scope==plan.scope})
        if checked.conflicts != last.conflicts {last=checked}
    }
    // Rotate through at most two exact addresses per heartbeat. No DNS,
    // HTTP or ICMP. A later fault or a change in scope wins over this result.
    private func recheckConflicts() {
        guard recheck==nil,!last.conflicts.isEmpty,let probe=routeProbe,
              let plan=ProbePlan(last,epoch:measurementEpoch) else{return}
        // Keep the unvisited tail even when earlier entries recover.
        recheckQueue.removeAll{last.conflicts[$0]==nil}
        if recheckQueue.isEmpty {
            recheckQueue=last.conflicts.keys.sorted{($0.target.host,$0.ip)<($1.target.host,$1.ip)}
        }
        let pending=recheckQueue.prefix(2)
        recheckQueue.removeFirst(pending.count)
        let observed=last.conflicts
        let serial=refreshSerial
        recheck=Task {
            defer {recheck=nil}
            let recovered=await Task.detached(priority:.utility){
                pending.filter{probe.recovered(plan,$0)}
            }.value
            guard serial==refreshSerial,Date()<=plan.validUntil,
                  ProbePlan(last,epoch:measurementEpoch)?.scope==plan.scope else{return}
            for route in recovered where last.conflicts[route]==observed[route] {
                last.conflicts[route]=nil
            }
        }
    }
    func invalidateNetwork(){
        // A saved command is not proof that the new policy took effect.
        refreshSerial &+= 1
        measurementEpoch &+= 1
        last.stamp=nil
    }
    func scheduleNetworkRefresh(wake:Bool=false,offline:Bool=false){
        guard !preview else{return}
        if offline || wake {
            refreshSerial &+= 1
            measurementEpoch &+= 1
            if offline {last.stamp=nil}
        }
        if wake || offline {pathUpdate?.cancel();pathUpdate=nil}
        guard pathUpdate==nil else{return}
        pathUpdate=Task { [weak self] in
            do {
                if !wake {try await Task.sleep(for:.milliseconds(500))}
                try Task.checkCancellation()
                self?.pathUpdate=nil
                self?.refresh(healthOnly:true)
            } catch {}
        }
    }
    func refresh(healthOnly:Bool=false){
        guard !preview else{return}
        let light=healthOnly && (last.genericProfile?.saved==true || last.decision != nil)
        guard inspection==nil else{
            refreshPending=true
            needsFullRefresh = needsFullRefresh || !light
            return
        }
        let serial=refreshSerial
        if !light {
            loading=true
            #if !RENDER
            uiLogin=SMAppService.mainApp.status == .enabled
            #endif
        }
        let previous=last,prior=settings
        #if RENDER
        guard light,let healthReport,let healthOutput else{loading=false;return}
        #else
        let healthReport=GenericProfileStatus.inspectCLI,healthOutput=Local.output
        #endif
        inspection=Task {
            let (profile,reading,logs)=await Task.detached(priority:.utility){ () -> (Profile,Reading,[RuntimeLogRow]) in
                if light {
                    let generic=GenericProfileStatus.read(healthOf:previous.genericProfile,inspect:healthReport)
                    return (prior,Local.inspect(prior,generic:generic,healthOf:previous,output:healthOutput),[])
                }
                #if RENDER
                preconditionFailure("fixture requested live inspection")
                #else
                let conf=Local.path("settings.json")
                var cfg=Profile(), bad=false
                if ServiceController.canManage && Local.exists(conf){
                    if let data=try? Data(contentsOf:conf),let p=try? JSONDecoder().decode(Profile.self,from:data){cfg=p}else{bad=true}
                }
                let generic=GenericProfileStatus.read()
                var r=Local.inspect(cfg,generic:generic)
                r.configProblem=bad
                let logs=RuntimeLogCatalog.rows([
                    .agent:Local.lastLines(Local.path("agent.log")),
                    .installation:Local.lastLines(Local.path("install-verify.log")),
                    .worker:Local.lastLines(URL(fileURLWithPath:"/var/log/io.github.tiezbro.roamfin.routes.log"))
                ])
                return (cfg,r,logs)
                #endif
            }.value
            if serial==refreshSerial {
                observe(reading)
                recheckConflicts()
                if !light {settings=profile;logRows=logs}
            }
            inspection=nil
            if !light {loading=false}
            if refreshPending {
                let full=needsFullRefresh
                refreshPending=false;needsFullRefresh=false
                refresh(healthOnly:!full)
            }
        }
    }
    func execute(_ success:String, _ task:@escaping @Sendable () throws -> Void){
        guard !busy && !preview && !readOnly && !hasGeneric else{return}
        busy=true
        Task {
            do {
                try await Task.detached(priority:.userInitiated){try task()}.value
                alert=DashboardAlert(title:success,message:"状态将随后台下次检查更新。")
            }catch{alert=DashboardAlert(title:"操作未完成",message:error.localizedDescription)}
            busy=false;refresh()
        }
    }
    func fail(_ s:String){alert=DashboardAlert(title:"请检查设置",message:s)}
    func confirm(_ title:String,_ message:String,action:String="确认",danger:Bool=false,_ work:@escaping ()->Void){
        guard !preview,alert == nil else{return}
        alert=DashboardAlert(title:title,message:message,confirmation:.init(action:action,destructive:danger,body:work))
    }
    var readyToManage:Bool {!hasGeneric && !readOnly && last.isOffice && last.exit.isEmpty && !last.testing}
    func install(){
        guard readyToManage else{return fail("请连接 Base Network、取消出口并等候验收结束。")}
        confirm("启用图形版管理？","将备份并替换这台 Mac 上的用户代理，保留现有配置并让它生效。登录服务会短暂重启，管理员路由服务和旁路由保持不变。",action:"备份并启用"){
            self.execute("已启用图形版管理"){try ServiceController.install()}
        }
    }
    func save(_ p:Profile){
        guard !preview && !readOnly && !hasGeneric else{return}
        guard !last.configProblem else{return fail("原有设置无法读取，为保护配置已停止写入。")}
        let prior=settings
        guard p != prior else{sheet=nil;return}
        Task{
            do {
                let checked=try await Task.detached{try Local.validated(p)}.value
                sheet=nil
                let change=checked.mode != prior.mode ? "切换到「\(checked.mode.title)」？":"应用网络设置？"
                let extra=checked.mode == .full ? "国内访问也将经过远端出口。":""
                confirm(change,"涉及网络路径的更改可能短暂中断连接。"+extra+"使用子网时，Tailscale 会接收已批准的路由。",action:"保存并应用"){
                    self.execute("设置已保存"){
                        guard ServiceController.generation()=="current" else {throw Notice("请先在「网络诊断」中启用图形版管理。")}
                        try Local.save(checked,expected:prior)
                    }
                }
            }catch{fail(error.localizedDescription)}
        }
    }
    #if RENDER
    private(set) var submittedModes=[[String]]()
    #endif
    func chooseMode(_ card:NetMode) {
        guard !busy,!preview else{return}
        let model=ModePresentation(reading:last)
        do {
            let args=try model.request(card)
            let title,message,action:String
            if args.contains("--takeover") {
                title="接管现有出口？"
                let base=last.genericProfile?.profileName ?? "Base"
                let ip=last.genericProfile?.profileExitIPv4 ?? ""
                message="允许 Roamfin 管理「"+base+"」的出口（"+ip+"）？核验后，在外部使用智能分流，在 Base 内释放出口并直连。手动更改出口后停止管理。"
                action="确认接管"
            }else if args.contains("--cancel-takeover") {
                title="撤销接管授权？"
                message="保留当前手动出口，停止等待接管。"
                action="撤销授权"
            }else{
                title=args.contains("--resume") ? "恢复 Roamfin 管理？":"选择「"+card.title+"」？"
                let details=ModePresentation(reading:last,hover:card).rows
                message=details[3].detail+" "+details[4].detail+" 切换可能短暂中断连接。"
                action="确认选择"
            }
            confirm(title,message,action:action){
                guard !self.busy, (try? ModePresentation(reading:self.last).request(card))==args else{return self.fail("网络或配置已变化，请重新选择。")}
                #if RENDER
                self.submittedModes.append(args)
                #else
                self.busy=true
                Task {
                    let ok=await Task.detached(priority:.userInitiated){
                        (try? Local.call(Local.resource("roamfinctl").path,args,timeout:18).0)==0
                    }.value
                    self.busy=false
                    if ok {self.invalidateNetwork()}
                    else if args.contains("--cancel-takeover") {self.fail("接管状态已变化，未撤销。请核对当前模式和出口归属。")}
                    else if args.contains("--takeover") {self.fail("未授权接管。请等待出口、身份和后台状态更新后重新选择智能分流。")}
                    else {self.fail("未保存。请核对身份、网络和后台版本。")}
                    self.refresh()
                }
                #endif
            }
        }catch{fail(error.localizedDescription)}
    }
    func sync(){
        guard !readOnly && !hasGeneric else{return}
        guard last.isOffice else{return fail("只在 Base Network 下从旁路由同步。")}
        let v=last.version
        confirm("同步国内地址库？","使用现有的 SSH 身份读取远端 OpenClash 规则，并在校验通过后更新本机副本。",action:"立即同步"){
            self.execute("同步完成"){
                guard ["current","legacy"].contains(v),ServiceController.generation()==v else{throw Notice("用户服务版本已发生变化。")}
                let (rc,_)=try Local.call(Local.path("roamfin").path,["sync"],timeout:18)
                if rc != 0{throw Notice("同步失败。请检查办公室连接、SSH 身份和地址库格式。")}
            }
        }
    }
    func runDiagnostics(){
        guard !diagnosing && !preview else{return}
        diagnosing=true;results.removeAll()
        let p=evidenceProfile
        let keys=diagnosticKeys
        let generic=hasGeneric
        Task {
            await withTaskGroup(of:Outcome.self) { g in
                for key in keys {g.addTask{Probe.check(key,p,generic:generic)}}
                for await o in g {results[o.id]=o}
            }
            let now=Date()
            let date=RuntimeLogCatalog.timestamp(now)
            let message=keys.compactMap{key in results[key].map{RuntimeLogRow(source:.diagnostic,raw:"\(date) \($0.id) · \($0.value)")}}
            diagnosticLog=Array((message+diagnosticLog).prefix(100))
            diagnosing=false;lastTest=now;refresh()
        }
    }
    func scan(_ items:[Resource]){
        guard !scanning && !preview else{return}
        scanning=true
        let group=Array(items.prefix(24))
        for r in group{lanResults[r.id]=nil}
        Task {
            await withTaskGroup(of:(UUID,Outcome).self){q in
                for r in group{q.addTask{(r.id,Probe.test(r))}}
                for await (id,o) in q{lanResults[id]=o}
            };scanning=false
        }
    }
    func commitEntries(_ entries:[Resource]){
        guard !preview else{return}
        if let data=try? JSONEncoder().encode(entries){UserDefaults.standard.set(data,forKey:"bookmarks");lan=entries;sheet=nil}
    }
    func openPackage(_ name:String){
        guard !preview && !readOnly && !hasGeneric else{return}
        let u=Local.resource(name+".pkg")
        if !Local.exists(u) || !NSWorkspace.shared.open(u){fail("无法打开安装包，请重新安装完整应用。")}
    }
    func login(_ flag:Bool){
        guard !preview else{return}
        do {
            if flag{try SMAppService.mainApp.register()}else{try SMAppService.mainApp.unregister()}
            #if !RENDER
            uiLogin=SMAppService.mainApp.status == .enabled
            #endif
            if SMAppService.mainApp.status == .requiresApproval{SMAppService.openSystemSettingsLoginItems()}
        }catch{fail(error.localizedDescription)}
    }
}
