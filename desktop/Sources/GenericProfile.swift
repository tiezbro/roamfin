import SwiftUI
import UniformTypeIdentifiers

// Native presentation for the generic v1 profile. It never bypasses the
// legacy service protection; the attested v1 worker has its own status.
struct GenericModeControls: View {
    @EnvironmentObject private var s: Store
    @State private var status: GenericProfileStatus?
    @State private var busy = false
    @State private var message = ""
    private func refresh() {
        guard !s.preview, !busy else { return }
        busy = true
        Task {
            status = await Task.detached(priority: .utility) { GenericProfileStatus.read() }.value
            s.genericProfile=status
            busy = false
        }
    }
    private func change(_ mode: String, fallback: Bool) {
        guard let revision = (s.genericProfile ?? status)?.profileRevision, !busy, !s.preview else { return }
        let actions = ["mode","--mode",mode,"--expected-revision",String(revision),"--fallback="+String(fallback)]
        busy = true
        Task {
            let ok = await Task.detached(priority: .utility) {
                guard let (rc,_) = try? Local.call(Local.resource("roamfinctl").path,actions,timeout:15) else { return false }
                return rc == 0
            }.value
            message = ok ? "偏好已保存；只有获准运行的后台才能应用。" : "未保存，配置或身份可能已变化。"
            busy = false
            refresh()
        }
    }
    var body: some View {
        if let value = s.genericProfile ?? status, value.profileStatus == "profile-saved" {
            BoxGroup("通用 Base Network 模式", foot:"设置保存至本机通用配置。路由启用仍需要已授权的 v1 后台；旧版站点服务不受这些偏好影响。"){
                Item(value.profileName ?? "Base Network", value.runtimeState == "not-activated" ? "尚未激活后台" : "需以实际运行状态为准","network"){
                    Button("刷新"){refresh()}.disabled(busy)
                }
                Line()
                ForEach(NetMode.allCases){mode in
                    Button{
                        let currentFallback = value.profileFallback ?? false
                        s.confirm("保存「"+mode.title+"」？","获准运行的通用后台可能改变网络路径。当前配置不自动安装或启动后台。",action:"保存"){change(mode.rawValue,fallback:currentFallback)}
                    } label: {
                        Item(mode.title,mode.detail,mode.symbol){
                            Image(systemName:value.profileMode==mode.rawValue ? "checkmark.circle.fill":"circle")
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain).disabled(busy)
                    Line()
                }
                Button{
                    s.confirm("保留当前已选出口？","仅使用当前已选、已授权的同一出口。即使网络位置未确认或网段重叠，也只应用签名的公开 IPv4 直连前缀；不管理冲突内网、不切换或释放出口、不允许故障回退。须先经管理员安装授权并停用其他控制器。",action:"保存"){change("preserve-exit",fallback:false)}
                } label:{
                    Item("保留出口 · 仅公网分流",value.allowPreservedExit == true ? "管理员已授权该受限模式":"需生成并安装专门授权的后台候选","lock.shield"){
                        Image(systemName:value.profileMode=="preserve-exit" ? "checkmark.circle.fill":"circle")
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain).disabled(busy || value.allowPreservedExit != true)
                Line()
                Item("允许故障回退到本地","启用后出口故障可能使流量直接经当地网络发出。","arrow.uturn.backward"){
                    Toggle("允许回退",isOn:Binding(get:{value.profileFallback ?? false},set:{newValue in
                        s.confirm("调整故障回退？","改变通用后台的本地回退策略。",action:"保存"){change(value.profileMode ?? "direct",fallback:newValue)}
                    })).labelsHidden().toggleStyle(.switch).disabled(busy || value.profileMode=="preserve-exit")
                }
                if !message.isEmpty{Hint(message).padding(12)}
            }
        } else if busy {
            ProgressView().controlSize(.small).padding(6)
        }
        // No production access in RENDER previews.
        Color.clear.frame(height:0).onAppear{refresh()}
    }
}

struct GenericRulesSync: View {
    @EnvironmentObject private var s: Store
    @State private var status: GenericProfileStatus?
    @State private var busy = false
    @State private var message = ""
    private struct RuleProbe: Decodable {
        let protocolVersion:Int
        let tcp:String
        let enrollment:String
        let rules:String
        enum CodingKeys:String,CodingKey {case protocolVersion="protocol",tcp,enrollment,rules}
    }
    private func checkReachability() {
        busy=true
        Task {
            let result=await Task.detached(priority:.utility){() -> RuleProbe? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["check-rules"],timeout:18),rc==0 else{return nil}
                return try? JSONDecoder().decode(RuleProbe.self,from:Data(text.utf8))
            }.value
            if let result,result.protocolVersion==1 {
                if result.tcp != "reachable" { message="本机无法连接规则端口；检查 Tailnet 路由、监听和防火墙。未修改防火墙。" }
                else if result.rules=="verified" { message="端口可达，mTLS 与签名规则均已核验；未写入缓存或改变路由。" }
                else if result.rules=="not-tested" { message="端口可达；设备证书未核实，尚未验证 mTLS 及访问权限。" }
                else { message="端口可达，但 mTLS、服务授权或签名快照验证失败。" }
            } else {message="无法核验本机配置或身份。"}
            busy=false
        }
    }
    private func enrollmentLabel(_ value: GenericProfileStatus) -> String {
        switch value.enrollmentStatus {
        case "locally-verified": return "已核验"
        case "renewal-needed": return "即将到期"
        case "expired": return "已到期"
        case "invalid": return "无效"
        default: return "未授权"
        }
    }
    private func enrollmentDetail(_ value: GenericProfileStatus) -> String {
        let expiry = value.enrollmentExpires.map { Date(timeIntervalSince1970: TimeInterval($0)).formatted() } ?? ""
        switch value.enrollmentStatus {
        case "locally-verified": return "本机证书已核验 · 到期 "+expiry+"；仍需服务端授权"
        case "renewal-needed", "expired": return "到期 "+expiry+"；重新导出申请，管理员签发后导入新证书"
        case "invalid": return "证书或设备绑定无效；请核验后重新授权"
        default: return "尚未完成设备证书授权"
        }
    }
    var body: some View {
        if let value=s.genericProfile ?? status, value.profileStatus == "profile-saved" {
            BoxGroup("签名规则同步",foot:"仅与已配置、已核实且完成本机证书授权的规则服务连接。失败保留上一次有效规则；本操作不应用路由。"){
                Item("规则证书", enrollmentDetail(value)){Tail(enrollmentLabel(value))}
                Line()
                RuleEnrollmentControls()
                Line()
                Item("有效直连快照",value.ruleRevision.map{"Revision "+String($0)} ?? "没有有效快照"){Tail(value.ruleCount.map{String($0)+" 条"} ?? "—")}
                Line()
                Item("更新签名快照",message,"arrow.triangle.2.circlepath"){
                    Button("检查连通性"){checkReachability()}.disabled(busy || s.preview)
                    Button("同步规则"){
                        busy=true
                        Task{
                            let ok=await Task.detached(priority:.utility){
                                guard let (rc,_)=try? Local.call(Local.resource("roamfinctl").path,["sync-rules"],timeout:18) else{return false}
                                return rc==0
                            }.value
                            message=ok ? "已核实签名规则；未更改路由":"同步未完成，请检查证书、权限与服务。"
                            status=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value; s.genericProfile=status
                            busy=false
                        }
                    }.disabled(busy || s.preview)
                }
            }
        }
        if (s.genericProfile ?? status)?.profileRole=="administrator"{GatewayAdminControls()}
        Color.clear.frame(height:0).onAppear{
            guard !s.preview else{return}
            Task{ status=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value; s.genericProfile=status }
        }
    }
}

struct AdminProfileSetup: View {
    @EnvironmentObject private var s: Store
    @State private var name=""
    @State private var deployment = GatewayDeploymentState()
    @State private var target=""
    @State private var lan=""
    @State private var routerAlias=""
    @State private var exitAlias=""
    @State private var here=false
    @State private var busy=false
    @State private var message=""
    private var candidates:[TailDevice] {s.last.tailnet.devices.filter{!$0.isLocal && $0.exitCapable && !$0.ipv4.isEmpty}}
    private var selected:TailDevice?{candidates.first{$0.id==target}}
    private var validationIssue:String?{
        if let issue=deployment.adminIssue(name:name,exit:selected.map{($0.id,$0.ipv4)},lan:lan,routerAlias:routerAlias,exitAlias:exitAlias){
            return issue
        }
        return here && (s.last.mac.isEmpty || s.last.gateway == "—") ? "未取得可信入口，请刷新网关信息或取消登记。" : nil
    }
    private func save(){
        guard let peer=selected,validationIssue == nil,!busy,!s.preview else{return}
        var args=["init-admin","--base",deployment.inputs.baseID,"--name",name,"--publisher",deployment.publisher,"--exit-id",peer.id,
                  "--exit-ip",peer.ipv4,"--endpoint",deployment.inputs.endpoint,"--lan",lan,"--ssh-router",routerAlias,"--ssh-exit",exitAlias]
        if here {args += ["--gateway",s.last.gateway,"--mac",s.last.mac]}
        let request=args
        busy=true
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let (rc,_)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:15) else{return false}
                return rc==0
            }.value
            busy=false
            message=ok ? "管理员本机配置已保存 · 尚未部署或授权":"未保存，请检查字段和本机是否已有配置。"
        }
    }
    var body:some View{
        BoxGroup("初始化管理员配置",foot:"先在受信规则发布设备生成发布者公钥。本步骤只保存本机配置，不连接 SSH、安装服务或变更网络。若已有配置则拒绝覆盖。"){
            Item("网络名称"){TextField("Base Network 名称",text:$name).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("网络 ID","32 位小写十六进制字符，用于发布和成员核对"){TextField("32 位 ID",text:$deployment.inputs.baseID).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("发布者公钥","已有服务器独立取得；新部署后自动回填"){TextField("公钥",text:$deployment.publisher).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("当前账号的出口节点"){
                Picker("出口节点",selection:$target){
                    Text("选择节点").tag("")
                    ForEach(candidates){peer in Text(peer.name+" · "+peer.ipv4).tag(peer.id)}
                }.labelsHidden().frame(width:230)
            }
            Line()
            Item("规则服务 HTTPS 端点","使用 Tailscale IPv4 地址，路径为 /v1/rules"){TextField("https://…/v1/rules",text:$deployment.inputs.endpoint).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("获批内网范围","可留空，多个 CIDR 用逗号分隔"){TextField("IPv4 CIDR",text:$lan).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("本机 SSH 别名","选填；不含密码、私钥内容"){
                VStack{TextField("管理设备别名",text:$routerAlias);TextField("独立出口别名",text:$exitAlias)}.textFieldStyle(.roundedBorder).frame(width:230)
            }
            Line()
            Item("登记本地可信入口",s.last.gateway+" · "+s.last.mac){
                Toggle("我确认现在就在 Base Network",isOn:$here).toggleStyle(.checkbox)
            }
        }.disabled(busy || s.preview)
        GatewayDeployment(deployment:$deployment,alias:$routerAlias)
        BoxGroup("保存管理员配置",foot:"发布者可来自已有受信服务器，也可在新网关安装取得健康凭证后自动回填。本机保存不启用系统网络服务。"){
            let issue=validationIssue
            HStack{
                if busy{ProgressView().controlSize(.small)}
                Text(issue ?? (message.isEmpty ? "核对网络 ID、出口与发布者公钥":message)).font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("保存管理员配置"){
                    s.confirm("保存管理员本机配置？","请核对名称、公钥、出口及已批准的内网范围；不会启动网络服务。",action:"保存"){save()}
                }.buttonStyle(.borderedProminent).disabled(issue != nil || busy || s.preview)
            }.padding(15)
        }
    }
}

struct GenericTrustEntrance: View {
    @EnvironmentObject private var s: Store
    @State private var status:GenericProfileStatus?
    @State private var busy=false
    @State private var message=""
    var body:some View{
        if status?.profileStatus=="profile-saved" && status?.profileRole != "shared-exit" {
            BoxGroup("通用配置可信入口",foot:"只在确定处于 Base Network 时登记 IP + MAC。已授权后台的策略变动需要重新核对，不会自动接管网络。"){
                Item("当前物理网关",s.last.gateway+" · "+s.last.mac,"wifi.router"){
                    Button("登记此入口"){
                        let gateway=s.last.gateway, mac=s.last.mac
                        s.confirm("登记当前物理网关？","请确认你确实处于需要作为 Base Network 的网络。变更将使旧特权授权失效；如已有通用后台，须在网络诊断重新授权。",action:"登记"){
                            busy=true
                            Task{
                                let ok=await Task.detached(priority:.utility){
                                    guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,["trust-sample","--gateway",gateway,"--mac",mac],timeout:15) else{return false}
                                    return rc==0
                                }.value
                                busy=false;message=ok ? "已保存可信入口；已安装后台需生成通用重新授权候选。":"未保存，网络或身份可能变化。"
                            }
                        }
                    }.disabled(busy || s.preview || s.last.mac.isEmpty || s.last.gateway=="—")
                }
                if !message.isEmpty{Hint(message).padding(12)}
            }
        }
        Color.clear.frame(height:0).onAppear{
            guard !s.preview else{return}
            Task { status=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value }
        }
    }
}

struct GenericInstallControls: View {
    @EnvironmentObject private var s: Store
    @State private var status:GenericProfileStatus?
    @State private var package:URL?
    @State private var digest=""
    @State private var busy=false
    @State private var message=""
    private struct Candidate:Decodable,Sendable{
        let status:String
        let packageSha256:String
        let planDigest:String
        let helperBuild:String
    }
    private func prepare(migration:Bool=false,upgrade:Bool=false,preserveExit:Bool=false){
        let panel=NSSavePanel();panel.nameFieldStringValue=upgrade ? "Roamfin-Generic-Upgrade.pkg" : migration ? "Roamfin-Legacy-Migration.pkg":"Roamfin-Generic-Setup.pkg"
        panel.allowedContentTypes=[UTType(filenameExtension:"pkg") ?? .data]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        busy=true;package=nil
        let request=[upgrade ? "prepare-upgrade" : migration ? "prepare-migration":"prepare-install","--output",url.path]+(preserveExit ? ["--allow-preserved-exit"] : [])
        Task{
            let result=await Task.detached(priority:.utility){() -> Candidate? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:60),
                      rc==0,let data=text.data(using:.utf8) else{return nil}
                return try? JSONDecoder().decode(Candidate.self,from:data)
            }.value
            busy=false
            if let result,result.status=="package-prepared-not-installed"{
                package=url;digest=result.packageSha256;message=migration ? "迁移候选已准备 · 尚未替换旧版":"候选安装包已准备 · 尚未安装"
            }else{message="不能准备安装包。已有旧版本时须先走单独迁移流程。"}
        }
    }
    private func refresh(){
        guard !s.preview else{return}
        Task{status=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value}
    }
    private func activate(){
        busy=true
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,["activate-agent"],timeout:60) else{return false}
                return rc==0
            }.value
            busy=false;message=ok ? "本机后台已响应":"后台未验证，未完成激活。请检查安装及迁移状态。"
            refresh()
        }
    }
    var body:some View{
        if (s.genericProfile ?? status)?.profileStatus=="profile-saved"{
            BoxGroup("通用后台安装",foot:"先生成仅适用于本机配置的安装候选。干净安装不会覆盖既有站点版本；实际安装需在系统安装器中由管理员授权。"){
                Item("准备安装包",message,"shippingbox"){
                    Menu("生成候选…"){
                        Button("干净安装"){prepare()}
                        Button("干净安装 · 授权保留出口"){
                            s.confirm("授权受限公网分流候选？","仅适用于已经单独安全停用其他路线控制器的 Mac。系统管理员安装后，仍需要选择保留出口模式。不会自动接管既有退出节点所有权。",action:"生成"){prepare(preserveExit:true)}
                        }
                        Button("通用升级 / 重新授权"){
                            s.confirm("生成通用升级候选？","核对已安装组件与旧策略代数，备份后替换。须先停用旧用户代理；不会改变账号、发布者或 Base Network 身份。失败时恢复原组件。",action:"生成"){prepare(upgrade:true)}
                        }
                        Button("通用升级 · 授权保留出口"){
                            s.confirm("重新授权受限公网分流候选？","确认其他控制器已停用。经管理员安装后，允许保留现有已选出口并只应用签名公网 IPv4 前缀。",action:"生成"){prepare(upgrade:true,preserveExit:true)}
                        }
                        Button("迁移旧版站点安装"){
                            s.confirm("创建旧版迁移候选？","固定当前旧版组件摘要；必须先在原版中停用并移除旧用户代理，确认活动路由已恢复。生成包本身不改系统。",action:"生成"){prepare(migration:true)}
                        }
                    }.disabled(busy || s.preview)
                }
                Line()
                Item("激活用户代理", status?.agentState ?? status?.runtimeState ?? "尚未验证","person.badge.shield.checkmark"){
                    Button("检查后台"){refresh()}.disabled(busy || s.preview)
                    Button("激活…"){
                        s.confirm("激活通用用户代理？","将注册当前用户的后台服务；只使用已授权的通用配置，网络模式可能生效。",action:"激活"){activate()}
                    }.disabled(busy || s.preview || status?.runtimeState == "not-activated" || status?.runtimeState == nil)
                }
                if let package{
                    Line()
                    Item("SHA-256",digest,"checkmark.shield"){
                        Button("打开安装包…"){NSWorkspace.shared.open(package)}.disabled(s.preview || busy)
                    }
                }
            }
        }
        Color.clear.frame(height:0).onAppear{
            guard !s.preview else{return}
            Task{status=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value}
        }
    }
}

struct GenericRemovalControls: View {
    @EnvironmentObject private var s:Store
    @State private var busy=false
    @State private var message=""
    @State private var file:URL?
    @State private var digest=""
    @State private var backups:[String]=[]
    @State private var selectedBackup=""
    private func stop(preserve:Bool){
        busy=true
        let args=preserve ? ["deactivate-agent","--preserve-exit"]:["deactivate-agent"]
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let (rc,_)=try? Local.call(Local.resource("roamfinctl").path,args,timeout:35) else{return false}
                return rc==0
            }.value
            busy=false;message=ok ? "用户代理已停用，登录描述已归档":"停用未确认；保留原有文件以供恢复。"
        }
    }
    private func prepare(rollback:Bool=false){
        let panel=NSSavePanel();panel.nameFieldStringValue=rollback ? "Roamfin-Legacy-Rollback.pkg":"Roamfin-Generic-Removal.pkg"
        panel.allowedContentTypes=[UTType(filenameExtension:"pkg") ?? .data]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        busy=true;file=nil
        var args=[rollback ? "prepare-rollback":"prepare-uninstall","--output",url.path]
        if rollback { args += ["--backup-id",selectedBackup] }
        let request=args
        let expectedStatus=rollback ? "rollback-package-prepared-not-installed":"removal-package-prepared-not-installed"
        Task{
            let result=await Task.detached(priority:.utility){() -> String? in
                guard let (rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:60),
                      rc==0,let data=text.data(using:.utf8),let obj=try? JSONSerialization.jsonObject(with:data) as? [String:String],
                      obj["status"]==expectedStatus else{return nil}
                return obj["packageSha256"]
            }.value
            busy=false
            if let result{file=url;digest=result;message=rollback ? "归档恢复候选已生成 · 未运行":"卸载候选已生成 · 未运行"}
            else{message="未生成卸载候选。已安装组件与当前应用不一致或不是通用版本。"}
        }
    }
    private func listBackups(){
        busy=true
        Task{
            backups=await Task.detached(priority:.utility){
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["rollback-list"],timeout:10),
                      rc==0,let bytes=text.data(using:.utf8),let result=try? JSONDecoder().decode([String].self,from:bytes) else{return [] as [String]}
                return result
            }.value
            busy=false
            if !backups.contains(selectedBackup){selectedBackup=backups.first ?? ""}
        }
    }
    var body:some View{
        if !s.preview && Local.exists(URL(fileURLWithPath:"/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/agent-v2")) {
            BoxGroup("通用后台停用与卸载",foot:"只支持当前可核实的通用后台版本。卸载将归档系统组件，保留本机配置，需本人授权。"){
                Item("停用用户代理","可仅停用并保留出口，或释放程序自己选择的已核实出口。","stop.circle"){
                    Menu("停用…"){
                        Button("释放自有出口并停用"){
                            s.confirm("停用通用用户代理？","只释放本程序已核实的自有出口并停止后台；手动出口保留。",action:"停用"){stop(preserve:false)}
                        }
                        Button("仅停用，保留出口"){
                            s.confirm("保留出口并停用？","当前出口不会被更改；租约失效后程序托管路由将清理。",action:"停用"){stop(preserve:true)}
                        }
                    }.disabled(busy)
                }
                Line()
                Item("归档旧出口归属","仅在用户代理已停用时移除旧归属标记；当前 Tailscale 出口保持不变。","archivebox"){
                    Button("转为手动出口…"){
                        s.confirm("归档旧出口归属？","不更改当前出口，只归档旧程序的所有权记录。若当前仍选择原出口，新后台将视为手动选择。",action:"归档"){
                            busy=true
                            Task{
                                let ok=await Task.detached(priority:.utility){
                                    guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,["detach-ownership"],timeout:15) else{return false};return rc==0
                                }.value
                                busy=false;message=ok ? "归属已归档，当前出口未更改。":"归属未归档，请先停用并归档用户代理。"
                            }
                        }
                    }.disabled(busy || s.preview)
                }
                Line()
                Item("准备卸载包",message,"archivebox"){
                    Button("生成卸载候选…"){prepare()}.disabled(busy)
                }
                Line()
                Item("恢复已归档版本","需先停用通用代理；仅生成指定备份的恢复候选。","clock.arrow.circlepath"){
                    Button("查看归档"){listBackups()}.disabled(busy)
                    if !backups.isEmpty {
                        Picker("归档",selection:$selectedBackup){ForEach(backups,id:\.self){Text($0).tag($0)}}.labelsHidden().frame(width:180)
                        Button("生成恢复包…"){prepare(rollback:true)}.disabled(busy || selectedBackup.isEmpty)
                    }
                }
                if let file{
                    Line()
                    Item("SHA-256",digest,"checkmark.shield"){
                        Button("打开卸载包…"){NSWorkspace.shared.open(file)}.disabled(busy)
                    }
                }
            }
        }
    }
}


struct LegacyMigrationPreview: View {
    @EnvironmentObject private var s:Store
    @State private var busy=false
    @State private var message=""
    @State private var preview:Result?
    private struct Result:Decodable,Sendable{
        struct Sample:Decodable,Sendable{let gateway:String;let mac:String}
        let status:String
        let networkSample:Sample
        let lan:String
        let exitId:String
        let exitIPv4:String
        let previousMode:String
        let suggestedMode:String
    }
    private func select(){
        let panel=NSOpenPanel();panel.allowedContentTypes=[.json]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        busy=true
        Task{
            let value=await Task.detached(priority:.utility){() -> Result? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["migration-preview","--file",url.path],timeout:10),
                      rc==0,let data=text.data(using:.utf8) else{return nil}
                return try? JSONDecoder().decode(Result.self,from:data)
            }.value
            busy=false;preview=value;message=value == nil ? "旧配置格式未核验，请手动重新确认。":"已只读核验，不会直接沿用旧授权。"
        }
    }
    var body:some View{
        BoxGroup("沿用现有配置（只读预览）",foot:"可从旧版 settings.json 了解候选网络、网关和出口。必须重新核对当前身份、公钥、规则服务和权限。"){
            Item("旧版配置文件",message,"doc.text.magnifyingglass"){
                Button("选择配置…"){select()}.disabled(busy || s.preview)
            }
            if let p=preview{
                Line()
                Item("可信入口候选",p.networkSample.gateway){Tail(p.networkSample.mac)}
                Line()
                Item("内网候选"){Tail(p.lan)}
                Line()
                Item("出口候选",p.exitId){Tail(p.exitIPv4)}
                Line()
                Item("旧模式 / 建议初始模式"){Tail(p.previousMode+" / "+p.suggestedMode)}
            }
        }
    }
}
