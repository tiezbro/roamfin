import SwiftUI
import UniformTypeIdentifiers

struct GenericRulesSync: View {
    @EnvironmentObject private var s: Store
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
        if let value=s.genericProfile, value.saved {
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
                            s.refresh()
                            busy=false
                        }
                    }.disabled(busy || s.preview)
                }
            }
        }
        if s.genericProfile?.administrator == true {GatewayAdminControls()}
    }
}

struct BaseIdentityReview: View {
    @EnvironmentObject private var s: Store
    let arguments: [String]
    var issue: String?
    @Binding var busy: Bool
    var saved: (String) -> Void = { _ in }
    @State private var evidence: BaseIdentityPreview?
    @State private var receipt = ""
    @State private var acceptInterface = false
    @State private var probeAddress = ""
    private var reviewArgs:[String] {BaseIdentityPreview.reviewArguments(arguments,router:probeAddress)}
    @State private var message = ""
    @State private var generation = UUID()

    private func reset() {
        generation = UUID()
        evidence = nil
        acceptInterface = false
        message = ""
    }
    private func request(_ args: [String], saving: Bool) {
        guard !busy, !s.preview, issue == nil, s.canConfigureGateway else { return }
        reset()
        receipt = ""
        let token = generation
        busy = true
        Task {
            let response = await Task.detached(priority: .utility) {
                try? Local.call(Local.resource("roamfinctl").path, args, timeout: 45)
            }.value
            busy = false
            // A field change, new observed link, or a changed deployment pin
            // invalidates a preview even if the user later restores that field.
            guard generation == token else { if saving { s.refresh() }; return }
            guard let (code, text) = response, code == 0 else {
                message = BaseIdentityPreview.failure(response?.1 ?? "")
                return
            }
            let data = Data(text.utf8)
            if saving {
                guard let result = try? JSONDecoder().decode(BaseIdentityChange.self, from: data),
                      let detail = result.message else {
                    message = "未能核实保存结果，请先刷新本机状态。"
                    s.refresh()
                    return
                }
                receipt = detail
                if result.status == "profile-saved" { saved(detail) }
                s.refresh()
            } else if let value = try? JSONDecoder().decode(BaseIdentityPreview.self, from: data),
                      value.status == "identity-preview", !value.confirmation.isEmpty {
                evidence = value
            } else { message = "未取得可核对的身份档案，请检查应用与命令行工具版本。" }
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("外部延迟探测覆盖（可选）")
                TextField("已确认的内网路由器 IPv4",text:$probeAddress).textFieldStyle(.roundedBorder)
            }
            Hint(arguments.first == "init-admin"
                 ? "默认使用唯一可信网关。只有多个入口或需要特殊测量时才填写覆盖地址。"
                 : "留空将移除独立覆盖并恢复唯一可信网关自动探测。多个入口未指定时不猜测目标。")
            if !receipt.isEmpty { Hint(receipt) }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Text(issue ?? (message.isEmpty && evidence == nil && receipt.isEmpty ? "只读采集，核对后再保存。" : message)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                Spacer()
                Button(evidence == nil ? "采集并核对身份" : "重新采集") {
                    request(reviewArgs + ["--preview"], saving:false)
                }.disabled(issue != nil)
            }
            if let value = evidence {
                if arguments.contains("--replace-entrances") {
                    Hint("确认后，所有旧入口将由下列入口替换。请核实没有遗漏其他内网。")
                }
                Text("拟确认的全部内网范围 · " + (value.lan.isEmpty ? "无" : value.lan.joined(separator:"、")))
                    .font(.callout.weight(.medium)).textSelection(.enabled)
                if let pin = value.routerPin { Text("管理主机 SHA-256 · " + pin).font(.caption.monospaced()).textSelection(.enabled) }
                if let pin = value.exitPin { Text("出口主机 SHA-256 · " + pin).font(.caption.monospaced()).textSelection(.enabled) }
                ForEach(Array((value.history ?? []).enumerated()), id: \.offset) { _, item in
                    Text("历史入口 · \(item.cidr ?? "旧版未标网段") · \(item.gateway) · \(item.mac)").font(.caption).textSelection(.enabled)
                }
                ForEach(value.observations, id: \.self) { text in Hint(text) }
                if let reason = value.blockingReason { Hint(reason) }
                ForEach(Array((value.observed ?? []).enumerated()), id: \.offset) { _, item in
                    Text("\(item.label) · \(item.cidr) · \(item.gateway) · \(item.mac)\(item.probePortLabel)").font(.callout).textSelection(.enabled)
                }
                if value.lan.isEmpty {
                    Hint("尚无可确认的 LAN 范围，无法保存。")
                } else if !value.missing.isEmpty {
                    Hint("本轮尚未证实的客户端网关：" + value.missing.joined(separator:"、") + "。可在这些内网中核对本机物理入口。")
                }
                if value.hasCandidates {
                    ForEach(value.candidates.indices, id:\.self) { index in
                        let item = value.candidates[index]
                        Text("待确认接口 · \(item.cidr) · \(item.gateway) · \(item.mac)\(item.probePortLabel)").font(.callout).textSelection(.enabled)
                    }
                    Toggle("我确认上述待确认接口都是客户端实际网关", isOn:$acceptInterface).toggleStyle(.checkbox)
                    Hint("直连接口缺少 DHCP 网关证据。旁路由或仅提供出口的设备不能据此登记。缺少可信入口时，须确认真实网关或重新采集。")
                }
                Text(value.probeSummary).font(.callout).textSelection(.enabled)
                if value.removesProbe == true {
                    Hint("新档案生效后将移除旧覆盖，使用唯一可信网关。")
                } else if value.probeRouter != nil {
                    Hint("仅在授权子网路径核实后探测。此地址不用于识别入口或管理设备。")
                }
                HStack {
                    Text("请核对内网范围和入口。已安装的后台须重新授权后才能切换档案。")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                    Spacer()
                    Button("取消"){reset()}
                    Button(value.confirmTitle) {
                        if let args = value.confirmed(reviewArgs, acceptInterface:acceptInterface) {
                            request(args, saving:true)
                        }
                    }.buttonStyle(.borderedProminent)
                    .disabled(value.confirmed(reviewArgs, acceptInterface:acceptInterface) == nil)
                }
            }
        }.padding(15).disabled(busy || s.preview || !s.canConfigureGateway)
         .onChange(of:arguments) { reset() }
         .onChange(of:probeAddress) { reset() }
         .onChange(of:issue) { reset() }
    }
}

struct AdminProfileSetup: View {
    @EnvironmentObject private var s: Store
    @State private var name=""
    @State private var deployment = GatewayDeploymentState()
    @State private var keyPath=""
    @State private var target=""
    @State private var lan=""
    @State private var routerAlias=""
    @State private var exitAlias=""
    @State private var here=false
    @State private var busy=false
    private var candidates:[TailDevice] {s.last.tailnet.devices.filter{!$0.isLocal && $0.exitCapable && !$0.ipv4.isEmpty}}
    private var selected:TailDevice?{candidates.first{$0.id==target}}
    private var validationIssue:String?{
        if let issue=deployment.adminIssue(name:name,exit:selected.map{($0.id,$0.ipv4)},lan:lan,routerAlias:routerAlias,exitAlias:exitAlias){
            return issue
        }
        if here && lan.isEmpty && routerAlias.isEmpty { return "登记本机入口时，请同时提供获批内网范围。" }
        return here && (s.last.mac.isEmpty || s.last.gateway == "—") ? "未取得可信入口，请刷新网关信息或取消登记。" : nil
    }
    private var arguments:[String] {
        guard let peer=selected else{return []}
        var args=["init-admin","--base",deployment.inputs.baseID,"--name",name,"--publisher",deployment.publisher,"--exit-id",peer.id,
                  "--exit-ip",peer.ipv4,"--endpoint",deployment.inputs.endpoint,"--lan",lan,"--ssh-router",routerAlias,"--ssh-exit",exitAlias]
        if !deployment.inputs.pin.isEmpty {args += ["--router-pin",deployment.inputs.pin]}
        if routerAlias.isEmpty,let plan=deployment.plan,plan.applied,plan.publisher != nil {
            args += ["--proposal",plan.url.path,"--digest",plan.proposal.digest]
            if !keyPath.isEmpty {args += ["--identity",keyPath]}
        }
        if here {args += ["--gateway",s.last.gateway,"--mac",s.last.mac]}
        return args
    }
    var body:some View{
        BoxGroup("初始化管理员配置",foot:"保存前通过受信 SSH 只读采集网关证据。优先使用管理别名，未填写时可复用已核验的部署计划。已有配置不会被覆盖。"){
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
            Item("获批内网范围","多个 CIDR 用英文逗号分隔。留空时可通过 SSH 尝试发现标准 LAN，需核对后批准。"){TextField("IPv4 CIDR",text:$lan).textFieldStyle(.roundedBorder).frame(width:230)}
            Line()
            Item("本机 SSH 别名","选填；不含密码、私钥内容"){
                VStack{TextField("管理设备别名",text:$routerAlias);TextField("独立出口别名",text:$exitAlias)}.textFieldStyle(.roundedBorder).frame(width:230)
            }
            Line()
            Item("登记本地可信入口",s.last.gateway+" · "+s.last.mac){
                Toggle("我确认现在就在 Base Network",isOn:$here).toggleStyle(.checkbox)
            }
        }.disabled(busy || s.preview)
        GatewayDeployment(deployment:$deployment,alias:$routerAlias,identity:$keyPath).disabled(busy)
        BoxGroup("保存管理员配置",foot:"核对发布者公钥、出口和管理主机指纹。保存不会安装服务或改变网络。"){
            BaseIdentityReview(arguments:arguments, issue:s.hasGeneric ? "已有配置，请在 Base Network 中更新身份。" : validationIssue, busy:$busy)
        }
    }
}

struct GenericTrustEntrance: View {
    @EnvironmentObject private var s: Store
    @State private var busy=false
    @State private var here=false
    @State private var lan=""
    @State private var replaceEntrances=false
    private var needsLAN: Bool { s.genericProfile?.profileLan?.isEmpty ?? true }
    private var arguments:[String] {
        BaseIdentityPreview.refreshArguments(firstLAN:lan, physical:here ? (s.last.gateway,s.last.mac) : nil)
            + (replaceEntrances ? ["--replace-entrances"] : [])
    }
    private var issue: String? {
        if !here && !needsLAN && lan.isEmpty && s.genericProfile?.routerAlias == nil && s.genericProfile?.identityRevision != nil {
            return "请填写下方管理别名，或到分流规则选择已绑定的部署计划。也可在 Base 内核对本机入口。"
        }
        if needsLAN || !lan.isEmpty {
            if !GatewayDeploymentState.validLAN(lan) { return "请填写有效的私有 IPv4 网络 CIDR，多个范围用英文逗号分隔。" }
            if lan.isEmpty && (here || s.genericProfile?.routerAlias?.isEmpty != false) { return "请先填写获批内网范围，或配置管理设备 SSH 以自动采集。" }
        }
        return here && (s.last.mac.isEmpty || s.last.gateway=="—") ? "请等待物理网关信息。" : nil
    }
    var body:some View{
        if let p=s.genericProfile, p.canTrustEntrance {
            BoxGroup("Base Network 身份",foot:p.administrator ? "仅在设置或主动更新时读取管理设备。日常切网使用本机证据。" : "入口由管理员签名提供。如需更新，请在加入页面核验新文件。"){
                Item("已确认入口",p.identityRevision.map{"身份版本 "+String($0)} ?? "旧版档案","wifi.router"){
                    Tail(String(p.trustedSampleCount ?? 0)+" 个")
                }
                if let missing=p.identityMissing,!missing.isEmpty{
                    Hint("缺少客户端网关证据 · "+missing.joined(separator:"、")).padding(12)
                }
                if p.identityDigest != nil {
                    Hint("有待切换的身份档案，请到网络诊断查看授权进度。").padding(12)
                }
                if p.administrator {
                    if needsLAN {
                        Line()
                        Item("补充获批内网范围","多个 CIDR 用英文逗号分隔。留空时可从 SSH 发现标准 LAN，再核对范围。"){
                            TextField("IPv4 CIDR",text:$lan).textFieldStyle(.roundedBorder).frame(width:230).disabled(busy || s.preview)
                        }
                    }
                    if !needsLAN {
                        DisclosureGroup("新增获批内网") {
                            Item("新增范围","仅填写新增 CIDR。每个新网段均需核对客户端网关。"){
                                TextField("IPv4 CIDR",text:$lan).textFieldStyle(.roundedBorder).frame(width:210).disabled(busy || s.preview)
                            }
                        }.padding(.horizontal,15)
                    }
                    Line()
                    Item("本机物理入口",s.last.gateway+" · "+s.last.mac){
                        Toggle("我确认现在就在 Base Network",isOn:$here).toggleStyle(.checkbox)
                            .disabled(busy || s.preview)
                    }
                    if (p.trustedSampleCount ?? 0)>0 {
                        DisclosureGroup("更换网关或网卡") {
                            Toggle("仅保留本次核对的入口，移除其余旧入口",isOn:$replaceEntrances)
                                .toggleStyle(.checkbox).disabled(busy || s.preview)
                        }.padding(.horizontal,15)
                    }
                    BaseIdentityReview(arguments:arguments, issue:issue, busy:$busy) { _ in lan="";replaceEntrances=false;here=false}
                }
            }
        }
    }
}

struct GenericInstallControls: View {
    @EnvironmentObject private var s: Store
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
    private func prepare(migration:Bool=false,upgrade:Bool=false,preserveExit:Bool=false,identity:String?=nil){
        guard !s.preview,!busy,identity == nil || (upgrade && s.genericProfile?.identityDigest == identity) else{return}
        let panel=NSSavePanel();panel.nameFieldStringValue=upgrade ? "Roamfin-Generic-Upgrade.pkg" : migration ? "Roamfin-Legacy-Migration.pkg":"Roamfin-Generic-Setup.pkg"
        panel.allowedContentTypes=[UTType(filenameExtension:"pkg") ?? .data]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        busy=true;package=nil
        let request=[upgrade ? "prepare-upgrade" : migration ? "prepare-migration":"prepare-install","--output",url.path]
            + (preserveExit ? ["--allow-preserved-exit"] : []) + (identity.map{["--identity",$0]} ?? [])
        Task{
            let result=await Task.detached(priority:.utility){() -> Candidate? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:60),
                      rc==0,let data=text.data(using:.utf8) else{return nil}
                return try? JSONDecoder().decode(Candidate.self,from:data)
            }.value
            busy=false
            if let result,result.status=="package-prepared-not-installed"{
                package=url;digest=result.packageSha256;message=migration ? "迁移候选已准备 · 尚未替换旧版":"候选安装包已准备 · 尚未安装"
            }else{message=identity == nil ? "不能准备安装包。已有旧版本时须先走单独迁移流程。" : "未生成重新授权候选，请检查旧授权、待切换档案和组件版本。"}
        }
    }
    private func activate(){
        busy=true
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,["activate-agent"],timeout:60) else{return false}
                return rc==0
            }.value
            busy=false;message=ok ? "本机后台已响应。如保留了手动出口，请在网络模式中确认接管。" : "后台未验证，未完成激活。请检查安装及迁移状态。"
            s.refresh()
        }
    }
    var body:some View{
        if let status=s.genericProfile, status.saved || (status.profileStatus == "identity-renewal-pending" && status.identityDigest != nil) {
            BoxGroup("通用后台安装",foot:"先生成仅适用于本机配置的安装候选。干净安装不会覆盖既有站点版本；实际安装需在系统安装器中由管理员授权。"){
                if let identity=status.identityDigest, let proposed=status.proposedBase {
                    DisclosureGroup("核对待授权范围与入口") {
                        Text(proposed.details).font(.callout).textSelection(.enabled)
                            .frame(maxWidth:.infinity,alignment:.leading).fixedSize(horizontal:false,vertical:true)
                    }.padding(15)
                    Item(status.saved ? "待切换的身份档案" : "旧授权已过期，等待更新","在下方选择「仅停用，保留出口」。生成并安装已授权候选后，刷新后台并激活用户代理。","checkmark.shield"){
                        Button("生成重新授权候选…"){
                            s.confirm("为已核对的身份档案重新授权？","请核对待授权范围与入口。沿用已批准的出口权限，绑定下一个策略版本。档案摘要："+identity,action:"生成"){
                                prepare(upgrade:true,identity:identity)
                            }
                        }.disabled(busy || s.preview)
                    }
                    Line()
                }
                Item("准备安装包",message,"shippingbox"){
                    Menu("生成候选…"){
                        Button("干净安装"){prepare()}
                        Button("干净安装 · 授权保留出口"){
                            s.confirm("授权受限公网分流候选？","仅适用于已经单独安全停用其他路线控制器的 Mac。仅供兼容已有保留出口策略，不能据此取得出口所有权。不会自动接管既有退出节点所有权。",action:"生成"){prepare(preserveExit:true)}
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
                    }.disabled(busy || s.preview || status.identityDigest != nil)
                }
                Line()
                Item("激活用户代理", status.agentState ?? status.runtimeState ?? "尚未验证","person.badge.shield.checkmark"){
                    Button("检查后台"){s.refresh()}.disabled(busy || s.loading || s.preview)
                    Button("激活…"){
                        s.confirm("激活通用用户代理？","将注册当前用户的后台服务；只使用已授权的通用配置，网络模式可能生效。",action:"激活"){activate()}
                    }.disabled(busy || s.preview || !status.saved || !status.workerFresh() || status.runtimeState == "not-activated" || status.runtimeState == nil)
                }
                if let package{
                    Line()
                    Item("SHA-256",digest,"checkmark.shield"){
                        Button("打开安装包…"){NSWorkspace.shared.open(package)}.disabled(s.preview || busy)
                    }
                }
            }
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
