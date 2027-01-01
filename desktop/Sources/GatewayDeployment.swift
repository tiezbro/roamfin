import SwiftUI
import AppKit
import CryptoKit

// A clean gateway transaction is selected and staged explicitly, with a
// separately confirmed digest. No actions run while rendering previews.
struct GatewayDeployment: View {
    @EnvironmentObject private var s: Store
    @Binding var deployment: GatewayDeploymentState
    private var inputs: GatewayDeploymentState.Inputs { deployment.inputs }
    @Binding var alias: String
    @Binding var identity:String
    @State private var busy = false
    struct Manifest: Decodable {
        struct Entry: Decodable { let architecture: String; let file: String; let sha256: String }
        let schema: Int
        let artifacts: [Entry]
    }
    private func loadProposal(){
        guard !s.preview,!busy else{return}
        let panel=NSOpenPanel()
        guard panel.runModal() == .OK,let url=panel.url,let n=(try? url.resourceValues(forKeys:[.fileSizeKey]))?.fileSize,n>0,n<65536,
              let raw=try? Data(contentsOf:url) else{deployment.clearPlan();return}
        deployment.load(raw,url:url)
    }
    struct Observation: Decodable { let fingerprint: String; let platform: String; let architecture: String }
    private func probe() {
        guard s.canConfigureGateway, !s.preview, !alias.isEmpty, !busy else{return}
        let generation=deployment.generation, requestedAlias=alias
        let args=["inspect-gateway","--alias",requestedAlias]
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> Observation? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,args,timeout:25),rc==0 else{return nil}
                return try? JSONDecoder().decode(Observation.self,from:Data(text.utf8))
            }.value
            busy=false
            guard generation==deployment.generation,requestedAlias==alias else{return}
            if let result {
                guard inputs.pin.isEmpty || inputs.pin == result.fingerprint else {
                    deployment.message="SSH 主机指纹与已核对的部署目标不符。已保留原指纹，请核对别名和主机。"
                    return
                }
                deployment.inputs.pin=result.fingerprint
                if ["amd64","arm64"].contains(result.architecture){deployment.inputs.architecture=result.architecture}
                deployment.message="已从严格核对的 SSH 连接得到主机指纹 · "+result.platform+"。请确认下方直连地址属于同一主机。"
            }else{deployment.message="只读探测失败；请先核对 SSH 信任。"}
        }
    }
    private func provisionAccount(){
        guard !s.preview,!busy,!inputs.host.isEmpty,UInt16(inputs.port) != nil,inputs.pin.wholeMatch(of:#/[a-f0-9]{64}/#) != nil,
              let data=try? Data(contentsOf:Local.resource("gateway/manifest.json")),
              let manifest=try? JSONDecoder().decode(Manifest.self,from:data),manifest.schema==1,
              let entry=manifest.artifacts.first(where:{$0.architecture==inputs.architecture}),entry.file=="roamfin-rules-linux-"+inputs.architecture else{return}
        let image=Local.resource("gateway/"+entry.file).path
        var args=["gateway-account","--host",inputs.host,"--port",inputs.port,"--host-key",inputs.pin,"--artifact",image,"--artifact-sha256",entry.sha256,"--confirm-create-roamfin"]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        let generation=deployment.generation
        s.confirm("创建专用网关服务账号？","目标 "+inputs.host+":"+inputs.port+"；仅创建非登录 roamfin 用户及组，复用已有匹配账号，不安装服务、不修改网络。制品 SHA-256："+entry.sha256,action:"创建并核验"){
            guard s.canConfigureGateway,generation==deployment.generation,!busy else{return}
            busy=true
            Task{
                let ok=await Task.detached(priority:.utility){
                    guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:160) else{return false};return rc==0
                }.value
                busy=false
                guard generation==deployment.generation else{return}
                deployment.message=ok ? "专用服务账号已核验，可生成部署计划。":"未核实服务账号；请检查已存在的名称、组或 SSH 权限。"
            }
        }
    }
    private func prepare() {
        guard inputs.preparationIssue == nil,!busy,!s.preview else{return}
        let panel=NSSavePanel();panel.nameFieldStringValue="Roamfin-Gateway-Proposal.json"
        guard panel.runModal() == .OK,s.canConfigureGateway,let url=panel.url else{deployment.clearPlan();return}
        let generation=deployment.beginPreparation()
        guard let data=try? Data(contentsOf:Local.resource("gateway/manifest.json")),
              let manifest=try? JSONDecoder().decode(Manifest.self,from:data),manifest.schema==1,
              let entry=manifest.artifacts.first(where:{$0.architecture==inputs.architecture}),
              entry.file=="roamfin-rules-linux-"+inputs.architecture,
              entry.sha256.wholeMatch(of:#/[a-f0-9]{64}/#) != nil else{
            deployment.message="未找到已校验的 Linux 制品。";return
        }
        let image=Local.resource("gateway/"+entry.file).path
        var args=["gateway-prepare","--host",inputs.host,"--port",inputs.port,"--host-key",inputs.pin,
                  "--artifact",image,"--artifact-sha256",entry.sha256,
                  "--base",inputs.baseID,"--endpoint",inputs.endpoint,"--source","openclash","--proposal",url.path]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> GatewayDeploymentState.Proposal? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:165),rc==0 else{return nil}
                return try? JSONDecoder().decode(GatewayDeploymentState.Proposal.self,from:Data(text.utf8))
            }.value
            busy=false
            deployment.finishPreparation(result,url:url,artifact:entry.sha256,for:generation)
        }
    }
    private func apply(_ confirmed: UUID) {
        guard s.canConfigureGateway,!s.preview,!busy,deployment.generation==confirmed,let plan=deployment.plan,plan.canApply else{return}
        var args=["gateway-apply","--proposal",plan.url.path,"--digest",plan.proposal.digest]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        let generation=deployment.beginVerification()
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> GatewayDeploymentState.Health? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:260),rc==0 else{return nil}
                return try? JSONDecoder().decode(GatewayDeploymentState.Health.self,from:Data(text.utf8))
            }.value
            busy=false
            deployment.finishApply(result,for:generation)
        }
    }
    private func status(_ selected: UUID) {
        guard s.canConfigureGateway,!s.preview,!busy,deployment.generation==selected,let plan=deployment.plan else{return}
        var args=["gateway-status","--proposal",plan.url.path,"--digest",plan.proposal.digest]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        let generation=deployment.beginVerification()
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> GatewayDeploymentState.HealthStatus? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:30),rc==0 else{return nil}
                return try? JSONDecoder().decode(GatewayDeploymentState.HealthStatus.self,from:Data(text.utf8))
            }.value
            busy=false
            deployment.finishStatus(result,for:generation)
        }
    }
    var body: some View {
        BoxGroup("规则网关部署",foot:"仅支持已有 Tailscale 和 OpenClash 的 Linux/OpenWrt 设备。需要独立可信 SSH 主机指纹和已创建的非登录 roamfin 服务账号。不会安装或修改 Tailscale、OpenClash 或防火墙。"){
            Item("现有 SSH 别名","只读取得已信任主机的指纹"){
                TextField("路由器 SSH 别名",text:$alias).textFieldStyle(.roundedBorder).frame(width:190)
                Button("探测"){probe()}.disabled(alias.isEmpty || busy || s.preview)
            }
            Line()
            Item("直连 SSH 管理地址","root 公钥认证 · 不保存密码"){
                TextField("IPv4",text:$deployment.inputs.host).textFieldStyle(.roundedBorder).frame(width:145)
                TextField("端口",text:$deployment.inputs.port).textFieldStyle(.roundedBorder).frame(width:57)
            }
            Line()
            Item("主机指纹","独立核对后使用 64 位 SHA-256"){
                TextField("SHA-256",text:$deployment.inputs.pin).textFieldStyle(.roundedBorder).frame(width:215)
            }
            Line()
            Item("Linux 架构"){
                Picker("架构",selection:$deployment.inputs.architecture){Text("x86_64").tag("amd64");Text("ARM64").tag("arm64")}.labelsHidden().frame(width:120)
            }
            Line()
            Item("SSH 身份文件","可选；保留在本机，不读取私钥内容"){
                Tail(identity.isEmpty ? "默认 SSH 密钥":(identity as NSString).lastPathComponent)
                Button("选取…"){
                    let panel=NSOpenPanel();panel.showsHiddenFiles=true
                    panel.directoryURL=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
                    if panel.runModal() == .OK,let url=panel.url{identity=url.path}
                }.disabled(busy)
                if !identity.isEmpty{Button("清除"){identity=""}.disabled(busy)}
            }
            Line()
            Item("专用服务账号","如尚未创建，可明确授权创建非登录账户。"){Button("创建并核验…"){provisionAccount()}.disabled(inputs.host.isEmpty || UInt16(inputs.port)==nil || inputs.pin.wholeMatch(of:#/[a-f0-9]{64}/#)==nil || busy || s.preview)}
            Line()
            let issue=inputs.preparationIssue
            Item("生成并暂存部署计划",issue ?? "暂存不激活。"){
                if busy{ProgressView().controlSize(.small)}
                Button("打开已有计划…"){loadProposal()}.disabled(busy || s.preview)
                Button("准备部署…"){prepare()}.disabled(issue != nil || busy || s.preview)
            }
            if let plan=deployment.plan {
                let p=plan.proposal, selected=deployment.generation
                let preparedHost=inputs.host+":"+inputs.port
                Line()
                Item("待确认计划",preparedHost+" · "+inputs.endpoint){Tail(p.taskId)}
                Item("制品 SHA-256"){Text(plan.artifact).font(.caption.monospaced()).textSelection(.enabled)}
                Item("计划摘要"){Text(p.digest).font(.caption.monospaced()).textSelection(.enabled)}
                if let repairStatus=plan.repairStatus {
                    Item("故障修复 Prompt","不含 SSH 私钥、密码、授权链接或实际地址。"){
                        Button("复制修复 Prompt"){
                            guard selected==deployment.generation else{return}
                            let prompt="Roamfin 网关事务 "+p.taskId+"，已批准的计划 SHA-256 "+p.digest+"，状态 "+repairStatus+"。先核对本机保存的计划、预先信任的设备指纹、独立回滚回执；只读获取 gateway-status。若未提交，禁止重复安装，等待或核实守护回滚；若已回滚，核对原服务和归档后重新规划；若已提交，核验当前实际证书同步。不得修改 Tailscale、OpenClash、防火墙、账号或其他服务。仅对新的明确修复计划请求授权，记录实际观察、失败步骤、恢复证据。"
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(prompt,forType:.string)
                        }
                    }
                }
                Item("运行部署","只安装新的规则服务；独立回滚守护先行。"){
                    Button("核查事务"){status(selected)}.disabled(busy || s.preview)
                    Button("确认安装…"){
                        s.confirm("确认按此计划安装规则服务？","目标 "+preparedHost+"；规则端点 "+inputs.endpoint+"；Base Network "+inputs.baseID+"。只安装 OpenClash 规则同步服务，保留现有网络。制品 SHA-256："+plan.artifact+"；计划 SHA-256："+p.digest,action:"确认安装"){apply(selected)}
                    }.buttonStyle(.borderedProminent).disabled(busy || !plan.canApply || s.preview)
                }
            }
            if !deployment.message.isEmpty{Hint(deployment.message).padding(12)}
        }
    }
}

struct RuleEnrollmentControls: View {
    @EnvironmentObject private var s: Store
    @State private var busy=false
    @State private var message=""
    private func exportCSR(){
        let p=NSSavePanel();p.nameFieldStringValue="roamfin-device.csr"
        guard p.runModal() == .OK,let url=p.url else{return}
        busy=true
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["request-enrollment"],timeout:15),rc==0,text.hasPrefix("-----BEGIN CERTIFICATE REQUEST-----") else{return false}
                do {try Data((text+"\n").utf8).write(to:url,options:.withoutOverwriting);return true}catch{return false}
            }.value
            busy=false; message=ok ? "设备公钥申请已导出。交给管理员签发；私钥留在本机。" : "未能导出申请，请检查本机已验证配置或文件是否存在。"
        }
    }
    private func chooseEnrollment(){
        let p=NSOpenPanel()
        guard p.runModal() == .OK,let url=p.url,
              let size=(try? url.resourceValues(forKeys:[.fileSizeKey]))?.fileSize,size>0,size<4*1024*1024,
              let raw=try? Data(contentsOf:url) else{return}
        let digest=SHA256.hash(data:raw).map{String(format:"%02x",$0)}.joined()
        s.confirm("导入设备签名证书？","仅在签名、发布者、角色、Base Network、端点和本机设备密钥全部匹配后保存。SHA-256："+digest,action:"核验并导入"){
            busy=true
            Task{
                let ok=await Task.detached(priority:.utility){
                    guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,["import-enrollment","--file",url.path,"--digest",digest],timeout:15) else{return false}
                    return rc==0
                }.value
                busy=false;message=ok ? "设备签名证书已验证并保存；可同步规则。" : "证书未保存：签名、权限、有效期或设备绑定不一致。"
                if ok { s.refresh() }
            }
        }
    }
    var body: some View {
        Item("设备证书授权","成员不需要 SSH；仅交换公开申请和签名证书。"){
            if busy{ProgressView().controlSize(.small)}
            Button("导出申请…"){exportCSR()}.disabled(busy || s.preview)
            Button("导入证书…"){chooseEnrollment()}.disabled(busy || s.preview)
        }
        if !message.isEmpty{Hint(message).padding(12)}
    }
}

struct GatewayAdminControls: View {
    @EnvironmentObject private var s: Store
    @State private var proposalURL:URL?
    @State private var digest=""
    @State private var identity=""
    @State private var shareRole="team-member"
    @State private var grantRole="team-member"
    @State private var deviceKey=""
    @State private var busy=false
    @State private var message=""
    private func selectProposal(){
        let p=NSOpenPanel()
        guard p.runModal() == .OK,let url=p.url,let n=(try? url.resourceValues(forKeys:[.fileSizeKey]))?.fileSize,n>0,n<65536,
              let raw=try? Data(contentsOf:url) else{return}
        proposalURL=url;digest=SHA256.hash(data:raw).map{String(format:"%02x",$0)}.joined()
    }
    private func perform(_ action:String,extra:[String]){
        guard s.genericProfile?.administrator == true,!busy,!s.preview,let file=proposalURL,!digest.isEmpty else{return}
        var args=[action,"--proposal",file.path,"--digest",digest]+extra
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> [String:String]? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:50),rc==0 else{return nil}
                return try? JSONDecoder().decode([String:String].self,from:Data(text.utf8))
            }.value
            busy=false
            if let result{
                if action=="gateway-grant",let fp=result["deviceKey"]{deviceKey=fp;message="签名已核对并保存。设备指纹："+fp}
                else{message=action=="gateway-revoke" ? "已取得撤销回执；实际 Tailnet 访问权限仍由其管理端独立控制。" : "签名已核对，文件保存在选定位置。"}
            }else{message="未取得完整回执。请确认管理员身份、网关计划、SSH 和输出文件；如签发中断，先检查授权状态。"}
        }
    }
    private func share(){
        let panel=NSSavePanel();panel.nameFieldStringValue="Base-Network.roamfin"
        guard panel.runModal() == .OK,let url=panel.url else{return}
        let role=shareRole
        s.confirm("签名团队配置？",role=="shared-exit" ? "只分享出口，不包含内网范围或可信入口。":"分享当前已批准团队内网范围和可信入口；实际 Tailscale 权限须另行核对。",action:"签名并保存"){
            perform("gateway-share",extra:["--role",role,"--output",url.path,"--ttl","168h"])
        }
    }
    private func grant(){
        let open=NSOpenPanel()
        guard open.runModal() == .OK,let csr=open.url,let n=(try? csr.resourceValues(forKeys:[.fileSizeKey]))?.fileSize,n>0,n<=65536,let raw=try? Data(contentsOf:csr) else{return}
        let csrDigest=SHA256.hash(data:raw).map{String(format:"%02x",$0)}.joined()
        let panel=NSSavePanel();panel.nameFieldStringValue="roamfin-enrollment.json"
        guard panel.runModal() == .OK,let url=panel.url else{return}
        let role=grantRole
        s.confirm("授权设备规则证书？","证书绑定所选申请文件的设备公钥和角色，七天后失效；不会增加 LAN 或系统管理权限。申请 SHA-256："+csrDigest+"。",action:"签发并保存"){
            perform("gateway-grant",extra:["--role",role,"--csr",csr.path,"--csr-digest",csrDigest,"--output",url.path,"--ttl","168h"])
        }
    }
    var body:some View{
        BoxGroup("发布与成员授权",foot:"使用已提交的部署计划，通过固定主机指纹连接发布者。成员无需 SSH。导出的团队配置与证书都在本机验证签名。"){
            Item("网关部署计划",proposalURL?.lastPathComponent ?? "尚未选择"){
                Button("选择计划…"){selectProposal()}.disabled(busy || s.preview)
            }
            Line()
            Item("SSH 身份文件","可选，保持在本机"){
                Tail(identity.isEmpty ? "默认密钥":(identity as NSString).lastPathComponent)
                Button("选取…"){
                    let p=NSOpenPanel();p.showsHiddenFiles=true
                    p.directoryURL=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
                    if p.runModal() == .OK,let u=p.url{identity=u.path}
                }.disabled(busy || s.preview)
                if !identity.isEmpty {Button("清除"){identity=""}.disabled(busy)}
            }
            Line()
            if let file=proposalURL,s.genericProfile?.routerAlias == nil {
                DisclosureGroup("通过已绑定的部署计划更新网络身份") {
                    let args=["refresh-identity","--proposal",file.path,"--digest",digest]
                        + (identity.isEmpty ? [] : ["--identity",identity])
                    BaseIdentityReview(arguments:args,busy:$busy)
                }.padding(15)
                Line()
            }
            Item("共享配置","七天有效；不授予 Tailnet 权限"){
                Picker("角色",selection:$shareRole){
                    Text("团队成员").tag("team-member");Text("仅共享出口").tag("shared-exit")
                }.labelsHidden().frame(width:140)
                Button("签名导出…"){share()}.disabled(proposalURL==nil || busy || s.preview)
            }
            Line()
            Item("签发设备证书","选择成员导出的 CSR"){
                Picker("角色",selection:$grantRole){
                    Text("管理员本机").tag("administrator");Text("团队成员").tag("team-member");Text("仅共享出口").tag("shared-exit")
                }.labelsHidden().frame(width:140)
                Button("签发证书…"){grant()}.disabled(proposalURL==nil || busy || s.preview)
            }
            Line()
            Item("撤销规则访问","设备公钥 SHA-256 指纹"){
                TextField("设备指纹",text:$deviceKey).textFieldStyle(.roundedBorder).frame(width:185)
                Button("撤销…",role:.destructive){
                    let key=deviceKey
                    s.confirm("撤销该设备规则访问？","只撤销指定设备的规则服务权限，不修改 Tailscale ACL 或其他成员。",action:"撤销",danger:true){perform("gateway-revoke",extra:["--device-key",key])}
                }.disabled(proposalURL==nil || busy || s.preview || deviceKey.wholeMatch(of:#/[a-f0-9]{64}/#)==nil)
            }
            if busy{ProgressView().controlSize(.small).padding(10)}
            if !message.isEmpty{Hint(message).padding(12)}
        }
    }
}

struct GenericManagementAliases: View {
    @EnvironmentObject private var s:Store
    @State private var router=""
    @State private var exit=""
    @State private var loaded=false
    @State private var oldRouter=""
    @State private var oldExit=""
    @State private var busy=false
    @State private var message=""
    struct Observation:Decodable{let platform:String;let architecture:String;let fingerprint:String;let root:Bool;let serviceManager:String}
    private func verify(_ alias:String){
        guard s.genericProfile?.administrator == true,!alias.isEmpty,!busy,!s.preview else{return}
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> Observation? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["inspect-gateway","--alias",alias],timeout:25),rc==0 else{return nil}
                return try? JSONDecoder().decode(Observation.self,from:Data(text.utf8))
            }.value
            busy=false
            if let result{message="已核对受信 SSH 连接："+result.platform+" / "+result.architecture+" / "+(result.root ? "root":"普通用户")+"；主机指纹："+result.fingerprint}
            else{message="SSH 只读探测失败，请核对主机指纹、别名及登录权限。"}
        }
    }
    private func path(){
        guard s.genericProfile?.administrator == true,!busy,!s.preview else{return}
        busy=true
        Task{
            let state=await Task.detached(priority:.utility){() -> String? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["gateway-path"],timeout:40),rc==0,
                      let obj=try? JSONDecoder().decode([String:String].self,from:Data(text.utf8)) else{return nil}
                return obj["status"]
            }.value
            busy=false
            switch state{
            case "same-host-candidate":message="同机引擎及转发组件已观察到；真实流量尚需验证。"
            case "separate-default-gateway-candidate":message="独立出口的 IPv4 默认网关与 OpenClash 设备接口匹配；这不是实际报文流向证明。"
            default:message="未核对转发布局；检查默认网关、OpenClash、Tailscale 和转发。"
            }
        }
    }
    var body:some View{
        BoxGroup("管理员管理连接",foot:"保存别名前会通过 SSH 重新核对主机指纹与入口证据。别名和认证信息只在本机使用。"){
            Item("OpenClash 管理设备"){
                TextField("SSH 别名",text:$router).textFieldStyle(.roundedBorder).frame(width:185)
                Button("只读探测"){verify(router)}.disabled(router.isEmpty || busy || s.preview)
            }
            Line()
            Item("独立出口设备","同机部署留空"){
                TextField("SSH 别名",text:$exit).textFieldStyle(.roundedBorder).frame(width:185)
                Button("只读探测"){verify(exit)}.disabled(exit.isEmpty || busy || s.preview)
            }
            Line()
            Item("核对设备布局","仅观察默认网关和组件，不改变远端网络"){
                Button("核对布局"){path()}.disabled(oldRouter.isEmpty || router != oldRouter || exit != oldExit || busy || s.preview)
            }
            if router != oldRouter || exit != oldExit {
                Line()
                BaseIdentityReview(arguments:["management-aliases","--old-router",oldRouter,"--old-exit",oldExit,"--router",router,"--exit",exit], issue:GatewayDeploymentState.aliasIssue(router,exit), busy:$busy){ receipt in
                    oldRouter=router
                    oldExit=exit
                    message="管理别名已核对。"+receipt
                }
            }
            if !message.isEmpty{Hint(message).padding(12)}
        }.disabled(busy || s.preview).onAppear{
            if !loaded{oldRouter=s.genericProfile?.routerAlias ?? "";oldExit=s.genericProfile?.exitAlias ?? "";router=oldRouter;exit=oldExit;loaded=true}
        }
    }
}
