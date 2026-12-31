import SwiftUI
import AppKit
import CryptoKit

// A clean gateway transaction is selected and staged explicitly, with a
// separately confirmed digest. No actions run while rendering previews.
struct GatewayDeployment: View {
    @EnvironmentObject private var s: Store
    @Binding var baseID: String
    @Binding var endpoint: String
    @Binding var publisher: String
    @State private var host = ""
    @State private var port = "22"
    @State private var pin = ""
    @State private var architecture = "amd64"
    @Binding var alias: String
    @State private var identity = ""
    @State private var message = ""
    @State private var busy = false
    @State private var proposal: Proposal?
    @State private var proposalURL: URL?
    @State private var preparedHost = ""
    @State private var preparedEndpoint = ""
    @State private var preparedBase = ""
    @State private var preparedArtifact = ""
    @State private var applied = false
    @State private var repairStatus = ""
    struct Manifest: Decodable {
        struct Entry: Decodable { let architecture: String; let file: String; let sha256: String }
        let schema: Int
        let artifacts: [Entry]
    }
    struct Proposal: Decodable { let status: String; let digest: String; let taskId: String; let expires: Int64 }
    struct Health: Decodable { let revision: UInt64; let source: String; let publisherPublicKey: String }
    struct HealthStatus: Decodable { let status: String; let health: Health? }
    struct SavedProposal: Decodable {
        struct Host: Decodable { let address:String; let port:Int; let hostKeySHA256:String }
        struct Plan: Decodable {
            struct Config: Decodable { let baseId:String; let endpoint:String; let source:String }
            let config:Config; let taskId:String; let expires:Int64; let artifactSHA256:String; let architecture:String
        }
        let schema:Int; let host:Host; let plan:Plan
    }
    private func loadProposal(){
        guard !s.preview,!busy else{return}
        let panel=NSOpenPanel()
        guard panel.runModal() == .OK,let url=panel.url,let n=(try? url.resourceValues(forKeys:[.fileSizeKey]))?.fileSize,n>0,n<65536,
              let raw=try? Data(contentsOf:url),let value=try? JSONDecoder().decode(SavedProposal.self,from:raw),value.schema==1,value.plan.config.source=="openclash" else{return}
        let digest=SHA256.hash(data:raw).map{String(format:"%02x",$0)}.joined()
        proposal=Proposal(status:"proposal-only",digest:digest,taskId:value.plan.taskId,expires:value.plan.expires)
        proposalURL=url;preparedHost=value.host.address+":"+String(value.host.port)
        preparedEndpoint=value.plan.config.endpoint;preparedBase=value.plan.config.baseId;preparedArtifact=value.plan.artifactSHA256
        baseID=preparedBase;endpoint=preparedEndpoint;host=value.host.address;port=String(value.host.port)
        pin=value.host.hostKeySHA256;architecture=value.plan.architecture;applied=false
        message="已打开本机计划，尚未执行。CLI 会重新验证计划摘要；可核查历史事务。"
    }
    struct Observation: Decodable { let fingerprint: String; let platform: String; let architecture: String }
    private var ready: Bool {
        !host.isEmpty && UInt16(port) != nil && pin.wholeMatch(of:#/[a-f0-9]{64}/#) != nil &&
        baseID.wholeMatch(of:#/[a-f0-9]{32}/#) != nil && !endpoint.isEmpty && !busy
    }
    private func probe() {
        guard !s.preview, !alias.isEmpty, !busy else{return}
        let args=["inspect-gateway","--alias",alias]
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> Observation? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,args,timeout:25),rc==0 else{return nil}
                return try? JSONDecoder().decode(Observation.self,from:Data(text.utf8))
            }.value
            busy=false
            if let result {
                pin=result.fingerprint
                if ["amd64","arm64"].contains(result.architecture){architecture=result.architecture}
                message="已从严格核对的 SSH 连接得到主机指纹 · "+result.platform+"。请确认下方直连地址属于同一主机。"
            }else{message="只读探测失败；请先核对 SSH 信任。"}
        }
    }
    private func provisionAccount(){
        guard !s.preview,!busy,!host.isEmpty,UInt16(port) != nil,pin.wholeMatch(of:#/[a-f0-9]{64}/#) != nil,
              let data=try? Data(contentsOf:Local.resource("gateway/manifest.json")),
              let manifest=try? JSONDecoder().decode(Manifest.self,from:data),manifest.schema==1,
              let entry=manifest.artifacts.first(where:{$0.architecture==architecture}),entry.file=="roamfin-rules-linux-"+architecture else{return}
        let image=Local.resource("gateway/"+entry.file).path
        var args=["gateway-account","--host",host,"--port",port,"--host-key",pin,"--artifact",image,"--artifact-sha256",entry.sha256,"--confirm-create-roamfin"]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        s.confirm("创建专用网关服务账号？","目标 "+host+":"+port+"；仅创建非登录 roamfin 用户及组，复用已有匹配账号，不安装服务、不修改网络。制品 SHA-256："+entry.sha256,action:"创建并核验"){
            busy=true
            Task{
                let ok=await Task.detached(priority:.utility){
                    guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:160) else{return false};return rc==0
                }.value
                busy=false;message=ok ? "专用服务账号已核验，可生成部署计划。":"未核实服务账号；请检查已存在的名称、组或 SSH 权限。"
            }
        }
    }
    private func prepare() {
        guard ready,!s.preview else{return}
        let panel=NSSavePanel();panel.nameFieldStringValue="Roamfin-Gateway-Proposal.json"
        guard panel.runModal() == .OK,let url=panel.url else{return}
        guard let data=try? Data(contentsOf:Local.resource("gateway/manifest.json")),
              let manifest=try? JSONDecoder().decode(Manifest.self,from:data),manifest.schema==1,
              let entry=manifest.artifacts.first(where:{$0.architecture==architecture}),
              entry.file=="roamfin-rules-linux-"+architecture,
              entry.sha256.wholeMatch(of:#/[a-f0-9]{64}/#) != nil else{
            message="未找到已校验的 Linux 制品。";return
        }
        let image=Local.resource("gateway/"+entry.file).path
        var args=["gateway-prepare","--host",host,"--port",port,"--host-key",pin,
                  "--artifact",image,"--artifact-sha256",entry.sha256,
                  "--base",baseID,"--endpoint",endpoint,"--source","openclash","--proposal",url.path]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        preparedHost=host+":"+port;preparedEndpoint=endpoint;preparedBase=baseID;preparedArtifact=entry.sha256
        busy=true;applied=false;proposal=nil;proposalURL=nil;repairStatus=""
        Task{
            let result=await Task.detached(priority:.utility){() -> Proposal? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:165),rc==0 else{return nil}
                return try? JSONDecoder().decode(Proposal.self,from:Data(text.utf8))
            }.value
            busy=false
            if let result,result.status=="proposal-only"{
                proposal=result;proposalURL=url;message="已暂存制品和计划；尚未安装任何服务。"
            }else{message="预检或暂存失败。检查账号、SSH 主机指纹、规则端点及网关存储；没有授权安装。"}
        }
    }
    private func apply() {
        guard !s.preview,!busy,!applied,let p=proposal,let url=proposalURL,
              preparedBase==baseID,preparedEndpoint==endpoint,
              p.expires>Int64(Date().timeIntervalSince1970) else{return}
        var args=["gateway-apply","--proposal",url.path,"--digest",p.digest]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> Health? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:260),rc==0 else{return nil}
                return try? JSONDecoder().decode(Health.self,from:Data(text.utf8))
            }.value
            busy=false
            if let result,result.revision>0,result.source=="openclash"{
                publisher=result.publisherPublicKey;applied=true
                message="网关服务已返回 mTLS 健康凭证；已填入发布者公钥。另行核验客户端及实际流量路径。"
            }else{repairStatus="未取得安装回执";message="安装未取得健康凭证。不要盲目重试；通过下方核查独立回滚或已提交状态。"}
        }
    }
    private func status() {
        guard !s.preview,!busy,let p=proposal,let url=proposalURL else{return}
        var args=["gateway-status","--proposal",url.path,"--digest",p.digest]
        if !identity.isEmpty{args += ["--identity",identity]}
        let request=args
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> HealthStatus? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:30),rc==0 else{return nil}
                return try? JSONDecoder().decode(HealthStatus.self,from:Data(text.utf8))
            }.value
            busy=false
            repairStatus=result?.status ?? "无法核对事务"
            switch result?.status {
            case "committed":
                if let health=result?.health,preparedBase==baseID,preparedEndpoint==endpoint{publisher=health.publisherPublicKey}
                applied=true;message="事务已提交（历史健康凭证，不代表当前连通）。"
            case "rolled-back":applied=true;message="事务已经回滚，新配置已归档。"
            case "pending-recovery-or-install":message="事务未提交，等待独立回滚或安装结果。"
            case "guard-not-acknowledged":message="回滚守护未确认，需检查隔离网关。"
            default:message="无法核实事务，请勿重试安装。"
            }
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
                TextField("IPv4",text:$host).textFieldStyle(.roundedBorder).frame(width:145)
                TextField("端口",text:$port).textFieldStyle(.roundedBorder).frame(width:57)
            }
            Line()
            Item("主机指纹","独立核对后使用 64 位 SHA-256"){
                TextField("SHA-256",text:$pin).textFieldStyle(.roundedBorder).frame(width:215)
            }
            Line()
            Item("Linux 架构"){
                Picker("架构",selection:$architecture){Text("x86_64").tag("amd64");Text("ARM64").tag("arm64")}.labelsHidden().frame(width:120)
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
            Item("专用服务账号","如尚未创建，可明确授权创建非登录账户。"){Button("创建并核验…"){provisionAccount()}.disabled(host.isEmpty || UInt16(port)==nil || pin.wholeMatch(of:#/[a-f0-9]{64}/#)==nil || busy || s.preview)}
            Line()
            Item("生成并暂存部署计划","需先填写上方网络 ID 与规则端点。暂存不激活。"){
                if busy{ProgressView().controlSize(.small)}
                Button("打开已有计划…"){loadProposal()}.disabled(busy || s.preview)
                Button("准备部署…"){prepare()}.disabled(!ready || s.preview)
            }
            if let p=proposal {
                Line()
                Item("待确认计划",preparedHost+" · "+preparedEndpoint){Tail(p.taskId)}
                Item("制品 SHA-256"){Text(preparedArtifact).font(.caption.monospaced()).textSelection(.enabled)}
                Item("计划摘要"){Text(p.digest).font(.caption.monospaced()).textSelection(.enabled)}
                if !repairStatus.isEmpty {
                    Item("故障修复 Prompt","不含 SSH 私钥、密码、授权链接或实际地址。"){
                        Button("复制修复 Prompt"){
                            let prompt="Roamfin 网关事务 "+p.taskId+"，已批准的计划 SHA-256 "+p.digest+"，状态 "+repairStatus+"。先核对本机保存的计划、预先信任的设备指纹、独立回滚回执；只读获取 gateway-status。若未提交，禁止重复安装，等待或核实守护回滚；若已回滚，核对原服务和归档后重新规划；若已提交，核验当前实际证书同步。不得修改 Tailscale、OpenClash、防火墙、账号或其他服务。仅对新的明确修复计划请求授权，记录实际观察、失败步骤、恢复证据。"
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(prompt,forType:.string)
                        }
                    }
                }
                Item("运行部署","只安装新的规则服务；独立回滚守护先行。"){
                    Button("核查事务"){status()}.disabled(busy || s.preview)
                    Button("确认安装…"){
                        s.confirm("确认按此计划安装规则服务？","目标 "+preparedHost+"；规则端点 "+preparedEndpoint+"；Base Network "+preparedBase+"。只安装 OpenClash 规则同步服务，保留现有网络。制品 SHA-256："+preparedArtifact+"；计划 SHA-256："+p.digest,action:"确认安装"){apply()}
                    }.buttonStyle(.borderedProminent).disabled(busy || applied || preparedBase != baseID || preparedEndpoint != endpoint || p.expires <= Int64(Date().timeIntervalSince1970) || s.preview)
                }
            }
            if !message.isEmpty{Hint(message).padding(12)}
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
                if ok { s.genericProfile=await Task.detached(priority:.utility){GenericProfileStatus.read()}.value }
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
        guard !busy,!s.preview,let file=proposalURL,!digest.isEmpty else{return}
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
        guard !alias.isEmpty,!busy,!s.preview else{return}
        busy=true
        Task{
            let result=await Task.detached(priority:.utility){() -> Observation? in
                guard let(rc,text)=try? Local.call(Local.resource("roamfinctl").path,["inspect-gateway","--alias",alias],timeout:25),rc==0 else{return nil}
                return try? JSONDecoder().decode(Observation.self,from:Data(text.utf8))
            }.value
            busy=false
            if let result{message="已核对受信 SSH 连接："+result.platform+" / "+result.architecture+" / "+(result.root ? "root":"普通用户")+"；主机指纹："+result.fingerprint}
            else{message="SSH 只读探测失败：请核对别名、端口、密钥或登录权限。"}
        }
    }
    private func save(){
        guard !busy,!s.preview else{return}
        let request=["management-aliases","--old-router",oldRouter,"--old-exit",oldExit,"--router",router,"--exit",exit]
        busy=true
        Task{
            let ok=await Task.detached(priority:.utility){
                guard let(rc,_)=try? Local.call(Local.resource("roamfinctl").path,request,timeout:15) else{return false};return rc==0
            }.value
            busy=false
            if ok{oldRouter=router;oldExit=exit;s.refresh();message="本机管理引用已保存，不改变网络模式。"}else{message="未保存；请检查本机管理员身份或旧配置变化。"}
        }
    }
    private func path(){
        guard !busy,!s.preview else{return}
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
        BoxGroup("管理员管理连接",foot:"仅保留本机 SSH 别名；别名中的端口、身份路径和主机密钥仍由本机 SSH 管理。成员看不到管理引用。"){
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
                Button("保存别名…"){s.confirm("保存管理员 SSH 引用？","仅更新本机管理别名，不改后台或网络模式。",action:"保存"){save()}}.disabled(busy || s.preview || (router==oldRouter && exit==oldExit))
                Button("核对布局"){path()}.disabled(oldRouter.isEmpty || router != oldRouter || exit != oldExit || busy || s.preview)
            }
            if !message.isEmpty{Hint(message).padding(12)}
        }.onAppear{
            if !loaded{oldRouter=s.genericProfile?.routerAlias ?? "";oldExit=s.genericProfile?.exitAlias ?? "";router=oldRouter;exit=oldExit;loaded=true}
        }
    }
}
