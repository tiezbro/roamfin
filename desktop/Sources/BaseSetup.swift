import SwiftUI
import AppKit
import UniformTypeIdentifiers

private struct SSHFields:View {
    let title:String
    @Binding var item:OriginHost
    @EnvironmentObject private var s:Store
    @State private var testing=false
    @State private var result:Bool?
    var body:some View {
        BoxGroup(title,foot:"仅在测试时调用 SSH，严格核对已信任的主机密钥。不保存密码或密钥内容。"){
            Item("连接方式","","terminal"){
                Picker("连接方式",selection:$item.alias){
                    Text("SSH 别名").tag(true)
                    Text("主机与端口").tag(false)
                }.labelsHidden().pickerStyle(.segmented).frame(width:210)
            }
            Line()
            Item(item.alias ? "SSH 别名":"主机",item.alias ? "使用本机已信任的 SSH 配置":"IPv4 地址或域名","server.rack"){
                TextField(item.alias ? "studio-router":"router.local",text:$item.host)
                    .textFieldStyle(.roundedBorder).frame(width:210)
            }
            if !item.alias {
                Line()
                Item("登录用户与端口","","person"){
                    TextField("用户名",text:$item.user).frame(width:135)
                    TextField("端口",text:$item.port).frame(width:63)
                }.textFieldStyle(.roundedBorder)
                Line()
                Item("身份验证","仅记录本机密钥路径","key"){
                    Tail(item.key.isEmpty ? "默认密钥或 SSH Agent":(item.key as NSString).lastPathComponent)
                    Button("选取密钥…"){
                        let p=NSOpenPanel()
                        p.directoryURL=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
                        p.showsHiddenFiles=true
                        if p.runModal() == .OK,let url=p.url{item.key=url.path}
                    }
                    if !item.key.isEmpty{Button("清除"){item.key=""}}
                }
            }
            Line()
            Item("测试连接",result==false ? "请核对主机密钥、登录用户和认证方式。":"仅验证 SSH 登录，不检查分流或出口。","waveform.path.ecg"){
                if testing { ProgressView().controlSize(.small) }
                else if let result {StatusText(result ? "已连通":"连接失败",result ? .green:.orange)}
                Button("测试连接"){
                    let target=item
                    testing=true
                    Task{
                        let ok=await Task.detached(priority:.utility){target.probe()}.value
                        testing=false
                        if item==target{result=ok}
                    }
                }.disabled(testing || s.preview || item.arguments==nil)
            }
        }.onChange(of:item){result=nil}
    }
}

private struct PromptCard:View {
    let text:String
    @State private var copied=false
    var body:some View {
        BoxGroup("Agent 预检 Prompt"){
            VStack(alignment:.leading,spacing:12){
                Text(text).font(.callout).lineSpacing(4).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                Button(copied ? "已复制":"复制 Prompt"){
                    NSPasteboard.general.clearContents()
                    copied=NSPasteboard.general.setString(text,forType:.string)
                }
            }.padding(17).frame(maxWidth:.infinity,alignment:.leading)
        }.onChange(of:text){copied=false}
    }
}

private struct AdminFields:View {
    let creating:Bool
    @EnvironmentObject private var s:Store
    @AppStorage("baseNetworkName") private var name=""
    @AppStorage("baseCreationDraft") private var creation=""
    @AppStorage("baseAdminConnections") private var connections=""
    @State private var draft=OriginDraft()
    @State private var loaded=false
    @State private var saved=false
    @State private var prompt=""
    var body:some View {
        BoxGroup(creating ? "创建 Base Network":"管理设备",foot:creating ? "保存为本机草稿并生成预检 Prompt。不会替换当前网络或部署服务。":"SSH 仅用于本页连接测试。保存后不会改变后台规则同步或现有网络。"){
            Item("显示名称","最多 48 个字符","tag"){
                TextField("例如 北岸工作室",text:$draft.name).textFieldStyle(.roundedBorder).frame(width:210)
            }
            Line()
            Item("OpenClash","出口节点可与分流设备分别部署。","arrow.triangle.branch"){
                Picker("设备布局",selection:$draft.separate){
                    Text("同一设备").tag(false)
                    Text("独立出口服务器").tag(true)
                }.labelsHidden().frame(width:210)
            }
        }
        SSHFields(title:draft.separate ? "OpenClash 设备 · SSH":"路由器 · SSH",item:$draft.router)
        if draft.separate{SSHFields(title:"出口服务器 · SSH",item:$draft.server)}
        HStack{
            if saved {StatusText(creating ? "已保存草稿 · 尚未部署":"已保存到这台 Mac")}
            Spacer()
            Button(creating ? "保存草稿并生成 Prompt":"保存本机信息"){save()}
                .buttonStyle(.borderedProminent)
                .disabled(s.preview || !OriginShare.validName(draft.name) ||
                          (!draft.valid && (creating || !draft.router.host.isEmpty || draft.separate)))
        }
        .onAppear{
            guard !loaded else{return}
            loaded=true
            let source=creating && !creation.isEmpty ? creation:connections
            if let stored=try? JSONDecoder().decode(OriginDraft.self,from:Data(source.utf8)){
                draft=stored
            }else{draft.name=name}
        }
        .onChange(of:draft){saved=false;prompt=""}
        if creating && !prompt.isEmpty{PromptCard(text:prompt)}
    }
    private func save(){
        var record=draft
        if !record.separate{record.server=OriginHost()}
        if creating{record.id=UUID()}
        guard let data=try? JSONEncoder().encode(record) else{return}
        let value=String(decoding:data,as:UTF8.self)
        if creating{creation=value;prompt=record.adminPrompt}
        else{connections=value;name=record.name}
        saved=true
    }
}

struct BaseConnections:View {
    @EnvironmentObject private var s:Store
    @AppStorage("baseNetworkName") private var name=""
    @State private var team=false
    @State private var digest=""
    var body:some View {
        AdminFields(creating:false)
        BoxGroup("共享当前网络",foot:"仅导出显示名、出口节点 ID、范围与草案元数据。文件 7 天后失效，不含 SSH 信息，也不授予访问权限。"){
            Item("访问范围","独立 Tailnet 仅共享出口。","person.2"){
                Picker("访问范围",selection:$team){
                    Text("仅出口").tag(false)
                    Text("团队子网与出口").tag(true)
                }.labelsHidden().frame(width:180)
            }
            Line()
            Item("导出草案",name.isEmpty ? "请先保存本机显示名称。":"使用已保存的名称和当前出口配置。","square.and.arrow.up"){
                Button("导出 .roamfin…"){exportDraft()}.disabled(s.preview || !OriginShare.validName(name))
            }
            if !digest.isEmpty{
                Text("上次导出的 SHA-256 · "+digest).font(.caption.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal:false,vertical:true).padding(15)
            }
        }
    }
    private func exportDraft(){
        let share=OriginShare(name:name,exitID:s.settings.exitID,team:team)
        let panel=NSSavePanel()
        panel.nameFieldStringValue="Base-Network.roamfin"
        panel.allowedContentTypes=[UTType(filenameExtension:"roamfin") ?? .data]
        guard panel.runModal() == .OK,let url=panel.url,url.pathExtension.lowercased()=="roamfin" else{return}
        do{
            let data=try share.serialized()
            _=try OriginShare.read(data)
            try data.write(to:url,options:.atomic)
            digest=OriginShare.fingerprint(data)
        }catch{s.fail("导出失败，请检查当前出口和保存位置。")}
    }
}

private struct MemberSetup:View {
    @EnvironmentObject private var s:Store
    @AppStorage("baseMemberDraft") private var local=""
    @State private var bytes=Data()
    @State private var verified=false
    @State private var prompt=""
    private var draft:OriginShare?{try? OriginShare.read(bytes)}
    var body:some View {
        BoxGroup("加入 Base Network",foot:"使用你自己的 Tailscale 账号。此版本仅预览和保存本机草案，不会授权、改动网络或连接 SSH。"){
            Item("团队配置","请向管理员索取 .roamfin 文件。","doc"){
                Button("选择文件…"){loadFile()}.disabled(s.preview)
            }
        }.onAppear{
            if bytes.isEmpty{bytes=Data(local.utf8)}
        }
        if let draft{
            BoxGroup("未签名草案",foot:"请通过独立渠道核对发布者和文件摘要。即使出口可见，也需单独验证使用权限。"){
                Item("网络名称"){Tail(draft.name)}
                Line(inset:16)
                Item("申请范围"){Tail(draft.team ? "团队子网和出口":"仅共享出口")}
                Line(inset:16)
                Item("出口节点",draft.exitID){
                    Tail(s.last.tailnet.devices.first{$0.id==draft.exitID && $0.exitCapable}?.name ?? "未发现可用节点")
                }
                Line(inset:16)
                Item("到期时间"){Tail(Date(timeIntervalSince1970:TimeInterval(draft.expires)).formatted())}
                Line(inset:16)
                Text("SHA-256 · "+OriginShare.fingerprint(bytes)).font(.caption.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal:false,vertical:true).padding(15)
            }
            HStack{
                Toggle("我已核对来源和摘要",isOn:$verified).toggleStyle(.checkbox)
                Spacer()
                Button("保存草案并生成 Prompt"){
                    guard let checked=try? OriginShare.read(bytes) else{return s.fail("草案已过期。")}
                    local=String(decoding:bytes,as:UTF8.self)
                    prompt=checked.memberPrompt
                }.buttonStyle(.borderedProminent).disabled(!verified || s.preview)
            }
            if !prompt.isEmpty{PromptCard(text:prompt)}
        }else if !bytes.isEmpty{Hint("无法使用此草案，请向管理员索取新的文件。")}
    }
    private func loadFile(){
        let panel=NSOpenPanel()
        panel.allowedContentTypes=[UTType(filenameExtension:"roamfin") ?? .data]
        guard panel.runModal() == .OK,let url=panel.url else{return}
        prompt="";verified=false;bytes=Data()
        do{
            let info=try url.resourceValues(forKeys:[.isRegularFileKey,.fileSizeKey])
            guard url.pathExtension.lowercased()=="roamfin",info.isRegularFile==true,
                  let size=info.fileSize,size<=OriginShare.limit else{throw CocoaError(.fileReadCorruptFile)}
            let file=try FileHandle(forReadingFrom:url)
            defer{try? file.close()}
            let data=try file.read(upToCount:OriginShare.limit+1) ?? Data()
            _=try OriginShare.read(data)
            bytes=data
        }catch{s.fail("文件已过期、内容无效或版本不受支持。请重新导入。")}
    }
}

// This read-only probe reports whether a local account was observed; the
// result does not authorize a gateway, a rule endpoint, or routing services.
private struct IdentityPreflight: View {
    @EnvironmentObject private var s: Store
    @State private var running = false
    @State private var summary = ""
    private struct Result: Decodable, Sendable {
        let protocolVersion: Int
        let uid: Int?
        let identity: String
        let profileStatus: String?
        enum CodingKeys: String, CodingKey { case protocolVersion = "protocol", uid, identity, profileStatus }
    }
    var body: some View {
        BoxGroup("本机身份"){
            Item("Tailscale 与登录用户", "仅检查本机状态，不登录、不访问网关或启用服务。", "person.badge.shield.checkmark"){
                if running { ProgressView().controlSize(.small) }
                else if !summary.isEmpty { Tail(summary) }
                Button("检查本机"){
                    running = true
                    Task {
                        let result = await Task.detached(priority: .utility) {
                            guard let (rc, text) = try? Local.call(Local.resource("roamfinctl").path, ["inspect"], timeout: 10),
                                  rc == 0, let data = text.data(using: .utf8),
                                  let value = try? JSONDecoder().decode(Result.self, from: data),
                                  value.protocolVersion == 1 else { return "检查工具不可用" }
                            guard let uid = value.uid, uid >= 501 else { return "登录用户未核实" }
                            if value.profileStatus == "profile-saved" { return "本机配置已保存 · 尚未授权部署" }
                            if value.profileStatus == "identity-or-profile-invalid" { return "本机配置或身份需核对" }
                            return value.identity == "observed" ? "身份已观测 · 尚未授权" : "Tailscale 身份未核实"
                        }.value
                        summary = result
                        running = false
                    }
                }.disabled(running || s.preview)
            }
        }
    }
}

private struct SignedMemberSetup: View {
    @EnvironmentObject private var s: Store
    @State private var file: URL?
    @State private var publisher = ""
    @State private var baseID = ""
    @State private var result: Inspection?
    @State private var running = false
    @State private var message = ""
    @State private var sourceChecked = false

    private struct Inspection: Decodable, Sendable {
        let protocolVersion: Int
        let status: String
        let name: String
        let baseId: String
        let role: String
        let exitId: String
        let exitIPv4: String
        let ruleEndpoint: String
        let lan: [String]?
        struct Sample:Decodable,Sendable{let gateway:String;let mac:String;let cidr:String?;let tcpProbePort:UInt16?}
        let samples:[Sample]?
        struct Identity:Decodable,Sendable{let revision:UInt64;let observedAt:Int64;let complete:Bool}
        let identity:Identity?
        let expires: Int
        let revision: UInt64
        let documentDigest: String
        enum CodingKeys: String, CodingKey {
            case protocolVersion = "protocol", status, name, baseId, role, exitId, exitIPv4, ruleEndpoint, lan, samples, identity, expires, revision, documentDigest
        }
    }
    private var validInput: Bool {
        file != nil && publisher.wholeMatch(of: #/[A-Fa-f0-9]{64}/#) != nil &&
        baseID.wholeMatch(of: #/[a-f0-9]{32}/#) != nil
    }
    private func reset() { result = nil; message = ""; sourceChecked = false }
    private func choose(_ url: URL){
        guard url.isFileURL && url.pathExtension.lowercased() == "roamfin" else { return }
        file = url; reset()
    }
    private func select() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "roamfin") ?? .data]
        if panel.runModal() == .OK, let url = panel.url { choose(url) }
    }
    private func check(saving: Bool) {
        guard let file, validInput, !running, !s.preview else { return }
        var args = [saving ? "join" : "verify", "--kind", "team", "--file", file.path,
                    "--publisher", publisher, "--base", baseID]
        if saving {
            guard sourceChecked, let result else { return }
            args += ["--digest", result.documentDigest]
        } else {
            // Re-verifying a file at the same URL can expose a different signed scope.
            reset()
        }
        let request = args
        let expectedPublisher = publisher, expectedBase = baseID, expectedFile = file
        running = true
        Task {
            let checked = await Task.detached(priority: .utility) { () -> Inspection? in
                guard let (rc, text) = try? Local.call(Local.resource("roamfinctl").path, request, timeout: 15),
                      rc == 0, let data = text.data(using: .utf8),
                      let output = try? JSONDecoder().decode(Inspection.self, from: data),
                      output.protocolVersion == 1 else { return nil }
                return output
            }.value
            running = false
            guard publisher == expectedPublisher && baseID == expectedBase && self.file == expectedFile else { return }
            if let checked, saving ? ["profile-saved-not-authorized","profile-saved","identity-staged"].contains(checked.status) : checked.status == "signature-verified" {
                result = checked
                switch checked.status {
                case "identity-staged": message = "签名档案已暂存，原有授权未变。请到网络诊断完成重新授权。"
                case "profile-saved-not-authorized","profile-saved": message = "已保存本机配置，后台授权须单独核对。"
                default: message = "签名通过 · 尚未保存或授权"
                }
                if saving { sourceChecked = false; s.refresh() }
            } else {
                result = nil; sourceChecked = false
                message = "未通过。请核对文件、独立来源、有效期、现有配置及本机身份。"
            }
        }
    }
    var body: some View {
        BoxGroup("签名团队配置", foot: "加入或更新时，请独立核对发布者公钥与 Base Network ID。入口随签名档案导入，无需 SSH。网络访问仍须单独授权。") {
            Item("配置文件",file?.lastPathComponent ?? "尚未选择", "doc.badge.checkmark") {
                Button("选择 .roamfin…"){select()}.disabled(running || s.preview)
            }
            Line()
            Item("发布者公钥","64 位十六进制，从独立渠道获取","key") {
                TextField("公钥",text:$publisher).textFieldStyle(.roundedBorder).frame(width:235).disabled(running || s.preview)
            }
            Line()
            Item("Base Network ID","32 位十六进制，由管理员核对","tag") {
                TextField("网络 ID",text:$baseID).textFieldStyle(.roundedBorder).frame(width:235).disabled(running || s.preview)
            }
            Line()
            HStack {
                if running { ProgressView().controlSize(.small) }
                if !message.isEmpty { Text(message).font(.callout).foregroundStyle(.secondary) }
                Spacer()
                Button("核验签名"){check(saving:false)}.disabled(!validInput || running || s.preview)
            }.padding(16)
        }
        if let value = result {
            BoxGroup("已核验的配置摘要", foot:"保存只写本机私有配置。尚未启动代理、安装组件或更改网络。") {
                Item("网络名称"){Tail(value.name)}
                Line()
                Item("角色"){Tail(value.role == "shared-exit" ? "仅共享出口" : "团队成员")}
                Line()
                Item("出口节点", value.exitId){Tail(value.exitIPv4)}
                Line()
                Item("规则端点"){Tail(value.ruleEndpoint)}
                Line()
                Item("申请内网", "服务端仍须独立核实访问权限"){
                    Text((value.lan ?? []).isEmpty ? "无":(value.lan ?? []).joined(separator:", "))
                        .font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                }
                if let identity=value.identity {
                    Line()
                    Item("身份档案 · 版本 "+String(identity.revision),identity.complete ? "管理员已确认完整范围" : "内网范围待补全"){
                        Tail(Date(timeIntervalSince1970:TimeInterval(identity.observedAt)).formatted())
                    }
                }
                if let samples=value.samples,!samples.isEmpty{
                    Line()
                    VStack(alignment:.leading,spacing:6){
                        Text("管理员签名的可信入口").font(.callout.weight(.medium))
                        ForEach(samples.indices,id:\.self){index in
                            let sample=samples[index]
                            Text([sample.cidr,sample.gateway,sample.mac,sample.tcpProbePort.map{"TCP "+String($0)}].compactMap{$0}.joined(separator:" · ")).font(.callout).textSelection(.enabled)
                        }
                    }.frame(maxWidth:.infinity,alignment:.leading).padding(16)
                }
                Line()
                Item("版本与到期"){Tail("rev \(value.revision) · "+Date(timeIntervalSince1970:TimeInterval(value.expires)).formatted())}
                Line()
                Text("SHA-256 · "+value.documentDigest).font(.caption.monospaced()).textSelection(.enabled).fixedSize(horizontal:false,vertical:true).padding(16)
            }
            HStack {
                Toggle("已独立核对来源、范围和公钥",isOn:$sourceChecked).toggleStyle(.checkbox).disabled(running || s.preview)
                Spacer()
                Button("保存已核验配置"){check(saving:true)}
                    .buttonStyle(.borderedProminent)
                    .disabled(running || !sourceChecked || s.preview || value.status != "signature-verified")
            }
        }
        DisclosureGroup("旧版未签名草案（仅供预览）"){MemberSetup()}
            .padding(.top,8)
        .onChange(of: publisher){reset()}
        .onChange(of: baseID){reset()}
        .onAppear{if let url=s.incomingProfileURL {choose(url);s.incomingProfileURL=nil}}
        .onChange(of:s.incomingProfileURL){if let url=s.incomingProfileURL {choose(url);s.incomingProfileURL=nil}}
    }
}

struct BaseSetupPage:View {
    @EnvironmentObject private var s:Store
    let joining:Bool
    var body:some View {
        Detail{
            IdentityPreflight()
            if joining {SignedMemberSetup()} else if s.canConfigureGateway {
                LegacyMigrationPreview()
                AdminProfileSetup()
                DisclosureGroup("旧版预检草稿（可选）"){AdminFields(creating:true)}.padding(.vertical,8)
            } else {
                Hint(s.hasGeneric ? "成员配置不提供管理员设置或网关部署。" : "等待核实本机身份及配置。请连接 Tailscale 后刷新。","lock")
            }
        }
    }
}
