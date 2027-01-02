import SwiftUI
import AppKit
import UniformTypeIdentifiers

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
        Group {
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
        }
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
            if joining {
                SignedMemberSetup()
            } else if s.canConfigureGateway {
                LegacyMigrationPreview()
                AdminProfileSetup()
            } else {
                Hint(s.hasGeneric ? "成员配置不提供管理员设置或网关部署。" : "等待核实本机身份及配置。请连接 Tailscale 后刷新。","lock")
            }
        }
    }
}
