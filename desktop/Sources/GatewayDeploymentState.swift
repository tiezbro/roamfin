import Foundation
import CryptoKit

struct GatewayDeploymentState {
    struct Inputs: Equatable {
        var baseID = UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
        var endpoint = ""
        var host = ""
        var port = "22"
        var pin = ""
        var architecture = "amd64"

        // Rules-only by default. Team metadata and its independent native
        // grants are designed in the next Base Network iteration.
        var teamRuleEndpoint:Bool {
            guard let m=endpoint.wholeMatch(of:#/http:\/\/([0-9.]+):([0-9]+)\/v1\/rules/#),
                  GatewayDeploymentState.tailAddress(m.1),let port=UInt16(m.2),
                  port>=1024,String(port)==m.2 else{return false}
            return true
        }
        // Match contract.ValidateRuleEndpoint on the original text, before URL normalization.
        func ruleIssue(forDeployment: Bool) -> String? {
            guard baseID.wholeMatch(of:#/[a-f0-9]{32}/#) != nil else {
                return "网络 ID 需为 32 位小写十六进制字符（0–9、a–f）。"
            }
            if teamRuleEndpoint {return nil}
            // Go accepts an empty port, query or fragment. Only the scheme ignores case.
            guard let match = endpoint.wholeMatch(of:#/[Hh][Tt][Tt][Pp][Ss]://([0-9.]+)(?::([0-9]*))?/v1/rules\??#?/#),
                  GatewayDeploymentState.tailAddress(match.1) else {
                return "规则端点请用受 Tailscale 保护的 http://<Tailscale IPv4>:端口/v1/rules，或兼容旧 HTTPS 端点。不能使用账号、参数或片段。"
            }
            let port = match.2 ?? ""
            if !port.isEmpty {
                guard let value = UInt16(port), value > 0, String(value) == port else {
                    return "规则端点端口需为 1–65535 的十进制数，不能有前导零。"
                }
            }
            // gatewayservice.Config.Bind additionally requires an explicit unprivileged port.
            if forDeployment && (UInt16(port) ?? 0) < 1024 {
                return "部署网关时，规则端点须显式指定 1024–65535 的端口。"
            }
            return nil
        }

        var preparationIssue: String? {
            if let issue = ruleIssue(forDeployment:true) { return issue }
            guard let ip = GatewayDeploymentState.ipv4(host[...]), host != "0.0.0.0", !(224...239).contains(ip[0]) else {
                return "请填写非组播的直连 SSH 管理 IPv4 地址。"
            }
            guard let value = UInt16(port), value > 0 else { return "SSH 端口需为 1–65535。" }
            guard pin.wholeMatch(of:#/[a-f0-9]{64}/#) != nil else { return "主机指纹需为 64 位小写十六进制字符。" }
            return nil
        }
    }

    private static func ipv4(_ raw: Substring) -> [UInt8]? {
        let parts = raw.split(separator:".",omittingEmptySubsequences:false)
        guard parts.count == 4 else { return nil }
        let bytes = parts.compactMap { UInt8($0) }
        guard bytes.count == 4, zip(parts,bytes).allSatisfy({ $0 == String($1) }) else { return nil }
        return bytes
    }

    private static func tailAddress(_ raw: Substring) -> Bool {
        guard let ip = ipv4(raw) else { return false }
        return ip[0] == 100 && (64...127).contains(ip[1]) && raw != "100.100.100.100"
    }

    static func validLAN(_ text: String) -> Bool {
        if text.isEmpty { return true }
        let ranges = text.split(separator:",",omittingEmptySubsequences:false)
        guard ranges.count <= 64, Set(ranges).count == ranges.count else { return false }
        return ranges.allSatisfy { range in
            let parts = range.split(separator:"/",omittingEmptySubsequences:false)
            guard parts.count == 2, let ip = ipv4(parts[0]), let bits = Int(parts[1]),
                  (8...32).contains(bits), String(bits) == parts[1] else { return false }
            let address = ip.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard address.trailingZeroBitCount >= 32 - bits else { return false }
            return ip[0] == 10 || (ip[0] == 172 && (16...31).contains(ip[1]) && bits >= 12) ||
                (ip[0] == 192 && ip[1] == 168 && bits >= 16)
        }
    }

    func adminIssue(name:String, exit:(id:String,ipv4:String)?, lan:String, routerAlias:String, exitAlias:String) -> String? {
        let scalars = name.unicodeScalars
        guard !scalars.isEmpty, scalars.count <= 48, scalars.first?.properties.isWhitespace == false,
              scalars.last?.properties.isWhitespace == false,
              !scalars.contains(where:{ [.control,.format].contains($0.properties.generalCategory) }) else {
            return "网络名称限 1–48 个字符，去掉首尾空白、控制符和格式符。"
        }
        if let issue = inputs.ruleIssue(forDeployment:false) { return issue }
        guard publisher.wholeMatch(of:#/[a-fA-F0-9]{64}/#) != nil else { return "发布者公钥需为 64 位十六进制字符。" }
        guard let exit, exit.id.wholeMatch(of:#/n[A-Za-z0-9_-]{3,63}/#) != nil, Self.tailAddress(exit.ipv4[...]) else {
            return "请选择具有有效 Tailscale IPv4 地址的出口节点。"
        }
        guard Self.validLAN(lan) else { return "内网范围请填最多 64 个不重复的私有 IPv4 网络 CIDR，用英文逗号分隔，不加空格。" }
        return Self.aliasIssue(routerAlias,exitAlias)
    }

    static func aliasIssue(_ routerAlias: String, _ exitAlias: String) -> String? {
        if !exitAlias.isEmpty && (routerAlias.isEmpty || exitAlias == routerAlias) {
            return "独立出口需与管理设备使用不同的 SSH 别名。同机部署只填管理设备别名。"
        }
        for alias in [routerAlias,exitAlias] where !alias.isEmpty {
            guard alias.wholeMatch(of:#/[A-Za-z0-9_][-A-Za-z0-9_.]{0,252}/#) != nil else {
                return "SSH 别名限 253 位，以英文字母、数字或下划线开头，另可含点和短横线。"
            }
        }
        return nil
    }
    struct Proposal: Decodable { let status: String; let digest: String; let taskId: String; let expires: Int64 }
    struct Health: Decodable {
        let revision: UInt64
        let source: String
        let publisherPublicKey: String
        var valid: Bool {
            revision > 0 && source == "openclash" && publisherPublicKey.wholeMatch(of:#/[a-f0-9]{64}/#) != nil
        }
    }
    struct HealthStatus: Decodable { let status: String; let taskId: String; let health: Health? }
    private struct SavedProposal: Decodable {
        struct Host: Decodable { let address:String; let port:Int; let hostKeySHA256:String }
        struct Plan: Decodable {
            struct Config: Decodable { let baseId:String; let endpoint:String; let source:String }
            let config:Config; let taskId:String; let expires:Int64; let artifactSHA256:String; let architecture:String
        }
        let schema:Int; let host:Host; let plan:Plan
    }
    struct Selection {
        let proposal: Proposal
        let url: URL
        let artifact: String
        var applied = false
        var statusOnly = false
        var repairStatus: String?
        var publisher: String?
        var canApply: Bool { !applied && !statusOnly && proposal.expires > Int64(Date().timeIntervalSince1970) }
    }

    var inputs = Inputs() {
        didSet { if inputs != oldValue { clearPlan() } }
    }
    private(set) var plan: Selection?
    private var checkedDigests = Set<String>()
    var message = ""
    // A manual edit detaches the key from the receipt, even if the text is identical.
    private var manualPublisher = ""
    var publisher: String {
        get { plan?.publisher ?? manualPublisher }
        set { manualPublisher = newValue; plan?.publisher = nil }
    }

    // Rotate even on reselecting the same file or editing a field and changing it back.
    private(set) var generation = UUID()
    mutating func clearPlan() {
        generation = UUID()
        plan = nil
        message = ""
    }

    mutating func load(_ raw: Data, url: URL) {
        clearPlan()
        guard let value = try? JSONDecoder().decode(SavedProposal.self, from: raw),
              value.schema == 1, value.plan.config.source == "openclash" else { return }
        let digest = SHA256.hash(data:raw).map{String(format:"%02x",$0)}.joined()
        let proposal = Proposal(status:"proposal-only",digest:digest,taskId:value.plan.taskId,expires:value.plan.expires)
        inputs = Inputs(baseID:value.plan.config.baseId, endpoint:value.plan.config.endpoint, host:value.host.address,
                        port:String(value.host.port), pin:value.host.hostKeySHA256, architecture:value.plan.architecture)
        manualPublisher = ""
        plan = Selection(proposal:proposal, url:url, artifact:value.plan.artifactSHA256, statusOnly:checkedDigests.contains(digest))
        message = plan?.statusOnly == true ? "此计划已提交或核查过。请核查事务，勿重复安装。" : "已打开本机计划。CLI 会重新验证计划摘要；可核查历史事务。"
    }

    mutating func beginPreparation() -> UUID {
        clearPlan()
        manualPublisher = ""
        return generation
    }

    mutating func finishPreparation(_ result: Proposal?, url: URL, artifact: String, for request: UUID) {
        guard generation == request else { return }
        generation = UUID()
        guard let result, result.status == "proposal-only" else {
            message = "预检或暂存失败。检查账号、SSH 主机指纹、规则端点及网关存储；没有授权安装。"
            return
        }
        plan = Selection(proposal:result, url:url, artifact:artifact, statusOnly:checkedDigests.contains(result.digest))
        message = "已暂存制品和计划；尚未安装任何服务。"
    }

    mutating func beginVerification() -> UUID {
        generation = UUID()
        // A lost response cannot distinguish a failed request from a committed install.
        // Keep status lookup available even if the same proposal is reopened mid-flight.
        if let digest = plan?.proposal.digest {
            checkedDigests.insert(digest)
            plan?.statusOnly = true
        }
        plan?.publisher = nil
        plan?.repairStatus = nil
        message = ""
        return generation
    }

    mutating func finishApply(_ health: Health?, for request: UUID) {
        guard generation == request, plan != nil else { return }
        generation = UUID()
        guard let health, health.valid else {
            plan?.repairStatus = "未取得安装回执"
            message = "安装未取得健康凭证。不要盲目重试；通过下方核查独立回滚或已提交状态。"
            return
        }
        plan?.applied = true
        if manualPublisher.isEmpty { plan?.publisher = health.publisherPublicKey }
        message = "网关服务已返回 mTLS 健康凭证；另行核验客户端及实际流量路径。"
    }

    mutating func finishStatus(_ result: HealthStatus?, for request: UUID) {
        guard generation == request, let current = plan else { return }
        generation = UUID()
        guard let result, result.taskId == current.proposal.taskId else {
            message = "无法核实事务，请勿重试安装。"
            return
        }
        switch result.status {
        case "committed":
            plan?.applied = true
            guard let health = result.health, health.valid else {
                message = "事务已提交，但未取得有效健康凭证。"
                return
            }
            if manualPublisher.isEmpty { plan?.publisher = health.publisherPublicKey }
            message = "事务已提交（历史健康凭证，不代表当前连通）。"
        case "rolled-back": plan?.applied = true; message = "事务已经回滚，新配置已归档。"
        case "pending-recovery-or-install": message = "事务未提交，等待独立回滚或安装结果。"
        case "guard-not-acknowledged": message = "回滚守护未确认，需检查隔离网关。"
        default: message = "无法核实事务，请勿重试安装。"; return
        }
        plan?.repairStatus = result.status
    }
}

// A preview is short-lived. The CLI re-observes the same evidence and
// verifies its confirmation token before applying or staging the change.
struct BaseIdentityPreview: Decodable, Sendable {
    struct Entrance: Decodable, Sendable {
        let gateway, mac, cidr, source, role: String
        let tcpProbePort:UInt16?
        var probePortLabel:String {tcpProbePort.map{" · TCP "+String($0)} ?? ""}
        var label: String {
            switch source {
            case "dhcp": "DHCP 客户端网关"
            case "physical": "本机物理网关"
            case "interface": "已确认的直连接口"
            default: "已登记的入口"
            }
        }
    }
    let status, confirmation: String
    let samples, candidates: [Entrance]
    struct HistoricalEntrance: Decodable, Sendable {
        let gateway, mac: String
        let cidr: String?
    }
    let history: [HistoricalEntrance]?
    let observed: [Entrance]?
    let blocked: String?
    let requiresInterface: Bool?
    let issues, otherRouters: [String:String]?
    var blockingReason: String? {
        switch blocked {
        case "dhcp-conflict": return "DHCP 指向其他设备。请核实实际客户端网关，原档案保持不变。"
        case "dhcp-unverified": return "本轮未能复核原 DHCP 入口，请检查配置或在 Base 内采集物理网关。"
        case .some: return "本轮没有可核实的入口。请在 Base 内采集实际物理网关或检查 SSH 配置。"
        case nil: return nil
        }
    }
    var observations: [String] {
        (issues ?? [:]).sorted { $0.key < $1.key }.map { cidr, reason in
            let text = ["disabled":"DHCP 已停用或服务不可用","section-missing":"缺少 DHCP 配置段",
                        "option-missing":"缺少 DHCP Option 3","other-router":"DHCP 指向其他设备",
                        "interface-only":"仅有接口证据"][reason] ?? "未取得入口证据"
            return cidr + " · " + text + (otherRouters?[cidr].map{" · "+$0} ?? "")
        }
    }
    let missing, lan: [String]
    let routerPin, exitPin: String?
    let revision: UInt64
    var hasCandidates: Bool { !candidates.isEmpty }
    let previousProbeRouter, previousProbeLan, probeRouter, probeLan: String?
    let removesProbe: Bool?
    var probeSummary: String {
        let old = previousProbeRouter.map { $0 + "（" + (previousProbeLan ?? "旧版 SSH 入口") + "）" } ?? "自动（唯一可信入口）"
        let new = probeRouter.map { $0 + "（" + (probeLan ?? "未核实网段") + "）" } ?? "自动（唯一可信入口）"
        return "当前探测目标 · " + old + "\n拟用探测目标 · " + new
    }
    var confirmTitle: String { removesProbe == true ? "确认恢复网关自动探测并保存" : "确认范围并保存" }
    static func reviewArguments(_ args:[String],router:String)->[String] {
        router.isEmpty ? args:args+["--probe-router",router]
    }
    func confirmed(_ args: [String], acceptInterface: Bool) -> [String]? {
        guard (removesProbe == true) == (previousProbeRouter != nil && probeRouter == nil) else { return nil }
        if let probeRouter {
            guard let probeLan,lan.contains(probeLan),let i=args.firstIndex(of:"--probe-router"),
                  i+1<args.count,args[i+1]==probeRouter else{return nil}
        } else if args.contains("--probe-router") {return nil}
        guard status == "identity-preview", !confirmation.isEmpty, blocked == nil, !lan.isEmpty,
              acceptInterface || (requiresInterface != true && !samples.isEmpty && observed?.isEmpty == false),
              samples.allSatisfy({ $0.role == "lan" && ["dhcp","physical","legacy","interface"].contains($0.source) }),
              candidates.allSatisfy({ $0.role == "lan" && $0.source == "interface" }),
              !acceptInterface || hasCandidates else { return nil }
        return args + ["--confirm", confirmation] + (acceptInterface ? ["--accept-interface"] : [])
    }
    static func refreshArguments(firstLAN: String, physical: (gateway:String,mac:String)?) -> [String] {
        var args = physical.map { ["trust-sample","--gateway",$0.gateway,"--mac",$0.mac] } ?? ["refresh-identity"]
        if !firstLAN.isEmpty { args += ["--lan",firstLAN] }
        return args
    }
    static func failure(_ message: String) -> String {
        let text = message.lowercased()
        if text.contains("duplicate legacy gateway") { return "旧档案同一网关有多个 MAC。请逐项核实并选择替换全部入口。" }
        if text.contains("conflict") || text.contains("ambiguous") { return "网关证据有冲突，请核对客户端实际使用的网关、MAC 和网段。" }
        if text.contains("pin") || text.contains("host key") { return "SSH 主机指纹不符或未核实。请独立核对管理主机和出口身份。" }
        if text.contains("physical") { return "物理网关未核实。请确认在获批内网内，等网络稳定后重试。" }
        if text.contains("scope") { return "入口与获批范围不符。请核对内网 CIDR 和实际客户端网关。" }
        if text.contains("worker") { return "无法核对现有后台授权。请在网络诊断中检查分流服务。" }
        if text.contains("expired") || text.contains("changed") { return "证据已变化或过期，请重新采集并核对。" }
        if text.contains("ssh") { return "SSH 只读采集失败。请核对别名、主机信任和读取权限。" }
        return "无法核实配置。请检查账号、已批准的内网范围及网关身份后刷新。"
    }
}

struct BaseIdentityChange: Decodable, Sendable {
    let status: String
    let identityDigest, previousProbeRouter, probeRouter: String?
    let removesProbe: Bool?
    var message: String? {
        guard (removesProbe == true) == (previousProbeRouter != nil && probeRouter == nil) else { return nil }
        switch status {
        case "profile-saved":
            let removal = removesProbe == true ? "已移除独立探测目标 " + (previousProbeRouter ?? "") + "。" : ""
            return "已保存本机配置，未更改网络。" + removal
        case "identity-unchanged" where removesProbe != true: return "身份与当前档案一致，无需重新授权。"
        case "identity-staged" where identityDigest?.wholeMatch(of:#/[a-f0-9]{64}/#) != nil:
            let removal = removesProbe == true ? "新档案生效后将移除独立探测目标 " + (previousProbeRouter ?? "") + "。" : ""
            return "已暂存，当前授权保持不变。" + removal + "请在网络诊断中为新档案生成重新授权候选。"
        default: return nil
        }
    }
}
