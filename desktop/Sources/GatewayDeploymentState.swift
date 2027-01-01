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
        var repairStatus: String?
        var publisher: String?
        var canApply: Bool { !applied && proposal.expires > Int64(Date().timeIntervalSince1970) }
    }

    var inputs = Inputs() {
        didSet { if inputs != oldValue { clearPlan() } }
    }
    private(set) var plan: Selection?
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
        plan = Selection(proposal:proposal, url:url, artifact:value.plan.artifactSHA256)
        message = "已打开本机计划，尚未执行。CLI 会重新验证计划摘要；可核查历史事务。"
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
        plan = Selection(proposal:result, url:url, artifact:artifact)
        message = "已暂存制品和计划；尚未安装任何服务。"
    }

    mutating func beginVerification() -> UUID {
        generation = UUID()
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
