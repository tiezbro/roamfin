import Foundation

@main struct GatewayDeploymentTests {
    typealias State = GatewayDeploymentState

    static func main() throws {
        let url = URL(fileURLWithPath: "/tmp/fixture.json")
        let keyA = String(repeating: "a", count: 64), keyB = String(repeating: "b", count: 64)
        func fixture(_ n: Int, task: String) -> Data {
            Data("""
            {"schema":1,"host":{"address":"192.0.2.\(n)","port":22,"hostKeySHA256":"\(keyA)"},
             "plan":{"config":{"baseId":"\(String(repeating: String(n), count: 32))","endpoint":"https://g\(n).invalid/v1/rules","source":"openclash"},
             "architecture":"amd64","taskId":"\(task)","expires":1,"artifactSHA256":"\(n == 1 ? keyA : keyB)"}}
            """.utf8)
        }
        let a = fixture(1, task: "task-a"), b = fixture(2, task: "task-b")
        func committed(_ task: String, _ key: String) throws -> State.HealthStatus {
            try JSONDecoder().decode(State.HealthStatus.self, from: Data("""
            {"status":"committed","taskId":"\(task)","health":{"revision":1,"source":"openclash","publisherPublicKey":"\(key)"}}
            """.utf8))
        }
        let receiptA = try committed("task-a", keyA), receiptB = try committed("task-b", keyB)
        var state = State()
        state.load(a, url: url)
        let digestA = state.plan!.proposal.digest
        precondition(!state.plan!.canApply)
        let first = state.beginVerification()
        state.finishStatus(receiptA, for: first)
        precondition(state.publisher == keyA && state.plan?.repairStatus == "committed" && state.plan!.applied)

        // Even the same URL can now point to an entirely different plan.
        state.load(b, url: url)
        precondition(state.plan?.proposal.taskId == "task-b" && state.plan!.proposal.digest != digestA)
        precondition(state.publisher.isEmpty && state.plan?.repairStatus == nil && !state.plan!.applied)
        let second = state.beginVerification()
        state.finishStatus(receiptB, for: second)
        precondition(state.publisher == keyB && state.plan?.repairStatus == "committed")
        state.load(Data("{}".utf8), url: url)
        precondition(state.plan == nil && state.publisher.isEmpty)

        // Same target, different task/digest. Late replies cannot populate the replacement.
        state.load(b, url: url)
        let stale = state.beginVerification()
        state.load(fixture(2, task: "other"), url: url)
        state.finishStatus(receiptB, for: stale)
        state.finishApply(receiptB.health, for: stale)
        precondition(state.publisher.isEmpty && state.plan?.repairStatus == nil && !state.plan!.applied)
        let mismatch = state.beginVerification()
        state.finishStatus(receiptB, for: mismatch)
        precondition(state.publisher.isEmpty && state.plan?.repairStatus == nil && !state.plan!.applied)

        for field in [\State.Inputs.baseID, \.endpoint, \.host, \.port, \.pin, \.architecture] {
            state.load(a, url: url)
            let check = state.beginVerification()
            state.finishStatus(receiptA, for: check)
            state.inputs[keyPath: field] += "x"
            precondition(state.plan == nil && state.publisher.isEmpty && state.message.isEmpty)
        }
        state.load(a, url: url)
        let late = state.beginVerification()
        state.inputs.host = "192.0.2.3"
        state.load(a, url: url)
        state.finishStatus(receiptA, for: late)
        precondition(state.publisher.isEmpty && state.plan?.repairStatus == nil)

        let prepared = State.Proposal(status: "proposal-only", digest: keyB, taskId: "task-a", expires: .max)
        let stalePreparation = state.beginPreparation()
        state.inputs.port = "2222"
        state.inputs.port = "22"
        state.finishPreparation(prepared, url: url, artifact: keyA, for: stalePreparation)
        precondition(state.plan == nil)
        let preparation = state.beginPreparation()
        state.finishPreparation(prepared, url: url, artifact: keyA, for: preparation)
        precondition(state.plan!.canApply && state.plan?.repairStatus == nil)
        let apply = state.beginVerification()
        state.finishApply(receiptA.health, for: apply)
        precondition(state.publisher == keyA && !state.plan!.canApply)
        let retry = state.beginVerification()
        state.finishStatus(nil, for: retry)
        precondition(state.publisher.isEmpty && state.plan?.repairStatus == nil && state.plan!.applied)
        let manual = state.beginVerification()
        state.publisher = keyB
        state.finishStatus(receiptA, for: manual)
        precondition(state.publisher == keyB)
        state.inputs.endpoint += "/changed"
        precondition(state.publisher == keyB)
        print("PASS  gateway plan isolation, receipts, stale replies and manual publisher")
    }
}
