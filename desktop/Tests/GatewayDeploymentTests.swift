import Foundation

@main struct GatewayDeploymentTests {
    typealias State = GatewayDeploymentState

    static func checkSetup() {
        let id = String(repeating:"a1",count:16)
        let endpoint = "https://100.64.0.1:8443/v1/rules"
        var state = State()
        state.inputs = .init(baseID:id,endpoint:endpoint,host:"192.0.2.1",pin:String(repeating:"a",count:64))
        state.publisher = String(repeating:"AB",count:32)
        func issue(_ name:String="测试网络", exit:(String,String)?=("nExample","100.127.255.255"),
                   lan:String="", router:String="", server:String="") -> String? {
            state.adminIssue(name:name,exit:exit,lan:lan,routerAlias:router,exitAlias:server)
        }
        precondition(issue() == nil && state.inputs.preparationIssue == nil)
        for bad in ["","invalid-id",id.uppercased(),String(repeating:"g",count:32),String(id.dropLast()),id+"0"," "+id,id+"\n"] {
            state.inputs.baseID = bad
            precondition(issue()?.contains("ID") == true && state.inputs.preparationIssue != nil)
        }
        state.inputs.baseID = id
        for bad in ["","not-an-https-endpoint","http://100.64.0.1/v1/rules",
                    "https://user@100.64.0.1/v1/rules",endpoint+"?private=value",endpoint+"#fragment",
                    endpoint+"/",endpoint+" ", "https://100.64.0.1/v1/%72ules","https://100.64.0.1/V1/rules"] +
            ["example.invalid","100.63.255.255","100.128.0.0","100.100.100.100","100.064.0.1",
             "100.64.0.256","100.64.1","[::1]","100.64.0.1:0","100.64.0.1:65536","100.64.0.1:0443",
             "100.64.0.1:+80"].map({ "https://"+$0+"/v1/rules" }) {
            state.inputs.endpoint = bad
            let feedback = issue() ?? ""
            precondition(feedback.contains("端点") && state.inputs.preparationIssue != nil)
            precondition(!feedback.contains("private"))
        }
        for authority in ["100.64.0.0","100.64.0.1:1","100.64.0.1:443","100.64.0.1:1023","100.64.0.1:"] {
            state.inputs.endpoint = "https://"+authority+"/v1/rules"
            precondition(issue() == nil && state.inputs.preparationIssue?.contains("1024") == true)
        }
        for valid in ["HTTPS://100.64.0.0:1024/v1/rules","https://100.127.255.255:65535/v1/rules?#",endpoint] {
            state.inputs.endpoint = valid
            precondition(issue() == nil && state.inputs.preparationIssue == nil)
        }
        precondition(issue(String(repeating:"🌏",count:48),lan:"10.0.0.0/8,10.0.0.1/32",router:"_test-1",server:"a.b") == nil)
        for bad in [""," spaced","trailing ","a\u{200B}b","a\nb",String(repeating:"e\u{301}",count:25)] {
            precondition(issue(bad) != nil)
        }
        precondition(issue(exit:nil) != nil && issue(exit:("bad","100.64.0.1")) != nil)
        precondition(issue(exit:("nExample","100.100.100.100")) != nil)
        precondition(issue(router:"-option") != nil && issue(router:"router",server:"user@host") != nil)
        precondition(issue(server:"exit") != nil && issue(router:"router",server:"router") != nil)
        for bad in ["10.0.0.1/8","172.16.0.0/11","192.168.0.0/16,","10.0.0.0/8,10.0.0.0/8","192.0.2.0/24"] {
            precondition(issue(lan:bad) != nil)
        }
        let ranges = (0..<64).map { "172.16.\($0).0/24" }.joined(separator:",")
        precondition(issue(lan:ranges) == nil && issue(lan:ranges+",192.168.0.0/16") != nil)
        let validInputs = state.inputs
        for (field,value) in [(\State.Inputs.host,""),(\.host,"224.0.0.1"),(\.port,"0"),(\.pin,"")] {
            state.inputs[keyPath:field] = value
            precondition(issue() == nil && state.inputs.preparationIssue != nil)
            state.inputs = validInputs
        }
        state.publisher = String(repeating:"f",count:63)
        precondition(issue() != nil && state.inputs.preparationIssue == nil)
        print("PASS  administrator draft and gateway preparation constraints")
    }

    static func checkIdentity() throws {
        let request = BaseIdentityPreview.refreshArguments(firstLAN:"",physical:nil)
        precondition(request == ["refresh-identity"])
        let lan = "192.168.2.0/24"
        let physical = BaseIdentityPreview.refreshArguments(firstLAN:lan,physical:("192.168.2.7","02:00:00:00:00:01"))
        precondition(physical == ["trust-sample","--gateway","192.168.2.7","--mac","02:00:00:00:00:01","--lan",lan])
        precondition(BaseIdentityPreview.refreshArguments(firstLAN:lan,physical:nil) == request+["--lan",lan])
        let sample = #"{"gateway":"192.168.2.9","mac":"02:00:00:00:00:02","cidr":"192.168.2.0/24","role":"lan","source":"interface"}"#
        func preview(_ item: String = "", token: String = "fixture") throws -> BaseIdentityPreview {
            try JSONDecoder().decode(BaseIdentityPreview.self, from: Data("""
            {"status":"identity-preview","revision":2,"confirmation":"\(token)",
             "samples":[],"candidates":[\(item)],"missing":["192.168.2.0/24"],"lan":["192.168.2.0/24"]}
            """.utf8))
        }
        let port = try preview(sample.replacingOccurrences(of: "\"source\":\"interface\"", with: "\"source\":\"interface\",\"tcpProbePort\":2222"))
        precondition(port.candidates.first?.probePortLabel == " · TCP 2222")
        let direct = try preview(sample)
        precondition(direct.hasCandidates && direct.samples.isEmpty && direct.missing == direct.lan)
        let expected = request + ["--confirm","fixture"]
        precondition(direct.confirmed(request,acceptInterface:false) == nil)
        precondition(direct.confirmed(request,acceptInterface:true) == expected + ["--accept-interface"])
        let reviewed=try JSONDecoder().decode(BaseIdentityPreview.self,from:Data("""
        {"status":"identity-preview","revision":2,"confirmation":"fixture","samples":[],"candidates":[\(sample)],
         "missing":[],"lan":["192.168.2.0/24"],"probeRouter":"192.168.2.1","probeLan":"192.168.2.0/24",
         "previousProbeRouter":"192.168.2.3","previousProbeLan":"192.168.2.0/24"}
        """.utf8))
        let args=BaseIdentityPreview.reviewArguments(request,router:"192.168.2.1")
        precondition(reviewed.confirmed(args,acceptInterface:true)==args+["--confirm","fixture","--accept-interface"])
        precondition(reviewed.confirmed(request,acceptInterface:true)==nil)
        precondition(reviewed.probeSummary.contains("192.168.2.3") && reviewed.probeSummary.contains("192.168.2.1") && !reviewed.confirmTitle.contains("移除"))
        let aliases = ["management-aliases","--old-router","previous","--router","reviewed"]
        let omitted = try JSONDecoder().decode(BaseIdentityPreview.self, from: Data("""
        {"status":"identity-preview","revision":2,"confirmation":"fixture","samples":[],"candidates":[\(sample)],
         "missing":[],"lan":["192.168.2.0/24"],"previousProbeRouter":"192.168.2.9","removesProbe":true}
        """.utf8))
        precondition(omitted.probeSummary.contains("192.168.2.9") && omitted.probeSummary.contains("旧版") && omitted.probeSummary.contains("拟用探测目标 · 自动（唯一可信入口）"))
        precondition(omitted.confirmTitle.contains("恢复网关自动探测") && omitted.confirmed(aliases,acceptInterface:true) == aliases + ["--confirm","fixture","--accept-interface"])
        precondition(omitted.confirmed(aliases+["--probe-router","192.168.2.9"],acceptInterface:true) == nil)
        let absent = try preview()
        precondition(!absent.hasCandidates && absent.confirmed(request,acceptInterface:true) == nil)
        precondition(absent.confirmed(request,acceptInterface:false) == nil)
        for invalid in [try preview(sample,token:""), try preview(sample.replacingOccurrences(of:"lan",with:"wan")),
                        try preview(sample.replacingOccurrences(of:"interface",with:"dhcp"))] {
            precondition(invalid.confirmed(request,acceptInterface:true) == nil)
            precondition(invalid.confirmed(request,acceptInterface:false) == nil)
        }
        let dhcp=sample.replacingOccurrences(of:"interface",with:"dhcp")
        for reason in ["confirmed","option-missing","disabled","section-missing","other-router","unobserved"] {
            let fresh=reason=="confirmed"
            let conflict=reason=="other-router" || reason=="unobserved"
            let block=conflict ? #""blocked":"dhcp-conflict","#:""
            let review=try JSONDecoder().decode(BaseIdentityPreview.self,from:Data("""
            {"status":"identity-preview","revision":2,"confirmation":"fixture",\(block)
             "history":[{"gateway":"192.168.2.9","mac":"02:00:00:00:00:02"}],"samples":[\(dhcp)],
             "observed":[\(fresh ? dhcp:"")],"candidates":[\(fresh || conflict ? "":sample)],
             "requiresInterface":\(!fresh),"issues":{"192.168.2.0/24":"\(reason)"},
             "missing":[],"lan":["192.168.2.0/24"]}
            """.utf8))
            precondition((review.confirmed(request,acceptInterface:false) != nil)==fresh)
            precondition((review.confirmed(request,acceptInterface:true) != nil)==(!fresh && !conflict))
            precondition((review.blockingReason != nil)==conflict && review.history?.count==1)
            precondition(review.probeRouter==nil,"DHCP alone cannot nominate a measurement target")
        }
        precondition(BaseIdentityPreview.failure("duplicate legacy gateway").contains("多个 MAC"))
        let digest = String(repeating:"a",count:64)
        func removal(_ status: String) throws -> String {
            let response = try JSONDecoder().decode(BaseIdentityChange.self, from: Data("""
            {"status":"\(status)","identityDigest":"\(digest)","previousProbeRouter":"192.168.2.9","removesProbe":true}
            """.utf8))
            return response.message ?? ""
        }
        let saved = try removal("profile-saved")
        let staged = try removal("identity-staged")
        precondition(saved.contains("已移除") && saved.contains("192.168.2.9"), "saving an omitted target failed to report removal")
        precondition(staged.contains("生效后") && staged.contains("移除") && staged.contains("192.168.2.9") && !staged.contains("已移除"))
        precondition(staged.contains("暂存"))
        let incomplete = try JSONDecoder().decode(BaseIdentityChange.self, from: Data(#"{"status":"identity-staged"}"#.utf8))
        let unknown = try removal("unknown")
        precondition(incomplete.message == nil && unknown.isEmpty)
        precondition(BaseIdentityPreview.failure("SSH host key changed: secret").contains("指纹"))
        precondition(BaseIdentityPreview.failure("conflicting LAN gateway evidence").contains("冲突"))
        precondition(!BaseIdentityPreview.failure("SSH host key changed: secret").contains("secret"))
        print("PASS  identity review, optional direct candidate, scope and staged authorization")
    }

    static func main() throws {
        try checkIdentity()
        checkSetup()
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
        var interrupted = state
        let attempt = interrupted.beginVerification()
        interrupted.finishApply(nil, for: attempt)
        precondition(!interrupted.plan!.canApply && !interrupted.plan!.applied)
        let live = Data(String(decoding:a, as:UTF8.self).replacingOccurrences(of:"\"expires\":1",with:"\"expires\":9223372036854775807").utf8)
        interrupted.load(live, url:url)
        precondition(interrupted.plan!.canApply)
        let lost = interrupted.beginVerification()
        interrupted.load(live, url:url)
        interrupted.finishApply(nil, for:lost)
        precondition(!interrupted.plan!.canApply && interrupted.plan?.repairStatus == nil)
        for status in ["pending-recovery-or-install", "guard-not-acknowledged", "unknown", nil] {
            var waiting = state
            let check = waiting.beginVerification()
            waiting.finishStatus(status.map { .init(status:$0, taskId:"task-a", health:nil) }, for:check)
            precondition(!waiting.plan!.canApply && !waiting.plan!.applied)
            let next = waiting.beginVerification()
            waiting.finishStatus(receiptA, for:next)
            precondition(!waiting.plan!.canApply && waiting.plan!.applied && waiting.publisher == keyA)
        }
        let newPlan = interrupted.beginPreparation()
        interrupted.finishPreparation(.init(status:"proposal-only",digest:keyA,taskId:"new",expires:.max),
                                      url:url, artifact:keyA, for:newPlan)
        precondition(interrupted.plan!.canApply)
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
