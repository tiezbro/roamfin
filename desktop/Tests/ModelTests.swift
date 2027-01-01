// Run from desktop in an isolated build directory:
// tmp=$(mktemp -d); go build -o "$tmp/agent-v2" ./Agent
// xcrun swiftc -swift-version 5 -D RENDER Sources/{NetworkModel,ModePresentation,Store,ServiceController,Tailnet,LocalLink,Topology,TopologyProbe}.swift Tests/ModelTests.swift -o "$tmp/models"
// "$tmp/models" "$tmp/agent-v2"
// RENDER skips Store's path monitor and saved settings. No real service or network calls.
import Foundation

@main
struct ModelTests {
    struct TestFailure: Error, CustomStringConvertible {
        let description: String
    }

    static func expect(_ condition: @autoclosure () throws -> Bool, _ test: String) throws {
        guard try condition() else { throw TestFailure(description: test) }
    }

    static func checkConfig(_ executable: String) throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let (code, response) = try Local.call(executable, ["defaults"])
        try expect(code == 0, "defaults unavailable")
        let raw = Data(response.utf8)
        let defaults = try decoder.decode(Profile.self, from: raw)
        try expect(defaults == Profile(), "Swift and Go defaults differ")
        let sw = try JSONSerialization.jsonObject(with: encoder.encode(Profile())) as? NSDictionary
        let go = try JSONSerialization.jsonObject(with: raw) as? NSDictionary
        try expect(sw != nil && sw == go, "agent and Swift persisted fields differ")
        func validate(_ settings: Profile) throws -> Profile {
            if Local.agent == executable { return try Local.validated(settings) }
            let (status, answer) = try Local.call(executable, ["validate"], stdin: encoder.encode(settings))
            try expect(status == 0, "valid settings rejected")
            return try decoder.decode(Profile.self, from: Data(answer.utf8))
        }
        let modes = NetMode.allCases
        try expect(Set(modes.map(\.rawValue)) == Set(["auto", "direct", "split", "full"]), "modes")
        for mode in modes {
            var profile = defaults
            profile.mode = mode
            profile.autoSync = false
            profile.syncHours = 168
            profile.lanEnabled = false
            profile.fallback = false
            profile.failures = 10
            profile.retrySeconds = 15
            profile.officeGateway = "10.12.34.254"
            profile.officeCIDR = "10.12.34.0/24"
            profile.officeMAC = "02:AB:CD:EF:12:34"
            profile.exitIP = "100.64.0.44"
            profile.exitID = "nAgentFixture"
            profile.viaOffice = ["8.8.8.8", "1.1.1.0/24"]
            let canonical = try validate(profile)
            profile.officeMAC = "02:ab:cd:ef:12:34"
            profile.viaOffice = ["8.8.8.8/32", "1.1.1.0/24"]
            try expect(profile == canonical, "normalization failed for \(mode.rawValue)")
            try expect(try validate(canonical) == canonical, "normalization not idempotent")
        }
        let mutations: [(inout Profile) -> Void] = [
            { $0.exitID = "invalid" }, { $0.exitIP = "100.100.100.100" }, { $0.exitIP = "100.101.102.10" },
            { $0.officeGateway = "10.0.0.2" }, { $0.officeGateway = "192.168.50.255" },
            { $0.officeMAC = "ff:ff:ff:ff:ff:ff" }, { $0.officeCIDR = "0.0.0.0/0" },
            { $0.failures = 0 }, { $0.syncHours = 169 }, { $0.retrySeconds = 14 },
            { $0.viaOffice = ["0.0.0.0/0"] }, { $0.viaOffice = ["198.18.0.0/16"] },
            { $0.viaOffice = ["100.64.0.0/10"] }, { $0.viaOffice = ["192.168.50.0/24"] },
            { $0.viaOffice = ["8.8.8.8", "8.8.8.8/32"] },
            { $0.viaOffice = (0...256).map { "8.8.\($0/256).\($0%256)" } },
        ]
        for (i, mutate) in mutations.enumerated() {
            var profile = defaults
            mutate(&profile)
            let (status, _) = try Local.call(executable, ["validate"], stdin: encoder.encode(profile))
            try expect(status != 0, "agent accepted malformed input #\(i)")
        }
        for text in [
            #"{"mode":"other"}"#, #"{"mode":"direct","mode":"full"}"#, #"{"exitID":null}"#, #"{"bogus":1}"#,
        ] {
            let (status, _) = try Local.call(executable, ["validate"], stdin: Data(text.utf8))
            try expect(status != 0, "agent accepted malformed JSON")
        }
        print("PASS  Swift ↔ Go: exact defaults, four compatible wire values, normalization and invalid input checks")
    }

    static func checkPublicBuild() throws {
        let fixture="/Users/roamfin-example"
        try expect(!ServiceController.canManage, "public build must remain read-only")
        try expect(!AgentService.matchesBinding(home:fixture,uid:60501,euid:60501,exitID:Profile().exitID), "template node is never valid")
        let valid="nProvisionedFixture"
        try expect(AgentService.matchesBinding(home:fixture,uid:60501,euid:60501,exitID:valid), "valid site pairing")
        for (home,uid,euid) in [(fixture,60200,60501),(fixture,60501,0),("/Users/other",60501,60501)] {
            try expect(!AgentService.matchesBinding(home:home,uid:uid_t(uid),euid:uid_t(euid),exitID:valid), "foreign account")
        }
        try expect(!Probe.keys.contains("网关连接") && Probe.keys.contains("DNS 解析"), "unbound diagnostics")
        try expect(Probe.check("网关连接",Profile()).value=="未绑定网关", "reject sample gateway before ping")
        // Pure generic diagnostic evidence tests: no real Tailscale or network calls.
        var expected=Profile()
        expected.exitID="nFixturePeer"; expected.exitIP="100.64.0.44"
        func generic(_ id:String,_ ip:String,_ state:String="profile-saved") throws -> GenericProfileStatus {
            let data=try JSONSerialization.data(withJSONObject:["protocol":1,"profileStatus":state,"profileExitId":id,"profileExitIPv4":ip])
            return try JSONDecoder().decode(GenericProfileStatus.self,from:data)
        }
        func network(_ id:String,_ ip:String,_ state:String="Running") throws -> Tailnet {
            let data=try JSONSerialization.data(withJSONObject:["BackendState":state,"Self":["ID":"nLocalFixture","Online":true,"TailscaleIPs":["100.64.0.45"]],"Peer":["p":["ID":id,"TailscaleIPs":[ip],"Online":true]]])
            return Tailnet.parse(data)
        }
        let validProfile=try generic(expected.exitID,expected.exitIP)
        let validNet=try network(expected.exitID,expected.exitIP)
        try expect(Probe.genericGatewayTarget(expected,validProfile,validNet)==expected.exitIP,"generic read-only diagnostic target")
        try expect(Probe.genericGatewayTarget(expected,nil,validNet)==nil,"missing live profile")
        try expect(Probe.genericGatewayTarget(expected,try generic(expected.exitID,expected.exitIP,"identity-or-profile-invalid"),validNet)==nil,"invalid identity")
        try expect(Probe.genericGatewayTarget(expected,try generic("nOther",expected.exitIP),validNet)==nil,"changed profile identity")
        try expect(Probe.genericGatewayTarget(expected,try generic(expected.exitID,"100.64.0.46"),validNet)==nil,"changed profile IP")
        try expect(Probe.genericGatewayTarget(expected,validProfile,try network("nOther",expected.exitIP))==nil,"different peer at IP")
        try expect(Probe.genericGatewayTarget(expected,validProfile,try network(expected.exitID,"100.64.0.46"))==nil,"different peer IP")
        try expect(Probe.genericGatewayTarget(expected,validProfile,try network(expected.exitID,expected.exitIP,"Stopped"))==nil,"stopped tailnet")
        var invalid=expected; invalid.exitIP="192.168.1.1"
        try expect(Probe.genericGatewayTarget(invalid,try generic(invalid.exitID,invalid.exitIP),try network(invalid.exitID,invalid.exitIP))==nil,"non-Tailscale destination")
        print("PASS  Generic gateway diagnostic target and eight fail-closed controls")
        print("PASS  Unbound build, owner checks and gateway probe protection")
    }

    static func checkViewState() throws {
        var row = Reading()
        try expect(row.headline == "正在读取网络" && !row.good, "initial state")
        row.stamp = Date()
        try expect(row.headline == "等待网络连接", "no interface")
        row.version = "legacy"
        try expect(!row.isCurrent && row.generationLabel == "原有服务", "legacy detection")
        row.version = "current"
        row.link = "Base Network"
        row.internet = "en0"
        row.device = "en0"
        row.branch = "en0"
        row.running = true
        row.online = true
        try expect(row.isOffice && row.isCurrent && row.good && row.headline == "Base Network 直连", "office direct")
        row.link = "外部网络"
        try expect(row.headline == "本地直连", "away, no exit")
        row.exit = "nAgentFixture"
        try expect(row.headline == "正在切换出口", "pending change")
        row.internet = "utun6"
        try expect(!row.split && row.headline == "正在切换出口", "unknown tunnel")
        let active:[String:Any]=["BackendState":"Running","Self":["ID":"local","Online":true],
            "ExitNodeStatus":["ID":row.exit,"Online":true],
            "Peer":["p":["ID":row.exit,"Online":true,"TailscaleIPs":["100.101.102.1"]]]]
        row.tailnet=Tailnet.parse(try JSONSerialization.data(withJSONObject:active),via:"utun6")
        try expect(!row.split && row.headline == "正在使用出口节点", "confirmed full exit")
        row.managed = 4200
        try expect(row.split && row.headline == "智能分流", "smart split")
        row.branch = "utun6"
        try expect(!row.split, "rule counter alone cannot establish split")
        row.paused = true
        try expect(!row.good && row.autoStatus == "自动切换已暂停", "paused")
        row.testing = true
        try expect(!row.good && row.autoStatus == "验收中", "testing takes priority")
        row.testing = false
        row.paused = false
        row.running = false
        try expect(!row.good && row.autoStatus == "用户服务未运行", "agent down")
        row.running = true
        row.online = false
        try expect(!row.good && row.autoStatus == "Tailscale 未连接", "Tailscale down")
        try expect(Page.allCases.count == 11 && Set(Page.allCases.map(\.id)).count == 11 && [.overview]+Page.network+Page.tools+Page.management == [.overview,.mode,.tailscale,.office,.rules,.lan,.tests,.logs,.create,.join,.settings], "navigation")
        print("PASS  Presentation: navigation, live/paused/offline states, split and ordinary routing")
    }

    static func checkExitDisplay() throws {
        let profile = Profile()
        var data:[String:Any] = [
            "BackendState":"Running", "Self":["ID":"self","Online":true],
            "Peer":["p":["ID":profile.exitID,"TailscaleIPs":[profile.exitIP],"ExitNodeOption":true,"Online":true]],
            "Health":["Some peers are advertising routes but --accept-routes is false"]
        ]
        func snapshot() throws -> Tailnet {
            Tailnet.parse(try JSONSerialization.data(withJSONObject:data),acceptRoutes:false,via:"utun7")
        }
        var r=Reading()
        r.stamp=Date()
        r.link="Base Network"; r.device="en0"; r.internet="en0"
        r.tailnet=try snapshot()
        try expect(r.exitDisplay=="未启用" && r.exitPeer(profile)?.online==true, "candidate is not active")
        try expect(r.displayWarnings==0, "expected office subnet message shown in details")
        r.link="外部网络"
        try expect(r.displayWarnings==1, "preserve warnings away")
        data["Health"]=["Some peers are advertising routes but --accept-routes is false","DNS issue"]
        r.link="Base Network"; r.tailnet=try snapshot()
        try expect(r.displayWarnings==1, "preserve unrelated warning")
        data["ExitNodeStatus"]=["ID":"unknown","Online":true]
        r.tailnet=try snapshot();r.exit="other"
        try expect(r.exitDisplay=="已选择" && r.exitPeer(profile)==nil, "do not label a hidden exit as office")
        r.internet="utun6"
        try expect(r.exitDisplay=="已选择", "another VPN is not a confirmed Tailscale default")
        r.internet="utun7"
        try expect(r.exitDisplay=="使用中", "matching interface and active Tailscale exit")
        data["ExitNodeStatus"]=["ID":profile.exitID,"Online":false]
        r.tailnet=try snapshot()
        try expect(r.exitDisplay=="节点离线" && r.exitPeer(profile)?.online==false, "exit down")
        data["BackendState"]="Stopped"
        r.tailnet=try snapshot()
        try expect(r.exitDisplay=="未连接" && r.exitPeer(profile)==nil, "no stale exit")
        print("PASS  Exit Node: availability, selection, tunnel, peer identity, warnings and disconnect")
    }

    static func checkUtilities() throws {
        try expect(Local.canonical("2:0:0:0:50:1") == Profile().officeMAC, "ARP MAC")
        try expect(Local.canonical("AB:CD:0:1:2:3") == "ab:cd:00:01:02:03", "short MAC")
        for value in ["00::00:00:00:50:01","002:00:00:00:50:01","+2:0:0:0:50:1","", "not a MAC", "00:01:02:03:04:zz", "0:1:2:3:4:100", "0:1:2:3:4"] {
            try expect(Local.canonical(value).isEmpty, "malformed MAC \(value)")
        }
        try expect(Local.field(" mask: default\n interface: utun6\n", "interface:") == "utun6", "route interface")
        try expect(Local.field(" nameserver[0] : 100.100.100.100", "nameserver[0]") == "100.100.100.100", "DNS")
        try expect(Local.field("", "missing") == nil, "missing diagnostic field")
        try expect(Resource.initial.isEmpty, "no private bookmarks in the public profile")
        let item = Resource(label: "Example", url: "https://example.invalid/health")
        try expect(item.address != nil, "invalid example bookmark")
        try expect(try JSONDecoder().decode(Resource.self, from: JSONEncoder().encode(item)) == item, "bookmark JSON")
        for s in ["http://192.168.50.10:3000", "https://example.invalid/health", "https://[::1]:8443/"] {
            try expect(Resource(label: "test", url: s).address != nil, "valid URL rejected")
        }
        for s in [
            "http://-x", "http://foo:", "", "invalid", "file:///etc/hosts", "ftp://example.invalid", "javascript:alert(1)", "https:///",
            "http://example.invalid:0", "http://example.invalid:70000/", "https://u:p@example.invalid",
            "http://example.invalid/?secret=a", "http://example.invalid/#test",
        ] {
            try expect(Resource(label: "test", url: s).address == nil, "invalid URL accepted: \(s)")
        }
        print("PASS  Utilities: MAC rendering, route/DNS fields, bookmark serialization and URL constraints")
    }

    static func checkLogCatalog() throws {
        let date=Date(timeIntervalSince1970:0)
        let stamp=RuntimeLogCatalog.timestamp(date,timeZone:TimeZone(secondsFromGMT:8*3600)!)
        try expect(stamp=="1970-01-01 08:00:00","diagnostic local timestamp format")
        try expect(RuntimeLogRow(source:.diagnostic,raw:stamp+" DNS").timestamp==stamp,"actual diagnostic timestamp recognized")
        let records=RuntimeLogCatalog.rows([
            .agent:"2027/01/01 07:20:00 selected exit\nplain unchanged message\n2027/01/01 07:21:00 refreshed",
            .installation:"07:19:40 verified helper\nundated installation detail",
            .worker:"2027-01-01 07:22:00 route ready"
        ])
        let all=RuntimeLogCatalog.category(records,type:0)
        try expect(all.count==6 && all.first?.source == .worker,"all categories and newest timestamp")
        try expect(RuntimeLogCatalog.category(records,type:2).count==2,"install category")
        try expect(RuntimeLogCatalog.matching(all,query:" REFRESHED ").count==1,"trim/case-insensitive search")
        try expect(RuntimeLogCatalog.matching(all,query:"路由服务").count==1,"source search")
        try expect(RuntimeLogCatalog.matching(all,query:"missing").isEmpty,"no match")
        let filtered=RuntimeLogCatalog.matching(all,query:"route ready")
        let snapshot=RuntimeLogCatalog.exportText(filtered)
        try expect(snapshot=="[路由服务] 2027-01-01 07:22:00 route ready","export contains exact filtered raw line and source")
        try expect(RuntimeLogCatalog.exportText([]).isEmpty,"empty export")
        try expect(all.contains(where:{$0.message=="plain unchanged message" && $0.timestamp==nil}),"untimed message retained")
        try expect(all.first?.timestamp=="2027-01-01 07:22:00" && all.first?.message=="route ready","timestamp separation")
        try expect(RuntimeLogCatalog.category(Array(repeating:all[0],count:700),type:0).count==500,"bounded display")
        print("PASS Runtime logs: category merge, chronological sorting, search, timestamps and bounded output")
    }

    #if RENDER
    @MainActor static func checkAlerts() throws {
        let store = Store()
        var runs = 0
        store.confirm("preview","") { runs += 1 }
        try expect(store.alert == nil, "preview offered confirmation")
        store.preview = false
        store.confirm("cancel","") { runs += 1 }
        try expect(store.alert?.confirmation != nil, "missing confirmation")
        store.alert = nil // SwiftUI writes nil to the item binding on dismissal.
        try expect(runs == 0, "cancel ran action")
        store.confirm("replace","") { runs += 1 }
        store.fail("fixture")
        try expect(store.alert?.message == "fixture" && store.alert?.confirmation == nil, "feedback retained action")
        store.confirm("blocked","") { runs += 1 }
        try expect(store.alert?.message == "fixture", "confirmation displaced feedback")
        store.alert = nil
        store.confirm("save","check",action:"continue",danger:true) { runs += 1 }
        let confirmation = store.alert?.confirmation
        try expect(confirmation?.action == "continue" && confirmation?.destructive == true, "confirmation details")
        store.alert = nil
        confirmation?.body()
        try expect(runs == 1 && store.alert == nil, "wrong action count or stale alert")
        print("PASS  dashboard confirmation, cancellation and feedback state")
    }
    #endif

    @MainActor static func main() {
        do {
            #if RENDER
            try checkAlerts()
            #endif
            guard CommandLine.arguments.count == 2 else {
                throw TestFailure(description: "supply the built agent-v2 path")
            }
            try checkConfig(CommandLine.arguments[1])
            try checkPublicBuild()
            try checkViewState()
            try checkExitDisplay()
            try checkUtilities()
            try checkLogCatalog()
        } catch {
            FileHandle.standardError.write(Data("FAIL  \(error)\n".utf8))
            exit(1)
        }
    }
}
