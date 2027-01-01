// swiftc -swift-version 5 -D SERVICE_CONTROLLER_TESTS Sources/ServiceController.swift Tests/ServiceControllerTests.swift -o /tmp/ms-agent-test
#if SERVICE_CONTROLLER_TESTS
    import Foundation

    @main
    enum ControllerTests {
        final class FakeLaunchd {
            let home: URL
            var loaded = true
            var disabled = false
            var exitSelected = false
            var office = true
            var rejectNext = false
            var leftover = false
            var foreign = false
            var writes: [String] = []

            init(_ home: URL) { self.home = home }
            func run(_ executable: String, _ args: [String]) throws -> (Int32, String) {
                if executable == "/usr/sbin/netstat" {
                    if leftover {
                        return (0, "default 192.168.50.2 UGScg en0\n180.101.49.44 192.168.50.2 UGHS12 en0")
                    }
                    return (0, "default    \(office ? "192.168.50.2":"172.20.10.1") UGScg en0")
                }
                if executable == "/usr/sbin/arp" {
                    return (0, "? (192.168.50.2) at 2:0:0:0:50:1 on en0 ifscope [ethernet]")
                }
                if executable.hasSuffix("/Tailscale") {
                    precondition(args == ["debug", "prefs"])
                    return (
                        0,
                        exitSelected
                            ? #"{"ExitNodeID":"different","ExitNodeIP":""}"# : #"{"ExitNodeID":"","ExitNodeIP":""}"#
                    )
                }
                precondition(executable == "/bin/launchctl")
                let command = args[0]
                if command == "print-disabled" {
                    return (
                        0,
                        "disabled services = {\n  \"io.github.tiezbro.roamfin.agent\" => \(disabled ? "disabled" : "enabled")\n}"
                    )
                }
                if command == "print" {
                    guard loaded else { return (113, "Could not find service") }
                    return (
                        0,
                        "\tstate = running\n\tpid = 456\n\tpath = \(home.path)/Library/LaunchAgents/io.github.tiezbro.roamfin.agent.plist\n\tprogram = \(foreign ? "/foreign/agent" : home.path+"/.local/state/roamfin/auto/roamfin")\n"
                    )
                }
                writes.append(command)
                switch command {
                case "enable": disabled = false
                case "disable": disabled = true
                case "bootout":
                    precondition(loaded)
                    loaded = false
                case "bootstrap":
                    precondition(!loaded && !disabled)
                    if rejectNext {
                        rejectNext = false
                        return (5, "injected")
                    }
                    loaded = true
                default: fatalError("unexpected launchctl verb")
                }
                return (0, "")
            }
        }

        static func main() throws {
            let fm = FileManager.default
            let fixture = fm.temporaryDirectory.appendingPathComponent("RoamfinMock-" + UUID().uuidString)
            try fm.createDirectory(at: fixture, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: fixture) }
            let home = fixture.appendingPathComponent("home")
            let resources = fixture.appendingPathComponent("resources")
            let root = home.appendingPathComponent(".local/state/roamfin/auto")
            let plist = home.appendingPathComponent("Library/LaunchAgents/io.github.tiezbro.roamfin.agent.plist")
            try [root, resources, plist.deletingLastPathComponent()].forEach {
                try fm.createDirectory(at: $0, withIntermediateDirectories: true)
            }
            let original = Data("legacy-fixture".utf8)
            let modern = Data("modern-fixture".utf8)
            let p = try Data(contentsOf: URL(fileURLWithPath: "../mac/agent.plist"))
            let binary = root.appendingPathComponent("roamfin")
            try p.write(to: resources.appendingPathComponent("agent.plist"))
            try p.write(to: plist)
            try original.write(to: binary)
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: binary.path)
            try modern.write(to: resources.appendingPathComponent("agent-v2"))
            try Data(AgentService.sha(original).utf8).write(to: resources.appendingPathComponent("legacy.sha256"))
            let seedFile = resources.appendingPathComponent("cn4-seed.txt")
            try Data().write(to: seedFile)
            let sentinel = root.appendingPathComponent("settings.json")
            let baseline = Data(#"{"mode":"auto"}"#.utf8)
            try baseline.write(to: sentinel)
            let daemon = FakeLaunchd(home)
            let agent = AgentService(home: home, resources: resources, run: daemon.run)
            func rejects(_ action: AgentService.Action) {
                let before = daemon.writes
                do {
                    try agent.change(action)
                    fatalError("unsafe operation accepted")
                } catch {}
                precondition(before == daemon.writes)
            }
            precondition(agent.generation() == "legacy")
            precondition(agent.enabled() && daemon.writes.isEmpty)
            daemon.office = false
            rejects(.install)
            daemon.office = true
            daemon.exitSelected = true
            rejects(.install)
            daemon.exitSelected = false
            daemon.foreign = true
            rejects(.install)
            daemon.foreign = false
            daemon.leftover = true
            rejects(.install)
            daemon.leftover = false
            for f in ["active", "managed", "testing"] {
                let marker = root.appendingPathComponent(f)
                try Data().write(to: marker)
                rejects(.install)
                try fm.removeItem(at: marker)
            }
            try Data("foreign".utf8).write(to: binary)
            rejects(.uninstall)
            try original.write(to: binary)
            try Data("bad plist".utf8).write(to: plist)
            rejects(.install)
            try p.write(to: plist)
            try fm.removeItem(at: binary)
            try fm.createSymbolicLink(at: binary, withDestinationURL: resources.appendingPathComponent("agent-v2"))
            rejects(.install)
            try fm.removeItem(at: binary)
            try original.write(to: binary)
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: binary.path)
            daemon.rejectNext = true
            do {
                try agent.change(.install)
                fatalError("rollback expected")
            } catch {}
            precondition(daemon.loaded && agent.generation() == "legacy")
            try agent.change(.install)
            precondition(daemon.loaded && agent.generation() == "current")
            try agent.change(.enabled(false))
            precondition(!daemon.loaded && !agent.enabled())
            try agent.change(.enabled(true))
            precondition(daemon.loaded && agent.enabled())
            try agent.change(.restore)
            precondition(daemon.loaded && agent.generation() == "legacy")
            try agent.change(.uninstall)
            precondition(!daemon.loaded && daemon.disabled && agent.generation() == "missing")
            let userlist = root.appendingPathComponent("cn4.txt")
            if fm.fileExists(atPath: userlist.path) { try fm.removeItem(at: userlist) }
            // The public checkout has no production list. Refuse both an empty
            // seed and a truncated one without bootstrapping the user agent.
            for badSeed in [Data(), Data("192.0.2.0/24\n".utf8)] {
                try badSeed.write(to: seedFile)
                rejects(.install)
                precondition(agent.generation() == "missing" && !fm.fileExists(atPath: userlist.path))
            }
            // Only the fake launchd receives this synthetic size-check fixture.
            let seed = Data(String(repeating: "192.0.2.0/24\n", count: 3000).utf8)
            try seed.write(to: seedFile)
            daemon.rejectNext = true
            do {
                try agent.change(.install)
                fatalError("rollback of initial install expected")
            } catch {}
            precondition(!daemon.loaded && agent.generation() == "missing" && !fm.fileExists(atPath: userlist.path))
            try agent.change(.install)
            precondition(daemon.loaded && agent.generation() == "current")
            let seeded = try Data(contentsOf: userlist)
            precondition(seeded == seed)
            let actual = try Data(contentsOf: sentinel)
            precondition(actual == baseline)
            print(
                "PASS — isolated upgrade, backup/restore, rollback, launch-at-login, archive, first install, network and identity guards"
            )
        }
    }
#endif
