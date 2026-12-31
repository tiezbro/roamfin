import CryptoKit
import Darwin
import Foundation

// Read-only until an explicit, user-confirmed operation calls change(_:).
// Call off the main thread. No shell, sudo, system daemon changes or VPN writes.
nonisolated enum ServiceController {
    private static var service: AgentService {
        AgentService(
            home: FileManager.default.homeDirectoryForCurrentUser,
            resources: Bundle.main.resourceURL ?? Bundle.main.bundleURL,
            run: AgentService.execute)
    }
    static var canManage: Bool {
        #if SERVICE_CONTROLLER_TESTS
            return false
        #else
            return AgentService.matchesBinding(home: NSHomeDirectory(), uid: getuid(), euid: geteuid(),
                                               exitID: Profile().exitID)
        #endif
    }
    static func generation() -> String { service.generation() }
    static func enabled() -> Bool { service.enabled() }
    static func install() throws { try service.change(.install) }
    static func restore() throws { try service.change(.restore) }
    static func setEnabled(_ enabled: Bool) throws { try service.change(.enabled(enabled)) }
    static func uninstall() throws { try service.change(.uninstall) }
}

nonisolated struct AgentService {
    enum Action {
        case install, restore
        case enabled(Bool)
        case uninstall
    }
    private struct Failure: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }
    private struct Image: Equatable {
        let data: Data
        let generation: String
    }
    private enum Job: Equatable { case absent, starting, running }
    private let label = "io.github.tiezbro.roamfin.agent"
    private let domain = "gui/60501"
    private var target: String { domain + "/" + label }
    private let manager = FileManager.default
    private var state: URL { home.appendingPathComponent(".local/state/roamfin/auto") }
    private var executable: URL { state.appendingPathComponent("roamfin") }
    private var plist: URL { home.appendingPathComponent("Library/LaunchAgents/\(label).plist") }
    private var archives: URL { state.appendingPathComponent("agent-backups") }

    let home: URL
    let resources: URL
    let run: (String, [String]) throws -> (Int32, String)

    // Only the compiled site profile can unlock the service controls. The
    // public template must stay inert even if its example user exists.
    static func matchesBinding(home: String, uid: uid_t, euid: uid_t, exitID: String) -> Bool {
        let placeholder = "nExample" + "Gateway"
        return !exitID.isEmpty && exitID != placeholder && home == "/Users/roamfin-example"
            && uid == 60501 && euid == uid
    }

    static func sha(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func execute(_ name: String, args: [String]) throws -> (Int32, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: name)
        process.arguments = args
        process.environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LC_ALL": "C", "TAILSCALE_BE_CLI": "1", "HOME": NSHomeDirectory(),
        ]
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        let done = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in done.signal() }
        do { try process.run() } catch { throw Failure("无法调用 \(URL(fileURLWithPath:name).lastPathComponent)。") }
        let deadline = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: deadline)
        defer { deadline.cancel() }
        let result = pipe.fileHandleForReading.readDataToEndOfFile()
        guard done.wait(timeout: .now() + 2) == .success else { throw Failure("系统服务响应超时，请稍后重试。") }
        return (process.terminationStatus, String(decoding: result, as: UTF8.self))
    }

    private func inspect(_ url: URL, directory: Bool = false) throws -> Bool {
        var st = stat()
        if lstat(url.path, &st) != 0 {
            if errno == ENOENT { return false }
            throw Failure("无法读取 \(url.lastPathComponent)。")
        }
        let kind = directory ? S_IFDIR : S_IFREG
        guard st.st_uid == getuid(), st.st_mode & S_IFMT == kind,
            st.st_mode & 0o022 == 0, directory || st.st_nlink == 1
        else {
            throw Failure("文件来源或权限异常，已保护 \(url.lastPathComponent)。")
        }
        return true
    }

    // Verify each parent directory before writing. Never follow a redirected state tree.
    private func checkDirectory(_ path: URL, create: Bool) throws {
        guard path.path.hasPrefix(home.path + "/") else { throw Failure("用户服务路径无效。") }
        var current = home
        for part in path.path.dropFirst(home.path.count + 1).split(separator: "/") {
            current.appendPathComponent(String(part))
            if try !inspect(current, directory: true) && create {
                try manager.createDirectory(
                    at: current, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                guard try inspect(current, directory: true) else { throw Failure("无法准备用户服务目录。") }
            }
        }
    }

    private func bytes(_ url: URL, limit: Int = 64 << 20) throws -> Data {
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw Failure("无法打开 \(url.lastPathComponent)。") }
        let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? h.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
            info.st_size > 0, info.st_size <= limit,
            let data = try h.readToEnd(), data.count == info.st_size
        else {
            throw Failure("文件大小或类型不正确，请检查 \(url.lastPathComponent)。")
        }
        return data
    }

    private func bundle(_ file: String) throws -> Data {
        try bytes(resources.appendingPathComponent(file))
    }
    private func template() throws -> Data {
        let data = try bundle("agent.plist")
        guard let obj = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
            obj["Label"] as? String == label,
            obj["ProgramArguments"] as? [String] == [
                "/Users/roamfin-example/.local/state/roamfin/auto/roamfin", "agent",
            ],
            obj["RunAtLoad"] as? Bool == true
        else { throw Failure("登录服务模板校验失败。") }
        return data
    }
    private func oldHash() throws -> String {
        let hash = String(decoding: try bundle("legacy.sha256"), as: UTF8.self).trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard hash.count == 64, hash.allSatisfy({ $0.isHexDigit }) else { throw Failure("旧版校验值无效。") }
        return hash
    }
    private func newImage() throws -> Image {
        Image(data: try bundle("agent-v2"), generation: "current")
    }
    private func installed() throws -> Image? {
        try checkDirectory(state, create: false)
        try checkDirectory(plist.deletingLastPathComponent(), create: false)
        let hasExe = try inspect(executable)
        let hasPlist = try inspect(plist)
        if !hasExe && !hasPlist { return nil }
        guard hasExe && hasPlist, try bytes(plist, limit: 65536) == template(),
            manager.isExecutableFile(atPath: executable.path)
        else {
            throw Failure("检测到不完整或不同的登录服务，已保留原件。")
        }
        let data = try bytes(executable)
        let hash = Self.sha(data)
        if hash == (try oldHash()) { return Image(data: data, generation: "legacy") }
        guard hash == (try Self.sha(newImage().data)) else {
            throw Failure("已安装的用户代理与已知版本不符，未覆盖现有文件。")
        }
        return Image(data: data, generation: "current")
    }

    func generation() -> String {
        do { return try installed()?.generation ?? "missing" } catch { return "unknown" }
    }
    func enabled() -> Bool {
        do { return try installed() != nil && !disabled() } catch { return false }
    }
    private func disabled() throws -> Bool {
        let (rc, text) = try run("/bin/launchctl", ["print-disabled", domain])
        guard rc == 0, text.contains("disabled services") else { throw Failure("无法读取登录启动设置。") }
        for line in text.split(separator: "\n") where line.contains("\"\(label)\"") {
            switch line.split(whereSeparator: { $0.isWhitespace }).last {
            case "disabled", "true": return true
            case "enabled", "false": return false
            default: throw Failure("登录启动状态未知。")
            }
        }
        return false
    }

    private func job() throws -> Job {
        let (rc, text) = try run("/bin/launchctl", ["print", target])
        if rc == 113 || rc == 3 { return .absent }
        guard rc == 0 else { throw Failure("无法确认登录服务状态。") }
        let fields = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        guard fields.contains("program = " + executable.path), fields.contains("path = " + plist.path) else {
            throw Failure("同名服务由其他程序管理，未更改。")
        }
        return fields.contains("state = running") && fields.contains(where: { $0.hasPrefix("pid = ") })
            ? .running : .starting
    }
    private func control(_ args: [String]) throws {
        let (rc, _) = try run("/bin/launchctl", args)
        guard rc == 0 else { throw Failure("系统未接受用户代理操作（\(args[0])，\(rc)）。") }
    }
    private func waitFor(_ expected: Job) throws {
        for _ in 0..<36 {
            if try job() == expected { return }
            Thread.sleep(forTimeInterval: 0.15)
        }
        throw Failure("用户代理状态未在预期时间内更新。")
    }
    private func stop() throws {
        if try job() != .absent {
            try control(["bootout", target])
            try waitFor(.absent)
        }
    }
    private func restoreRegistration(disabled desired: Bool, loaded: Bool) throws {
        if try !loaded && job() != .absent { try stop() }
        if try disabled() != desired { try control([desired ? "disable" : "enable", target]) }
        guard try disabled() == desired else { throw Failure("系统未保存登录设置。") }
        if loaded {
            if try job() == .absent { try control(["bootstrap", domain, plist.path]) }
            try waitFor(.running)
        }
    }

    private func checkIdle() throws {
        for name in ["active", "testing", "managed"] where try inspect(state.appendingPathComponent(name)) {
            throw Failure("分流、出口切换或验收仍在进行。请在 Base Network 恢复直连后重试。")
        }
        // The installed routing helper is specific to this office and this Mac.
        let (nr, routes) = try run("/usr/sbin/netstat", ["-rn", "-f", "inet"])
        var defaults: [[Substring]] = []
        for line in routes.split(separator: "\n") {
            let words = line.split(whereSeparator: { $0.isWhitespace })
            if words.count >= 4 && words[2].contains("1") && words[2].contains("2") && words[3].hasPrefix("en") {
                throw Failure("仍有国内分流路由，等待路由服务清理后再试。")
            }
            if words.count >= 4 && words[0] == "default" && !words[2].contains("I") {
                defaults.append(words)
            }
        }
        guard nr == 0, let row = defaults.first, defaults.count == 1, row[1] == "192.168.50.2",
            row[3].hasPrefix("en")
        else {
            throw Failure("仅可在 Base Network 直连时更改登录服务。请先取消出口节点。")
        }
        let (ar, arp) = try run("/usr/sbin/arp", ["-n", "192.168.50.2"])
        let matches = arp.split(separator: "\n").contains { line in
            let words = line.split(whereSeparator: { $0.isWhitespace })
            guard words.count >= 6, words[2] == "at", words[5] == row[3] else { return false }
            let octets = words[3].split(separator: ":")
            return octets.count == 6 && octets.compactMap { UInt8($0, radix: 16) } == [2, 0, 0, 0, 80, 1]
        }
        guard ar == 0, matches else { throw Failure("当前网关与已绑定设备不匹配。") }
        let (rc, text) = try run("/Applications/Tailscale.app/Contents/MacOS/Tailscale", ["debug", "prefs"])
        guard rc == 0, let obj = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
            let id = obj["ExitNodeID"] as? String, id.isEmpty,
            let addr = obj["ExitNodeIP"] as? String, addr.isEmpty
        else {
            throw Failure("请确认 Tailscale 在线且未选择出口节点。")
        }
    }

    @discardableResult private func backup(_ image: Image) throws -> URL {
        try checkDirectory(archives, create: true)
        let timestamp = String(Int64(Date().timeIntervalSince1970 * 1000))
        let dir = archives.appendingPathComponent(timestamp + "-" + UUID().uuidString)
        try manager.createDirectory(
            at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try image.data.write(to: dir.appendingPathComponent("roamfin"), options: .withoutOverwriting)
        try template().write(to: dir.appendingPathComponent("agent.plist"), options: .withoutOverwriting)
        guard try bytes(dir.appendingPathComponent("roamfin")) == image.data,
            try bytes(dir.appendingPathComponent("agent.plist")) == template()
        else {
            throw Failure("原版服务备份校验失败，未进行切换。")
        }
        return dir
    }
    private func previous() throws -> Image {
        if try inspect(archives, directory: true) {
            let dirs = try manager.contentsOfDirectory(at: archives, includingPropertiesForKeys: nil)
            for dir in dirs.sorted(by: { $0.lastPathComponent > $1.lastPathComponent }) {
                let binary = dir.appendingPathComponent("roamfin")
                let templateFile = dir.appendingPathComponent("agent.plist")
                guard try inspect(dir, directory: true), try inspect(binary), try inspect(templateFile),
                    try bytes(templateFile, limit: 65536) == template()
                else { continue }
                let data = try bytes(binary)
                if try Self.sha(data) == oldHash() { return Image(data: data, generation: "legacy") }
            }
        }
        throw Failure("找不到经过校验的原版代理备份。")
    }
    // Create in the target directory and rename only if the expected old bytes still match.
    private func replace(_ path: URL, from: Data?, to: Data?, mode: Int) throws {
        let file = path.deletingLastPathComponent().appendingPathComponent(".msn-" + UUID().uuidString)
        if let data = to {
            try data.write(to: file, options: .withoutOverwriting)
        }
        defer { if to != nil { try? manager.removeItem(at: file) } }
        if let data = to {
            try manager.setAttributes([.posixPermissions: mode], ofItemAtPath: file.path)
            guard try bytes(file) == data else { throw Failure("写入校验失败。") }
        }
        let current = try inspect(path) ? bytes(path) : nil
        guard current == from else { throw Failure("服务文件被其他程序更改，已停止操作。") }
        if to == nil {
            if from != nil { try manager.removeItem(at: path) }
        } else if from == nil {
            guard renamex_np(file.path, path.path, UInt32(RENAME_EXCL)) == 0 else {
                throw Failure("无法创建 \(path.lastPathComponent)，请检查目录权限。")
            }
        } else if rename(file.path, path.path) != 0 {
            throw Failure("无法更新 \(path.lastPathComponent)。")
        }
    }

    func change(_ action: Action) throws {
        #if !SERVICE_CONTROLLER_TESTS
            guard ServiceController.canManage, home.path == NSHomeDirectory() else {
                throw Failure("此版本仅适用于已配置本机服务的用户。")
            }
        #endif
        try checkIdle()
        try checkDirectory(state, create: true)
        try checkDirectory(plist.deletingLastPathComponent(), create: true)
        let fd = open(state.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw Failure("无法锁定服务目录。") }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Failure("另一个服务操作尚未完成。") }
        let original = try installed()
        let template = try template()
        let before = try job()
        let wasDisabled = try disabled()
        guard before != .starting && !(before == .running && (original == nil || wasDisabled)) else {
            throw Failure("登录服务正在切换或状态冲突，请稍后重试。")
        }
        let requested: Image?
        let enable: Bool
        switch action {
        case .enabled(let flag):
            guard original != nil else { throw Failure("请先安装用户代理。") }
            requested = original
            enable = flag
        case .install:
            requested = try newImage()
            enable = original == nil || !wasDisabled
        case .restore:
            requested = try previous()
            enable = original == nil || !wasDisabled
        case .uninstall:
            guard original != nil else { return }
            requested = nil
            enable = false
        }
        let changing = original != requested
        let seed = state.appendingPathComponent("cn4.txt")
        if changing, let old = original { try backup(old) }
        for name in ["cn4.txt", "cn4.source.txt", "agent.log", "settings.json", "pause", "status"] {
            _ = try inspect(state.appendingPathComponent(name))
        }
        let seedNeeded = try original == nil && requested != nil && !inspect(seed)
        var seeded: Data?
        try checkIdle()
        guard try installed() == original else { throw Failure("原服务在操作过程中发生变更。") }
        var changedFile = false
        var changedPlist = false
        do {
            if changing || !enable { try stop() }
            if seedNeeded {
                let data = try bundle("cn4-seed.txt")
                guard String(decoding: data, as: UTF8.self).split(separator: "\n").count >= 3000 else {
                    throw Failure("内置国内网段列表不完整，未修改服务。")
                }
                try replace(seed, from: nil, to: data, mode: 0o600)
                seeded = data
            }
            if changing {
                try checkIdle()
                try replace(executable, from: original?.data, to: requested?.data, mode: 0o700)
                changedFile = true
                if original == nil || requested == nil {
                    try replace(
                        plist, from: original == nil ? nil : template, to: requested == nil ? nil : template,
                        mode: 0o600)
                    changedPlist = true
                }
            }
            guard try installed() == requested else { throw Failure("安装校验失败。") }
            try restoreRegistration(disabled: !enable, loaded: enable)
        } catch {
            let reason = error.localizedDescription
            do {
                if changedFile || changedPlist { try stop() }
                if let seeded, try inspect(seed), try bytes(seed) == seeded {
                    try replace(seed, from: seeded, to: nil, mode: 0o600)
                }
                if changedFile { try replace(executable, from: requested?.data, to: original?.data, mode: 0o700) }
                if changedPlist {
                    try replace(
                        plist, from: requested == nil ? nil : template, to: original == nil ? nil : template,
                        mode: 0o600)
                }
                guard try installed() == original else { throw Failure("文件回退校验失败。") }
                try restoreRegistration(disabled: wasDisabled, loaded: before == .running)
            } catch {
                throw Failure("操作失败，尚未确认恢复。请查看用户代理备份。\n" + reason + "\n" + error.localizedDescription)
            }
            throw Failure("操作未完成，原服务状态已恢复。\n" + reason)
        }
    }
}
