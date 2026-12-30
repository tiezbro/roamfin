import Foundation
import CoreWLAN
import SystemConfiguration
import Darwin

/// A display-only snapshot. It never changes network preferences or asks for location access.
nonisolated struct LocalLink {
    var ssid: String?
    var interfaceLabel = "—"
    var linkDNS: [String] = []
    var systemDNS: [String] = []

    static func read(device: String, resolvers: String) -> LocalLink {
        var link = parseDNS(resolvers, device: device)
        guard !device.isEmpty, device != "—" else { return link }
        link.interfaceLabel = device
        if link.linkDNS.isEmpty {
            link.linkDNS = serviceDNS(device: device)
        }
        let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []
        guard let selected = interfaces.first(where: {
            SCNetworkInterfaceGetBSDName($0) as String? == device
        }) else { return link }
        let kind = SCNetworkInterfaceGetInterfaceType(selected) as String?
        if kind == kSCNetworkInterfaceTypeIEEE80211 as String {
            link.interfaceLabel = "Wi-Fi"
            // CoreWLAN returns nil without the user's prior location authorization.
            // A different active Wi-Fi interface must not stand in for this one.
            link.ssid = displaySSID(CWWiFiClient.shared().interface(withName: device)?.ssid())
        } else if kind == kSCNetworkInterfaceTypeEthernet as String {
            link.interfaceLabel = "以太网"
        } else if let label = SCNetworkInterfaceGetLocalizedDisplayName(selected) as String?, !label.isEmpty {
            link.interfaceLabel = label
        }
        return link
    }

    static func displaySSID(_ name: String?) -> String? {
        guard let name else { return nil }
        let visible = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !["", "<redacted>", "[redacted]", "<private>", "(null)", "n/a"].contains(visible)
        else { return nil }
        return name
    }

    private static func validAddress(_ text: String) -> Bool {
        var ip4 = in_addr()
        var ip6 = in6_addr()
        if inet_pton(AF_INET, text, &ip4) == 1 { return true }
        let parts = text.split(separator: "%", omittingEmptySubsequences: false)
        guard parts.count == 1 || (parts.count == 2 && !parts[1].isEmpty &&
            parts[1].allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })) else { return false }
        return inet_pton(AF_INET6, String(parts[0]), &ip6) == 1
    }

    /// The first section includes supplemental resolvers, e.g. MagicDNS. They are
    /// not necessarily the DHCP servers of the Wi-Fi network. Never infer one from the other.
    static func parseDNS(_ text: String, device: String) -> LocalLink {
        var global = [String](), local = [String](), scoped = [String]()
        var scope = false
        var current = [String]()
        var matches = false
        func flush() {
            for ip in current {
                if !scope && !global.contains(ip) { global.append(ip) }
                if matches && scope && !scoped.contains(ip) { scoped.append(ip) }
                if matches && !scope && !local.contains(ip) { local.append(ip) }
            }
            current.removeAll(keepingCapacity: true)
            matches = false
        }
        for row in text.split(whereSeparator: \.isNewline) {
            let line = row.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("DNS configuration") {
                flush()
                scope = line.contains("scoped")
            } else if line.hasPrefix("resolver #") {
                flush()
            } else if line.hasPrefix("if_index") {
                matches = line.hasSuffix("(" + device + ")")
            } else if line.hasPrefix("nameserver["), let colon = line.firstIndex(of: ":") {
                let ip = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if validAddress(ip) { current.append(ip) }
            }
        }
        flush()
        return LocalLink(linkDNS: scoped.isEmpty ? local : scoped, systemDNS: global)
    }

    /// A full-tunnel VPN may hide the physical interface's scoped resolver.
    /// Read just the DNS state for the active IPv4 service of that BSD device.
    private static func serviceDNS(device: String) -> [String] {
        let patterns = ["State:/Network/Service/[^/]+/IPv4", "State:/Network/Service/[^/]+/DNS"]
        guard let values = SCDynamicStoreCopyMultiple(nil, nil, patterns as CFArray) as? [String: [String: Any]]
        else { return [] }
        var result = [String]()
        for key in values.keys.sorted() where key.hasSuffix("/IPv4") {
            guard values[key]?["InterfaceName"] as? String == device,
                  let servers = values[String(key.dropLast(4)) + "DNS"]?["ServerAddresses"] as? [String]
            else { continue }
            for ip in servers where validAddress(ip) && !result.contains(ip) { result.append(ip) }
        }
        return result
    }
}
