import Foundation

@main
struct LocalLinkTests {
    static func main() {
        let resolvers = """
        DNS configuration
        resolver #1
          domain   : internal.example
          nameserver[0] : 100.100.100.100
          nameserver[1] : fd7a:115c:a1e0::53
          if_index : 25 (utun6)
          flags    : Supplemental, Request A records
        resolver #2
          nameserver[0] : 192.0.2.1
          if_index : 15 (en0)
        resolver #3
          nameserver[0] : 192.0.2.1
          nameserver[1] : [redacted]
          nameserver[2] : not.an.ip
          if_index : 8 (en7)

        DNS configuration (for scoped queries)
        resolver #1
          nameserver[0] : 192.0.2.1
          nameserver[1] : fe80::42%en0
          if_index : 15 (en0)
        resolver #2
          nameserver[0] : 192.0.2.7
          if_index : 8 (en7)
        """
        let dns = LocalLink.parseDNS(resolvers, device: "en0")
        precondition(dns.systemDNS == ["100.100.100.100", "fd7a:115c:a1e0::53", "192.0.2.1"])
        precondition(dns.linkDNS == ["192.0.2.1", "fe80::42%en0"])
        precondition(LocalLink.parseDNS(resolvers, device: "en7").linkDNS == ["192.0.2.7"])
        precondition(LocalLink.parseDNS(resolvers, device: "en8").linkDNS.isEmpty)
        precondition(LocalLink.parseDNS("", device: "en0").systemDNS.isEmpty)
        let unscoped = "resolver #1\n nameserver[0] : 203.0.113.1\n if_index : 2 (en1)"
        precondition(LocalLink.parseDNS(unscoped, device: "en1").linkDNS == ["203.0.113.1"])
        let onlyGlobal = "resolver #1\n nameserver[0] : 203.0.113.2"
        let noMatch = LocalLink.parseDNS(onlyGlobal, device: "en1")
        precondition(noMatch.systemDNS == ["203.0.113.2"] && noMatch.linkDNS.isEmpty)
        for redacted in [nil, "", "   ", "<redacted>", "<REDACTED>", "<private>", "(null)", "N/A"] {
            precondition(LocalLink.displaySSID(redacted) == nil)
        }
        precondition(LocalLink.displaySSID(" 办公室 Wi-Fi ") == " 办公室 Wi-Fi ")
        let offline = LocalLink.read(device: "—", resolvers: onlyGlobal)
        precondition(offline.ssid == nil && offline.linkDNS.isEmpty && offline.interfaceLabel == "—")
        precondition(offline.systemDNS == ["203.0.113.2"])
        print("PASS  LocalLink: scoped, supplemental, global and missing DNS; interface and SSID fallbacks")
    }
}
