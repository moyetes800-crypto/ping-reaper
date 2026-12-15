import Foundation
import Security

struct RouterProfile: Codable {
    var host: String
    var user: String
    var password: String
    var protocolPref: String

    init(host: String = "192.168.1.254", user: String = "TELMEX", password: String = "", protocolPref: String = "auto") {
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let u = user.trimmingCharacters(in: .whitespacesAndNewlines)
        self.host = h.isEmpty ? "192.168.1.254" : h
        self.user = u.isEmpty ? "TELMEX" : u
        self.password = password
        self.protocolPref = protocolPref.isEmpty ? "auto" : protocolPref
    }
}

final class KeychainVault {
    private let service = "com.pingreaper.app.vault"
    private let account = "router_profiles_v1"

    func loadVault() -> [String: RouterProfile] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return [:] }
        if let decoded = try? JSONDecoder().decode([String: RouterProfile].self, from: data) {
            return decoded
        }
        return [:]
    }

    func saveVault(_ vault: [String: RouterProfile]) {
        guard let data = try? JSONEncoder().encode(vault) else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        if vault.isEmpty { return }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(addQuery as CFDictionary, nil)
    }

    // Local JSON file storage in Application Support
    private func dataDir() -> URL {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first ?? fm.temporaryDirectory
        let dir = base.appendingPathComponent("PingReaper", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    func readTextFile(_ name: String) -> String {
        let url = dataDir().appendingPathComponent(name)
        return (try? String(contentsOf: url, encoding: .utf8)) ?? ""
    }

    func writeTextFile(_ name: String, content: String) {
        let url = dataDir().appendingPathComponent(name)
        try? content.write(to: url, atomically: true, encoding: .utf8)
    }

    // Local IPv4 addresses on Wi-Fi (en0) for anti-self-block & subnet gateway inference
    func getLocalIpv4Addresses() -> Set<String> {
        var ips = Set<String>()
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return ips }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback, let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostname)
                    if !ip.isEmpty && !ip.hasPrefix("127.") && !ip.hasPrefix("169.254.") {
                        ips.insert(ip)
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return ips
    }

    func inferDefaultGateway() -> String {
        let ips = getLocalIpv4Addresses()
        for ip in ips {
            let parts = ip.split(separator: ".")
            if parts.count == 4 {
                let prefix = "\(parts[0]).\(parts[1]).\(parts[2])"
                if prefix == "192.168.1" { return "192.168.1.254" }
                if prefix == "192.168.100" { return "192.168.100.1" }
                return "\(prefix).1"
            }
        }
        return "192.168.1.254"
    }
}
