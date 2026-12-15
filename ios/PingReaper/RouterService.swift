import Foundation

final class RouterService {
    private static let defaultHeavyUrls = [
        "roblox.com", "epicgames.com", "steampowered.com", "riotgames.com",
        "garena.com", "activision.com", "twitch.tv", "netflix.com",
        "disneyplus.com", "primevideo.com", "tiktok.com", "hbomax.com"
    ]

    private let store = KeychainVault()
    private let routerQueue = DispatchQueue(label: "com.pingreaper.router", qos: .userInitiated)
    private let stateLock = NSLock()

    private var vault: [String: RouterProfile] = [:]
    private var sessionProfiles: [String: RouterProfile] = [:]
    private var activeTimers: [String: (expiresAt: Int64, work: DispatchWorkItem)] = [:]
    private var trafficPrev: [String: (tx: Int64, rx: Int64, ts: TimeInterval)] = [:]
    private var protectedMacs = Set<String>()

    private var cachedNetKey = ""
    private var cachedNetLabel = ""
    private var cachedNetTs: TimeInterval = 0

    init() {
        vault = store.loadVault()
    }

    private func nowTimeStr() -> String {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df.string(from: Date())
    }

    // ---- Network detection (cert fingerprint + gateway, works without paid iOS Wi-Fi entitlements) ----
    private func detectNetwork(force: Bool) -> (key: String, label: String, gw: String) {
        let now = Date().timeIntervalSince1970
        let gw = store.inferDefaultGateway()
        stateLock.lock()
        if !force && !cachedNetKey.isEmpty && (now - cachedNetTs) < 4 {
            let k = cachedNetKey, l = cachedNetLabel
            stateLock.unlock()
            return (k, l, gw)
        }
        stateLock.unlock()

        let certFp = ZteClient.probeRouterCertId(host: gw)
        let key: String
        let label: String
        if !certFp.isEmpty {
            key = "cert:\(certFp)"
            label = "Router ZTE (\(gw))"
        } else {
            key = "gw:\(gw)"
            label = "Red (\(gw))"
        }
        stateLock.lock()
        cachedNetKey = key; cachedNetLabel = label; cachedNetTs = now
        stateLock.unlock()
        return (key, label, gw)
    }

    private func activeProfile(force: Bool) -> (net: (key: String, label: String, gw: String), profile: RouterProfile) {
        let net = detectNetwork(force: force)
        stateLock.lock()
        defer { stateLock.unlock() }
        if let p = sessionProfiles[net.key] { return (net, p) }
        if let p = vault[net.key] { return (net, p) }
        return (net, RouterProfile(host: net.gw, user: ZteClient.defaultUser, password: "", protocolPref: "auto"))
    }

    private func requireProfile(force: Bool) throws -> RouterProfile {
        let (net, p) = activeProfile(force: force)
        if p.password.isEmpty {
            throw ZteError.message("No hay contraseña guardada para \"\(net.label)\". Ingresa los datos del router.")
        }
        return p
    }

    private func savedNetworkLabels() -> [String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return vault.values.map { "\($0.user)@\($0.host)" }
    }

    // ---- Local JSON persistence ----
    private func loadAliases() -> [String: String] {
        let txt = store.readTextFile("aliases.json")
        guard let d = txt.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: String] else { return [:] }
        var out: [String: String] = [:]
        for (k, v) in obj { out[k.uppercased()] = v }
        return out
    }

    private func saveAliases(_ map: [String: String]) {
        if let d = try? JSONSerialization.data(withJSONObject: map), let s = String(data: d, encoding: .utf8) {
            store.writeTextFile("aliases.json", content: s)
        }
    }

    private func loadTrusted() -> [String]? {
        let txt = store.readTextFile("trusted.json")
        guard !txt.isEmpty, let d = txt.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: d) as? [String] else { return nil }
        return Array(Set(arr.map { $0.uppercased() }))
    }

    private func saveTrusted(_ list: [String]) -> [String] {
        let uniq = Array(Set(list.map { $0.trimmingCharacters(in: .whitespaces).uppercased() }.filter { !$0.isEmpty }))
        if let d = try? JSONSerialization.data(withJSONObject: uniq), let s = String(data: d, encoding: .utf8) {
            store.writeTextFile("trusted.json", content: s)
        }
        return uniq
    }

    private func normalizeGuestPolicy(_ raw: [String: Any]?) -> [String: Any] {
        let en = (raw?["enabled"] as? Bool) ?? true
        let udp = (raw?["blockUdpGames"] as? Bool) ?? true
        let bu = (raw?["blockHeavyUrls"] as? Bool) ?? true
        var urls: [String] = []
        if let arr = raw?["heavyUrls"] as? [Any] {
            var seen = Set<String>()
            for item in arr {
                let u = String(describing: item).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !u.isEmpty && !seen.contains(u) && urls.count < 20 {
                    seen.insert(u); urls.append(u)
                }
            }
        } else {
            urls = Self.defaultHeavyUrls
        }
        return ["enabled": en, "blockUdpGames": udp, "blockHeavyUrls": bu, "heavyUrls": urls]
    }

    private func loadGuestPolicy() -> [String: Any] {
        let txt = store.readTextFile("guest_policy.json")
        guard !txt.isEmpty, let d = txt.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
            return normalizeGuestPolicy(nil)
        }
        return normalizeGuestPolicy(obj)
    }

    private func saveGuestPolicyLocal(_ cfg: [String: Any]) -> [String: Any] {
        let clean = normalizeGuestPolicy(cfg)
        if let d = try? JSONSerialization.data(withJSONObject: clean), let s = String(data: d, encoding: .utf8) {
            store.writeTextFile("guest_policy.json", content: s)
        }
        return clean
    }

    // ---- Serialized ZTE session ----
    private func withRouter<T>(_ prof: RouterProfile, _ block: (ZteClient) throws -> T) throws -> T {
        return try routerQueue.sync {
            let zte = ZteClient(host: prof.host, user: prof.user, protocolPref: prof.protocolPref)
            try zte.login(password: prof.password)
            defer { zte.logout() }
            return try block(zte)
        }
    }

    private static func macSuffix4(_ mac: String) -> String {
        let clean = mac.uppercased().filter { "0123456789ABCDEF".contains($0) }
        return clean.count >= 4 ? String(clean.suffix(4)) : "0000"
    }

    private static func isValidIpv4(_ ip: String) -> Bool {
        ip.range(of: "^(\\d{1,3}\\.){3}\\d{1,3}$", options: .regularExpression) != nil
    }

    private static func parseIpFilterRules(_ xml: String) -> [[String: Any]] {
        ZteClient.parseXmlInstances(xml, "OBJ_FWIP_ID").compactMap { h in
            guard let id = h["_InstID"] else { return nil }
            return [
                "id": id,
                "name": h["Name"] ?? "",
                "enable": h["Enable"] == "1",
                "filterTarget": h["FilterTarget"] ?? "0",
                "filterIndex": Int(h["FilterIndex"] ?? "") ?? 1,
                "ipVersion": h["IPVersion"] ?? "4",
                "sourceIp": h["SourceIP"] ?? "",
                "sourceIpMask": h["SourceIPMask"] ?? "",
                "protocol": h["Protocol"] ?? "17",
                "minDstPort": Int(h["MinDstPort"] ?? "") ?? -1,
                "maxDstPort": Int(h["MaxDstPort"] ?? "") ?? -1
            ]
        }
    }

    private static func parseParentalRules(_ xml: String) -> [[String: Any]] {
        ZteClient.parseXmlInstances(xml, "OBJ_PARENT_CONTROL_ID").compactMap { h in
            guard let cid = h["ChildId"], !cid.isEmpty, let id = h["_InstID"] else { return nil }
            var urls: [String] = []
            let cnt = Int(h["URLCnt"] ?? "") ?? 0
            for i in 0..<max(cnt, 55) {
                let u = (h["URL\(i)"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if !u.isEmpty { urls.append(u) }
            }
            return [
                "id": id,
                "name": h["Name"] ?? "",
                "mac": cid.uppercased(),
                "enable": h["Enable"] == "1",
                "week": Int(h["Week"] ?? "") ?? 127,
                "startHour": Int(h["StartHour"] ?? "") ?? 0,
                "startMin": Int(h["StartMin"] ?? "") ?? 0,
                "endHour": Int(h["EndHour"] ?? "") ?? 23,
                "endMin": Int(h["EndMin"] ?? "") ?? 59,
                "filterMode": h["FilterMode"] ?? "NotAllowed",
                "urls": urls
            ]
        }
    }

    private static func createIpFilterUdpBlock(_ zte: ZteClient, name: String, ip: String, existing: [[String: Any]]) throws {
        let used = Set(existing.compactMap { $0["filterIndex"] as? Int })
        var idx = 1
        while used.contains(idx) && idx < 20 { idx += 1 }
        let safe = String(name.replacingOccurrences(of: "[^a-zA-Z0-9_\\-]", with: "_", options: .regularExpression).prefix(30))
        try zte.loadView("filterCriteria")
        let resp = try zte.postData("firewall_ipfilter_lua.lua", [
            ("IF_ACTION", "Apply"), ("Enable", "1"), ("_InstID", "-1"), ("Name", safe),
            ("FilterTarget", "0"), ("FilterIndex", "\(idx)"), ("IPVersion", "4"),
            ("SourceIP", ip), ("SourceIPMask", "\(ip)/32"), ("DestIP", ""), ("DestIPMask", ""),
            ("Protocol", "17"), ("MinSrcPort", "-1"), ("MaxSrcPort", "-1"),
            ("MinDstPort", "1024"), ("MaxDstPort", "65535"),
            ("INCViewName", "DEV.IP.IF1"), ("OUTCViewName", "DEV.IP.IF2"), ("DSCP", "-1")
        ])
        let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
        if err != "SUCC" { throw ZteError.message("Filtro IP UDP falló: \(err)") }
    }

    private static func deleteIpFilterRule(_ zte: ZteClient, id: String) throws {
        try zte.loadView("filterCriteria")
        let resp = try zte.postData("firewall_ipfilter_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", id)])
        let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
        if err != "SUCC" { throw ZteError.message("No se pudo eliminar Filtro IP: \(err)") }
    }

    private static func saveGuestUrlRule(_ zte: ZteClient, id: String, name: String, mac: String, urls: [String]) throws {
        let parts = mac.split(separator: ":").map(String.init)
        guard parts.count == 6 else { return }
        try zte.loadView("parentCtrl")
        var fields: [(String, String)] = [
            ("IF_ACTION", "Apply"), ("Enable", "1"), ("_InstID", id.isEmpty ? "-1" : id),
            ("ChildId", mac), ("Week", "127"), ("Name", String(name.prefix(28))),
            ("sub_ChildId0", parts[0]), ("sub_ChildId1", parts[1]), ("sub_ChildId2", parts[2]),
            ("sub_ChildId3", parts[3]), ("sub_ChildId4", parts[4]), ("sub_ChildId5", parts[5]),
            ("StartHour", "0"), ("StartMin", "0"), ("EndHour", "23"), ("EndMin", "59"),
            ("FilterMode", "BlackList"), ("URLCnt", "\(urls.count)")
        ]
        for (i, u) in urls.enumerated() { fields.append(("URL\(i)", u)) }
        let resp = try zte.postData("firewall_parentctrl_lua.lua", fields)
        let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
        if err != "SUCC" { throw ZteError.message("Regla URL Invitados falló: \(err)") }
    }

    private func syncGuestPolicies(_ zte: ZteClient, clients: [[String: Any]], ipfRules: [[String: Any]],
                                   parentalRules: [[String: Any]], policy: [String: Any], guestWifiActive: Bool) throws -> [String: Any] {
        var applied: [String] = []
        var removed: [String] = []
        var curIpf = ipfRules
        var curPc = parentalRules
        var changed = false

        let active = ((policy["enabled"] as? Bool) ?? true) && guestWifiActive
        let blockUdp = (policy["blockUdpGames"] as? Bool) ?? true
        let blockUrls = (policy["blockHeavyUrls"] as? Bool) ?? true
        let heavyUrls = (policy["heavyUrls"] as? [String]) ?? []

        var guestClients: [[String: Any]] = []
        var mainMacs = Set<String>()
        var mainIps = Set<String>()
        var mainSfx = Set<String>()
        for c in clients {
            let isG = (c["isGuest"] as? Bool) ?? false
            let isMe = (c["isThisPc"] as? Bool) ?? false
            let mac = (c["mac"] as? String) ?? ""
            let ip = (c["ip"] as? String) ?? ""
            if isG && !isMe {
                guestClients.append(c)
            } else if !isG {
                mainMacs.insert(mac)
                if !ip.isEmpty { mainIps.insert(ip) }
                mainSfx.insert(Self.macSuffix4(mac))
            }
        }

        for r in curIpf {
            let rName = (r["name"] as? String) ?? ""
            guard rName.hasPrefix("GstAG_") else { continue }
            let sfx = String(rName.dropFirst(6))
            let srcIp = (r["sourceIp"] as? String) ?? ""
            if !active || !blockUdp || mainIps.contains(srcIp) || mainSfx.contains(sfx) {
                let rid = (r["id"] as? String) ?? ""
                try Self.deleteIpFilterRule(zte, id: rid)
                curIpf.removeAll { ($0["id"] as? String) == rid }
                removed.append(rName)
                changed = true
            }
        }

        for r in curPc {
            let rName = (r["name"] as? String) ?? ""
            guard rName.hasPrefix("GstURL_") else { continue }
            let rMac = (r["mac"] as? String) ?? ""
            if !active || !blockUrls || heavyUrls.isEmpty || mainMacs.contains(rMac) {
                let rid = (r["id"] as? String) ?? ""
                try zte.loadView("parentCtrl")
                _ = try zte.postData("firewall_parentctrl_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", rid)])
                curPc.removeAll { ($0["id"] as? String) == rid }
                removed.append(rName)
                changed = true
            }
        }

        if active {
            let desiredJoined = heavyUrls.sorted().joined(separator: "|")
            for c in guestClients {
                let mac = (c["mac"] as? String) ?? ""
                let ip = (c["ip"] as? String) ?? ""
                let host = (c["host"] as? String) ?? ""
                let sfx = Self.macSuffix4(mac)

                if blockUdp && Self.isValidIpv4(ip) {
                    let rName = "GstAG_\(sfx)"
                    let matching = curIpf.filter { ($0["name"] as? String) == rName }
                    let exactOk = matching.contains {
                        (($0["enable"] as? Bool) ?? false) && (($0["sourceIp"] as? String) == ip)
                            && (($0["filterTarget"] as? String) == "0") && (($0["protocol"] as? String) == "17")
                    }
                    if !exactOk {
                        for st in matching {
                            let sid = (st["id"] as? String) ?? ""
                            try Self.deleteIpFilterRule(zte, id: sid)
                            curIpf.removeAll { ($0["id"] as? String) == sid }
                            changed = true
                        }
                        if curIpf.count < 20 {
                            try Self.createIpFilterUdpBlock(zte, name: rName, ip: ip, existing: curIpf)
                            curIpf.append(["id": "pending", "name": rName, "enable": true, "sourceIp": ip, "filterTarget": "0", "protocol": "17", "filterIndex": curIpf.count + 1])
                            applied.append("\(host.isEmpty ? ip : host) (UDP Anti-Juegos)")
                            changed = true
                        }
                    }
                }

                if blockUrls && !heavyUrls.isEmpty {
                    let rName = "GstURL_\(sfx)"
                    let existing = curPc.first { ($0["mac"] as? String) == mac && (($0["name"] as? String) ?? "").hasPrefix("GstURL_") }
                    let existingJoined = ((existing?["urls"] as? [String]) ?? []).map { $0.lowercased() }.sorted().joined(separator: "|")
                    if existing == nil || !((existing?["enable"] as? Bool) ?? false) || existingJoined != desiredJoined {
                        try Self.saveGuestUrlRule(zte, id: (existing?["id"] as? String) ?? "-1", name: rName, mac: mac, urls: heavyUrls)
                        applied.append("\(host.isEmpty ? mac : host) (URLs pesadas)")
                        changed = true
                    }
                }
            }
        }
        return ["changed": changed, "applied": applied, "removed": removed]
    }

    // ---- Public API Dispatcher ----
    func handleApi(method: String, path: String, body: [String: Any]?) throws -> [String: Any] {
        let b = body ?? [:]

        if method == "GET" && path == "/api/init" {
            let (net, p) = activeProfile(force: true)
            stateLock.lock(); let macs = Array(protectedMacs); stateLock.unlock()
            return [
                "hasSavedPassword": !p.password.isEmpty,
                "currentSsid": net.label,
                "savedNetworks": savedNetworkLabels(),
                "localMacs": macs,
                "aliases": loadAliases(),
                "routerHost": p.host,
                "routerUser": p.user,
                "routerProtocol": p.protocolPref,
                "detectedGateway": net.gw
            ]
        }

        if method == "POST" && path == "/api/password" {
            let net = detectNetwork(force: true)
            let host = (b["host"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? net.gw
            let user = (b["user"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ZteClient.defaultUser
            let pwd = (b["password"] as? String) ?? ""
            let proto = (b["protocol"] as? String) ?? "auto"
            let remember = (b["remember"] as? Bool) ?? true
            let clearSaved = (b["clearSaved"] as? Bool) ?? false
            let prof = RouterProfile(host: host.isEmpty ? net.gw : host, user: user.isEmpty ? ZteClient.defaultUser : user, password: pwd, protocolPref: proto)
            stateLock.lock()
            if !pwd.isEmpty { sessionProfiles[net.key] = prof } else { sessionProfiles.removeValue(forKey: net.key) }
            if remember && !pwd.isEmpty {
                vault[net.key] = prof
                let certFp = ZteClient.probeRouterCertId(host: prof.host)
                if !certFp.isEmpty { vault["cert:\(certFp)"] = prof }
                store.saveVault(vault)
            } else if clearSaved {
                vault.removeValue(forKey: net.key)
                store.saveVault(vault)
            }
            stateLock.unlock()
            return [
                "ok": true, "ssid": net.label, "routerHost": prof.host, "routerUser": prof.user,
                "hasSavedPassword": !pwd.isEmpty, "savedNetworks": savedNetworkLabels()
            ]
        }

        if method == "GET" && path == "/api/snapshot" {
            return try getSnapshot()
        }
        if method == "GET" && path == "/api/health" {
            return try getHealth()
        }
        if method == "POST" && path == "/api/block" {
            return try blockMac(mac: (b["mac"] as? String) ?? "", label: (b["label"] as? String) ?? "",
                                durationMinutes: (b["durationMinutes"] as? Int) ?? 0)
        }
        if method == "POST" && path == "/api/unblock" {
            return try unblockMac(mac: (b["mac"] as? String) ?? "", unblockAll: false)
        }
        if method == "POST" && path == "/api/unblock-all" {
            return try unblockMac(mac: "", unblockAll: true)
        }
        if method == "POST" && path == "/api/antigame" {
            return try toggleAntiGameIp(ip: (b["ip"] as? String) ?? "", mac: (b["mac"] as? String) ?? "",
                                        label: (b["label"] as? String) ?? "", enable: (b["enable"] as? Bool) ?? true)
        }
        if method == "POST" && path == "/api/ipfilter/delete" {
            let id = (b["id"] as? String) ?? ""
            return try withRouter(try requireProfile(force: false)) { zte in
                try Self.deleteIpFilterRule(zte, id: id)
                return ["ok": true]
            }
        }
        if method == "POST" && path == "/api/parental/save" {
            return try saveParentalRule(b)
        }
        if method == "POST" && path == "/api/parental/delete" {
            let id = (b["id"] as? String) ?? ""
            return try withRouter(try requireProfile(force: false)) { zte in
                try zte.loadView("parentCtrl")
                let resp = try zte.postData("firewall_parentctrl_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", id)])
                if ZteClient.parseXmlTag(resp, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("No se pudo eliminar regla.") }
                return ["ok": true]
            }
        }
        if method == "POST" && path == "/api/parental/toggle" {
            let id = (b["id"] as? String) ?? ""
            let en = (b["enable"] as? Bool) ?? true
            return try withRouter(try requireProfile(force: false)) { zte in
                try zte.loadView("parentCtrl")
                let resp = try zte.postData("firewall_parentctrl_lua.lua", [("IF_ACTION", "Apply"), ("Enable", en ? "1" : "0"), ("_InstID", id)])
                if ZteClient.parseXmlTag(resp, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("No se pudo cambiar estado.") }
                return ["ok": true]
            }
        }
        if method == "POST" && path == "/api/wifi/radio" {
            return try updateRadio(b)
        }
        if method == "POST" && path == "/api/wifi/guest" {
            return try toggleGuestWifi(enable: (b["enable"] as? Bool) ?? true)
        }
        if method == "POST" && path == "/api/wifi/guest-config" {
            return try saveGuestConfig(b)
        }
        if method == "POST" && path == "/api/wifi/guest-policy" {
            let pol = saveGuestPolicyLocal(b)
            let (_, p) = activeProfile(force: false)
            let snap = p.password.isEmpty ? nil : (try? getSnapshot())
            let en = (pol["enabled"] as? Bool) ?? true
            let udp = (pol["blockUdpGames"] as? Bool) ?? true
            let bu = (pol["blockHeavyUrls"] as? Bool) ?? true
            let urls = (pol["heavyUrls"] as? [String]) ?? []
            return [
                "ok": true,
                "guestPolicy": pol,
                "guestAutoSync": snap?["guestAutoSync"] ?? ["changed": false],
                "summary": en
                    ? "Modo Invitados guardado (UDP Juegos: \(udp ? "ON" : "OFF"), URLs pesadas: \(bu ? urls.count : 0))"
                    : "Modo Invitados desactivado y reglas limpiadas."
            ]
        }
        if method == "GET" && path == "/api/wifi/wpa-hint" {
            return ["password": activeProfile(force: false).profile.password]
        }
        if method == "POST" && path == "/api/reboot" {
            return try withRouter(try requireProfile(force: false)) { zte in
                try zte.loadView("rebootAndReset")
                let resp = try zte.postData("devmgr_restartmgr_lua.lua", [("IF_ACTION", "Restart")])
                let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
                if !err.isEmpty && err != "SUCC" { throw ZteError.message("Error al reiniciar: \(err)") }
                return ["ok": true, "summary": "Orden de reinicio enviada al router."]
            }
        }
        if method == "POST" && path == "/api/alias" {
            let mac = ((b["mac"] as? String) ?? "").trimmingCharacters(in: .whitespaces).uppercased()
            let alias = ((b["alias"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            var map = loadAliases()
            if alias.isEmpty { map.removeValue(forKey: mac) } else { map[mac] = alias }
            saveAliases(map)
            return ["ok": true, "aliases": map]
        }
        if method == "POST" && path == "/api/trust" {
            var cur = Set(loadTrusted() ?? [])
            if let list = b["trustList"] as? [String] {
                for m in list { cur.insert(m.uppercased()) }
            } else if let m = b["mac"] as? String {
                if (b["trusted"] as? Bool) ?? true { cur.insert(m.uppercased()) } else { cur.remove(m.uppercased()) }
            }
            return ["ok": true, "trusted": saveTrusted(Array(cur))]
        }
        throw ZteError.message("Ruta no encontrada: \(path)")
    }

    // ---- Core Router Operations ----
    private func getSnapshot() throws -> [String: Any] {
        let prof = try requireProfile(force: true)
        let localIps = store.getLocalIpv4Addresses()

        return try withRouter(prof) { zte in
            let nowSec = Date().timeIntervalSince1970
            let nowMs = Int64(nowSec * 1000)

            try zte.loadView("wlanBasic")
            var radios: [[String: Any]] = ZteClient.parseXmlInstances(try zte.getData("wlan_wlanbasicadconf_lua.lua"), "OBJ_WLANSETTING_ID").map { h in
                [
                    "id": h["_InstID"] ?? "", "band": h["Band"] ?? "", "txPower": h["TxPower"] ?? "",
                    "channel": h["Channel"] ?? "", "autoChannel": h["AutoChannelEnabled"] == "1",
                    "bandwidth": h["BandWidth"] ?? "", "standard": h["Standard"] ?? "", "country": h["CountryCode"] ?? ""
                ]
            }
            var ssids: [String: [String: Any]] = [:]
            let wanted = Set(["DEV.WIFI.AP1", "DEV.WIFI.AP2", "DEV.WIFI.AP5", "DEV.WIFI.AP6"])
            for h in ZteClient.parseXmlInstances(try zte.getData("wlan_wlansssidconf_lua.lua"), "OBJ_WLANAP_ID") {
                if let id = h["_InstID"], wanted.contains(id) {
                    ssids[id] = [
                        "id": id, "alias": h["Alias"] ?? "", "essid": h["ESSID"] ?? "",
                        "enable": h["Enable"] == "1", "vapIsolation": h["VapIsolationEnable"] == "1",
                        "hide": h["ESSIDHideEnable"] == "1", "maxUsers": Int(h["MaxUserNum"] ?? "") ?? 32
                    ]
                }
            }

            try zte.loadView("localNetStatus")
            var drvMap: [String: (String, String)] = [:]
            for h in ZteClient.parseXmlInstances(try zte.getData("wlan_wlanstatus_lua.lua"), "OBJ_WLANCONFIGDRV_ID") {
                if h["_InstID"] == "DEV.WIFI.AP1" || h["_InstID"] == "DEV.WIFI.AP5", let wn = h["WLANViewName"] {
                    drvMap[wn] = (h["ChannelInUsed"] ?? "", h["BandWidthInUsed"] ?? "")
                }
            }
            for i in 0..<radios.count {
                if let id = radios[i]["id"] as? String, let info = drvMap[id] {
                    radios[i]["channelInUsed"] = info.0
                    radios[i]["bwInUsed"] = info.1
                }
            }

            let bandMap = [
                "DEV.WIFI.AP1": "2.4 GHz", "DEV.WIFI.AP2": "2.4 GHz (Inv)", "DEV.WIFI.AP3": "2.4 GHz (3)", "DEV.WIFI.AP4": "2.4 GHz (4)",
                "DEV.WIFI.AP5": "5 GHz", "DEV.WIFI.AP6": "5 GHz (Inv)", "DEV.WIFI.AP7": "5 GHz (3)", "DEV.WIFI.AP8": "5 GHz (4)"
            ]
            var clients: [[String: Any]] = []
            for h in ZteClient.parseXmlInstances(try zte.getData("wlan_client_stat_lua.lua"), "OBJ_WLAN_AD_ID") {
                guard let rawMac = h["MACAddress"], !rawMac.isEmpty else { continue }
                let mac = rawMac.uppercased()
                let ip = h["IPAddress"] ?? ""
                let isMe = !ip.isEmpty && localIps.contains(ip)
                if isMe { stateLock.lock(); protectedMacs.insert(mac); stateLock.unlock() }

                let txB = Int64(h["TXBytes"] ?? "") ?? 0
                let rxB = Int64(h["RXBytes"] ?? "") ?? 0
                var downBps: Int64 = 0, upBps: Int64 = 0
                stateLock.lock()
                if let prev = trafficPrev[mac], nowSec > prev.ts {
                    let dt = nowSec - prev.ts
                    if dt > 0.5 && dt < 300 {
                        if txB >= prev.tx { downBps = Int64(Double((txB - prev.tx) * 8) / dt) }
                        if rxB >= prev.rx { upBps = Int64(Double((rxB - prev.rx) * 8) / dt) }
                    }
                }
                trafficPrev[mac] = (txB, rxB, nowSec)
                stateLock.unlock()

                let ap = h["AliasName"] ?? ""
                let since = (h["ConnectTime"] ?? "").replacingOccurrences(of: "^\\d{4}/\\d{2}/\\d{2}\\s+\\w+\\s+", with: "", options: .regularExpression)
                clients.append([
                    "host": h["HostName"] ?? "", "ip": ip, "mac": mac, "apId": ap,
                    "isGuest": ap == "DEV.WIFI.AP2" || ap == "DEV.WIFI.AP6",
                    "band": bandMap[ap] ?? ap, "mode": h["CurrentMode"] ?? "", "bw": h["BAND"] ?? "",
                    "rssi": Int(h["RSSI"] ?? "") ?? -99, "noise": Int(h["NOISE"] ?? "") ?? -99, "snr": Int(h["SNR"] ?? "") ?? 0,
                    "txMbps": Int(round(Double(Int(h["TxRate"] ?? "") ?? 0) / 1000.0)),
                    "rxMbps": Int(round(Double(Int(h["RxRate"] ?? "") ?? 0) / 1000.0)),
                    "downBytes": txB, "upBytes": rxB, "downBps": downBps, "upBps": upBps,
                    "since": since, "isThisPc": isMe
                ])
            }

            try zte.loadView("filterCriteria")
            var fwEnabled = false, fwTarget = "Discard"
            for h in ZteClient.parseXmlInstances(try zte.getData("firewall_filterglobal_lua.lua"), "OBJ_FWBASE_ID") {
                fwEnabled = h["MacFilterEnable"] == "1"
                fwTarget = h["MacFilterTarget"] ?? "Discard"
            }
            let fwRules: [[String: Any]] = ZteClient.parseXmlInstances(try zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID").compactMap { h in
                guard let sm = h["SrcMacAddr"], !sm.isEmpty else { return nil }
                return ["id": h["_InstID"] ?? "", "name": h["Name"] ?? "", "mac": sm.uppercased()]
            }
            var ipfRules = Self.parseIpFilterRules(try zte.getData("firewall_ipfilter_lua.lua"))

            try zte.loadView("parentCtrl")
            var parentalRules = Self.parseParentalRules(try zte.getData("firewall_parentctrl_lua.lua"))

            let guestPolicy = loadGuestPolicy()
            let guestActive = ((ssids["DEV.WIFI.AP2"]?["enable"] as? Bool) ?? false) || ((ssids["DEV.WIFI.AP6"]?["enable"] as? Bool) ?? false)
            var guestAutoSync: [String: Any] = ["changed": false, "applied": [], "removed": []]
            if let syncRes = try? syncGuestPolicies(zte, clients: clients, ipfRules: ipfRules, parentalRules: parentalRules, policy: guestPolicy, guestWifiActive: guestActive) {
                guestAutoSync = syncRes
                if (syncRes["changed"] as? Bool) ?? false {
                    try zte.loadView("filterCriteria")
                    ipfRules = Self.parseIpFilterRules(try zte.getData("firewall_ipfilter_lua.lua"))
                    try zte.loadView("parentCtrl")
                    parentalRules = Self.parseParentalRules(try zte.getData("firewall_parentctrl_lua.lua"))
                }
            }

            let pcFull = parentalRules.filter {
                (($0["enable"] as? Bool) ?? false) && (($0["filterMode"] as? String) == "NotAllowed")
                    && (($0["week"] as? Int) == 127) && (($0["startHour"] as? Int) == 0) && (($0["endHour"] as? Int) == 23)
            }

            var trusted = loadTrusted()
            if trusted == nil {
                stateLock.lock(); var initList = Array(protectedMacs); stateLock.unlock()
                for c in clients { if let m = c["mac"] as? String { initList.append(m) } }
                trusted = saveTrusted(initList)
            }

            var timersOut: [String: Int64] = [:]
            stateLock.lock()
            for (m, entry) in activeTimers {
                if entry.expiresAt > nowMs { timersOut[m] = entry.expiresAt }
                else { activeTimers.removeValue(forKey: m) }
            }
            let protArr = Array(protectedMacs)
            stateLock.unlock()

            let primarySsid = (ssids["DEV.WIFI.AP1"]?["essid"] as? String) ?? "Router ZTE"
            return [
                "radios": radios, "ssids": ssids, "clients": clients,
                "fwEnabled": fwEnabled, "fwTarget": fwTarget, "fwRules": fwRules,
                "ipfRules": ipfRules, "pcRules": pcFull, "parentalRules": parentalRules,
                "guestPolicy": guestPolicy, "guestAutoSync": guestAutoSync,
                "timers": timersOut, "aliases": loadAliases(), "trusted": trusted ?? [],
                "localMacs": protArr, "currentSsid": primarySsid,
                "routerHost": zte.host, "routerUser": zte.user,
                "savedNetworks": savedNetworkLabels(), "timestamp": nowTimeStr()
            ]
        }
    }

    private func blockMac(mac: String, label: String, durationMinutes: Int) throws -> [String: Any] {
        let macUpper = mac.trimmingCharacters(in: .whitespaces).uppercased()
        guard macUpper.range(of: "^([0-9A-F]{2}:){5}[0-9A-F]{2}$", options: .regularExpression) != nil else {
            throw ZteError.message("MAC inválida: \(macUpper)")
        }
        stateLock.lock(); let isProt = protectedMacs.contains(macUpper); stateLock.unlock()
        if isProt { throw ZteError.message("Protección anti-autobloqueo: no puedes bloquear este mismo iPhone.") }

        let prof = try requireProfile(force: false)
        let parts = macUpper.split(separator: ":").map(String.init)
        let safeRaw = label.replacingOccurrences(of: "[^a-zA-Z0-9_]", with: "_", options: .regularExpression)
        let safe = String((safeRaw.isEmpty ? "Dev" : safeRaw).prefix(18))
        let ruleName = "Blk_\(safe)_\(parts[4])\(parts[5])"

        var res: [String: Any] = try withRouter(prof) { zte in
            var steps: [String] = []
            try zte.loadView("parentCtrl")
            let pcExists = Self.parseParentalRules(try zte.getData("firewall_parentctrl_lua.lua")).contains {
                ($0["mac"] as? String) == macUpper && (($0["enable"] as? Bool) ?? false)
                    && ($0["filterMode"] as? String) == "NotAllowed" && ($0["week"] as? Int) == 127
                    && ($0["startHour"] as? Int) == 0 && ($0["endHour"] as? Int) == 23
            }
            if !pcExists {
                try zte.loadView("parentCtrl")
                let rPc = try zte.postData("firewall_parentctrl_lua.lua", [
                    ("IF_ACTION", "Apply"), ("Enable", "1"), ("_InstID", "-1"), ("ChildId", macUpper),
                    ("Week", "127"), ("Name", ruleName),
                    ("sub_ChildId0", parts[0]), ("sub_ChildId1", parts[1]), ("sub_ChildId2", parts[2]),
                    ("sub_ChildId3", parts[3]), ("sub_ChildId4", parts[4]), ("sub_ChildId5", parts[5]),
                    ("StartHour", "0"), ("StartMin", "0"), ("EndHour", "23"), ("EndMin", "59"),
                    ("FilterMode", "NotAllowed"), ("URLCnt", "0")
                ])
                let err = ZteClient.parseXmlTag(rPc, "IF_ERRORSTR")
                if err != "SUCC" { throw ZteError.message("Control Parental falló: \(err)") }
                steps.append("Control Parental (IPv4+IPv6) OK")
            } else { steps.append("Control Parental ya activo") }

            try zte.loadView("filterCriteria")
            let fwExists = ZteClient.parseXmlInstances(try zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID")
                .contains { ($0["SrcMacAddr"] ?? "").uppercased() == macUpper }
            if !fwExists {
                try zte.loadView("filterCriteria")
                let rFw = try zte.postData("firewall_macfilterv3_lua.lua", [
                    ("IF_ACTION", "Apply"), ("_InstID", "-1"), ("SrcMacAddr", macUpper), ("Protocol", "ALL"),
                    ("Name", ruleName), ("Type", "Route"),
                    ("sub_SrcMacAddr0", parts[0]), ("sub_SrcMacAddr1", parts[1]), ("sub_SrcMacAddr2", parts[2]),
                    ("sub_SrcMacAddr3", parts[3]), ("sub_SrcMacAddr4", parts[4]), ("sub_SrcMacAddr5", parts[5])
                ])
                let err = ZteClient.parseXmlTag(rFw, "IF_ERRORSTR")
                if err != "SUCC" { throw ZteError.message("Firewall MAC falló: \(err)") }
                steps.append("Regla FW MAC OK")
            } else { steps.append("Regla FW MAC ya activa") }

            try zte.loadView("filterCriteria")
            let rGlob = try zte.postData("firewall_filterglobal_lua.lua", [
                ("IF_ACTION", "Apply"), ("_InstID", "IGD"),
                ("MacFilterEnable", "1"), ("MacFilterTarget", "Discard"),
                ("UrlFilterEnable", "0"), ("UrlFilterTarget", "0")
            ])
            if ZteClient.parseXmlTag(rGlob, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("No se pudo activar Lista Negra FW.") }
            steps.append("Lista Negra ON")
            return ["ok": true, "mac": macUpper, "summary": steps.joined(separator: " · ")]
        }

        stateLock.lock()
        activeTimers[macUpper]?.work.cancel()
        activeTimers.removeValue(forKey: macUpper)
        if durationMinutes > 0 {
            let exp = Int64((Date().timeIntervalSince1970 + Double(durationMinutes * 60)) * 1000)
            let work = DispatchWorkItem { [weak self] in
                guard let self = self else { return }
                self.stateLock.lock(); self.activeTimers.removeValue(forKey: macUpper); self.stateLock.unlock()
                _ = try? self.unblockMacWithProfile(prof, mac: macUpper, unblockAll: false)
            }
            activeTimers[macUpper] = (exp, work)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(durationMinutes * 60), execute: work)
            res["expiresAt"] = exp
            res["summary"] = "\((res["summary"] as? String) ?? "") · Auto-desbloqueo en \(durationMinutes) min"
        }
        stateLock.unlock()
        return res
    }

    private func unblockMac(mac: String, unblockAll: Bool) throws -> [String: Any] {
        try unblockMacWithProfile(try requireProfile(force: false), mac: mac, unblockAll: unblockAll)
    }

    private func unblockMacWithProfile(_ prof: RouterProfile, mac: String, unblockAll: Bool) throws -> [String: Any] {
        let macUpper = mac.trimmingCharacters(in: .whitespaces).uppercased()
        stateLock.lock()
        if unblockAll {
            for (_, v) in activeTimers { v.work.cancel() }
            activeTimers.removeAll()
        } else if !macUpper.isEmpty {
            activeTimers[macUpper]?.work.cancel()
            activeTimers.removeValue(forKey: macUpper)
        }
        stateLock.unlock()

        return try withRouter(prof) { zte in
            var rmPc = 0, rmFw = 0, rmAcl = 0, rmIpf = 0
            try zte.loadView("parentCtrl")
            for r in Self.parseParentalRules(try zte.getData("firewall_parentctrl_lua.lua")) {
                let isInst = (filterModeOf(r) == "NotAllowed") && (r["week"] as? Int) == 127 && (r["startHour"] as? Int) == 0 && (r["endHour"] as? Int) == 23
                if unblockAll || ((r["mac"] as? String) == macUpper && isInst) {
                    try zte.loadView("parentCtrl")
                    _ = try zte.postData("firewall_parentctrl_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", (r["id"] as? String) ?? "")])
                    rmPc += 1
                }
            }
            try zte.loadView("filterCriteria")
            var fwLeft = 0
            for h in ZteClient.parseXmlInstances(try zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID") {
                if unblockAll || (h["SrcMacAddr"] ?? "").uppercased() == macUpper {
                    try zte.loadView("filterCriteria")
                    _ = try zte.postData("firewall_macfilterv3_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", h["_InstID"] ?? "")])
                    rmFw += 1
                } else { fwLeft += 1 }
            }
            if fwLeft == 0 || unblockAll {
                try zte.loadView("filterCriteria")
                _ = try zte.postData("firewall_filterglobal_lua.lua", [
                    ("IF_ACTION", "Apply"), ("_InstID", "IGD"), ("MacFilterEnable", "0"),
                    ("MacFilterTarget", "Discard"), ("UrlFilterEnable", "0"), ("UrlFilterTarget", "0")
                ])
            }
            try zte.loadView("wlanAdvanced")
            var aclLeft = 0
            for h in ZteClient.parseXmlInstances(try zte.getData("wlan_macfilterrule_lua.lua"), "OBJ_ACLCFG_ID") {
                if unblockAll || (h["MACAddress"] ?? "").uppercased() == macUpper {
                    try zte.loadView("wlanAdvanced")
                    _ = try zte.postData("wlan_macfilterrule_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", h["_InstID"] ?? "")])
                    rmAcl += 1
                } else { aclLeft += 1 }
            }
            if (rmAcl > 0 || unblockAll) && aclLeft == 0 {
                try zte.loadView("wlanAdvanced")
                _ = try zte.postData("wlan_macfilteraclpolicy_lua.lua", [
                    ("IF_ACTION", "Apply"), ("_InstNum", "8"),
                    ("_InstID_0", "DEV.WIFI.AP1"), ("ACLPolicy_0", "Disabled"), ("_InstID_1", "DEV.WIFI.AP2"), ("ACLPolicy_1", "Disabled"),
                    ("_InstID_2", "DEV.WIFI.AP3"), ("ACLPolicy_2", "Disabled"), ("_InstID_3", "DEV.WIFI.AP4"), ("ACLPolicy_3", "Disabled"),
                    ("_InstID_4", "DEV.WIFI.AP5"), ("ACLPolicy_4", "Disabled"), ("_InstID_5", "DEV.WIFI.AP6"), ("ACLPolicy_5", "Disabled"),
                    ("_InstID_6", "DEV.WIFI.AP7"), ("ACLPolicy_6", "Disabled"), ("_InstID_7", "DEV.WIFI.AP8"), ("ACLPolicy_7", "Disabled")
                ])
            }
            if unblockAll {
                try zte.loadView("filterCriteria")
                for r in Self.parseIpFilterRules(try zte.getData("firewall_ipfilter_lua.lua")) {
                    try Self.deleteIpFilterRule(zte, id: (r["id"] as? String) ?? "")
                    rmIpf += 1
                }
            }
            return ["ok": true, "summary": "Reglas eliminadas (Parental: \(rmPc), FW MAC: \(rmFw), IP UDP: \(rmIpf), ACL: \(rmAcl))"]
        }
    }

    private func filterModeOf(_ r: [String: Any]) -> String { (r["filterMode"] as? String) ?? "" }

    private func toggleAntiGameIp(ip: String, mac: String, label: String, enable: Bool) throws -> [String: Any] {
        let macUpper = mac.trimmingCharacters(in: .whitespaces).uppercased()
        let ipTrim = ip.trimmingCharacters(in: .whitespaces)
        stateLock.lock(); let isProt = protectedMacs.contains(macUpper); stateLock.unlock()
        if isProt { throw ZteError.message("Protección anti-autobloqueo: no puedes activar Anti-Juegos en este iPhone.") }
        guard Self.isValidIpv4(ipTrim) else { throw ZteError.message("IP IPv4 inválida: \(ipTrim)") }
        let sfx = Self.macSuffix4(macUpper.isEmpty ? ipTrim : macUpper)
        let safeRaw = label.replacingOccurrences(of: "[^a-zA-Z0-9_]", with: "_", options: .regularExpression)
        let ruleName = "AG_\(String((safeRaw.isEmpty ? "Dev" : safeRaw).prefix(16)))_\(sfx)"

        return try withRouter(try requireProfile(force: false)) { zte in
            try zte.loadView("filterCriteria")
            let cur = Self.parseIpFilterRules(try zte.getData("firewall_ipfilter_lua.lua"))
            let matching = cur.filter { r in
                let rn = (r["name"] as? String) ?? ""
                return (r["sourceIp"] as? String) == ipTrim || (sfx != "0000" && rn.hasSuffix("_\(sfx)") && (rn.hasPrefix("AG_") || rn.hasPrefix("GstAG_")))
            }
            if enable {
                let already = matching.contains {
                    (($0["enable"] as? Bool) ?? false) && ($0["sourceIp"] as? String) == ipTrim && ($0["protocol"] as? String) == "17" && ($0["filterTarget"] as? String) == "0"
                }
                if !already {
                    for st in matching { try Self.deleteIpFilterRule(zte, id: (st["id"] as? String) ?? "") }
                    try Self.createIpFilterUdpBlock(zte, name: ruleName, ip: ipTrim, existing: cur)
                }
                return ["ok": true, "enable": true, "summary": "Anti-Juegos UDP 1024–65535 activado para \(label.isEmpty ? ipTrim : label)"]
            } else {
                for r in matching { try Self.deleteIpFilterRule(zte, id: (r["id"] as? String) ?? "") }
                return ["ok": true, "enable": false, "summary": "Anti-Juegos desactivado (\(matching.count) regla(s) eliminada(s))"]
            }
        }
    }

    private func saveParentalRule(_ cfg: [String: Any]) throws -> [String: Any] {
        let macUpper = ((cfg["mac"] as? String) ?? "").trimmingCharacters(in: .whitespaces).uppercased()
        guard macUpper.range(of: "^([0-9A-F]{2}:){5}[0-9A-F]{2}$", options: .regularExpression) != nil else {
            throw ZteError.message("MAC inválida: \(macUpper)")
        }
        let filterMode = (cfg["filterMode"] as? String) == "BlackList" ? "BlackList" : "NotAllowed"
        stateLock.lock(); let isProt = protectedMacs.contains(macUpper); stateLock.unlock()
        if isProt && filterMode == "NotAllowed" { throw ZteError.message("Protección anti-autobloqueo: no puedes cortar este iPhone.") }
        let parts = macUpper.split(separator: ":").map(String.init)
        let rawName = ((cfg["name"] as? String) ?? "Regla").replacingOccurrences(of: "[^a-zA-Z0-9_\\- ]", with: "", options: .regularExpression).trimmingCharacters(in: .whitespaces)
        let name = String((rawName.isEmpty ? "Regla" : rawName).prefix(28))
        let week = max(1, min(127, (cfg["week"] as? Int) ?? 127))
        let sh = max(0, min(23, (cfg["startHour"] as? Int) ?? 0))
        let sm = max(0, min(59, (cfg["startMin"] as? Int) ?? 0))
        let eh = max(0, min(23, (cfg["endHour"] as? Int) ?? 23))
        let em = max(0, min(59, (cfg["endMin"] as? Int) ?? 59))
        let urls = filterMode == "BlackList" ? Array(((cfg["urls"] as? [Any]) ?? []).map { String(describing: $0).trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.prefix(20)) : []
        if filterMode == "BlackList" && urls.isEmpty { throw ZteError.message("Agrega al menos un sitio/URL para bloquear.") }

        return try withRouter(try requireProfile(force: false)) { zte in
            try zte.loadView("parentCtrl")
            var fields: [(String, String)] = [
                ("IF_ACTION", "Apply"), ("Enable", ((cfg["enable"] as? Bool) ?? true) ? "1" : "0"),
                ("_InstID", (cfg["id"] as? String) ?? "-1"), ("ChildId", macUpper), ("Week", "\(week)"), ("Name", name),
                ("sub_ChildId0", parts[0]), ("sub_ChildId1", parts[1]), ("sub_ChildId2", parts[2]),
                ("sub_ChildId3", parts[3]), ("sub_ChildId4", parts[4]), ("sub_ChildId5", parts[5]),
                ("StartHour", "\(sh)"), ("StartMin", "\(sm)"), ("EndHour", "\(eh)"), ("EndMin", "\(em)"),
                ("FilterMode", filterMode), ("URLCnt", "\(urls.count)")
            ]
            for (i, u) in urls.enumerated() { fields.append(("URL\(i)", u)) }
            let resp = try zte.postData("firewall_parentctrl_lua.lua", fields)
            let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
            if err != "SUCC" { throw ZteError.message("No se pudo guardar regla: \(err)") }
            return ["ok": true, "summary": "Regla '\(name)' guardada (\(filterMode))"]
        }
    }

    private func updateRadio(_ cfg: [String: Any]) throws -> [String: Any] {
        let id = (cfg["id"] as? String) ?? ""
        guard id == "DEV.WIFI.RD1" || id == "DEV.WIFI.RD2" else { throw ZteError.message("Radio inválido.") }
        let txPower = (cfg["txPower"] as? String) ?? ""
        guard ["Maximum", "High", "Medium", "Low"].contains(txPower) else { throw ZteError.message("Potencia inválida.") }
        let channel = (cfg["channel"] as? String) ?? "Auto"
        let bw = (cfg["bandwidth"] as? String) ?? ""
        return try withRouter(try requireProfile(force: false)) { zte in
            try zte.loadView("wlanBasic")
            guard let cur = ZteClient.parseXmlInstances(try zte.getData("wlan_wlanbasicadconf_lua.lua"), "OBJ_WLANSETTING_ID").first(where: { $0["_InstID"] == id }) else {
                throw ZteError.message("No se encontró \(id)")
            }
            let isAuto = channel == "Auto"
            try zte.loadView("wlanBasic")
            let resp = try zte.postData("wlan_wlanbasicadconf_lua.lua", [
                ("IF_ACTION", "Apply"), ("_InstID", id),
                ("BasicDataRates", cur["BasicDataRates"] ?? ""), ("OpDataRates", cur["OpDataRates"] ?? ""),
                ("11nMode", cur["11nMode"] ?? ""), ("GreenField", cur["GreenField"] ?? ""),
                ("AutoChannelEnabled", isAuto ? "1" : "0"), ("Band", cur["Band"] ?? ""),
                ("Channel", isAuto ? "NULL" : channel), ("SideBand", cur["SideBand"] ?? "AboveControlChannel"),
                ("Standard", cur["Standard"] ?? ""), ("BandWidth", bw.isEmpty ? (cur["BandWidth"] ?? "") : bw),
                ("AutoChRange", ""), ("MUMIMOEnable", cur["MUMIMOEnable"] ?? "1"),
                ("SSIDIsolationEnable", cur["SSIDIsolationEnable"] ?? "0"), ("SGIEnabled", cur["SGIEnabled"] ?? "0"),
                ("BeaconInterval", cur["BeaconInterval"] ?? "100"), ("TxPower", txPower),
                ("PreambleType", cur["PreambleType"] ?? "0")
            ])
            if ZteClient.parseXmlTag(resp, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("Error guardando radio.") }
            return ["ok": true, "summary": "\(cur["Band"] ?? id) actualizado (Potencia: \(txPower), Canal: \(channel))"]
        }
    }

    private func toggleGuestWifi(enable: Bool) throws -> [String: Any] {
        let val = enable ? "1" : "0"
        return try withRouter(try requireProfile(force: false)) { zte in
            try zte.loadView("wlanBasic")
            let r24 = try zte.postData("wlan_wlansssidconf_lua.lua", [("IF_ACTION", "Apply"), ("Enable", val), ("_InstID", "DEV.WIFI.AP2")])
            if ZteClient.parseXmlTag(r24, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("Error cambiando Invitados 2.4 GHz") }
            try zte.loadView("wlanBasic")
            let r5 = try zte.postData("wlan_wlansssidconf_lua.lua", [("IF_ACTION", "Apply"), ("Enable", val), ("_InstID", "DEV.WIFI.AP6")])
            if ZteClient.parseXmlTag(r5, "IF_ERRORSTR") != "SUCC" { throw ZteError.message("Error cambiando Invitados 5 GHz") }
            if !enable {
                try zte.loadView("filterCriteria")
                for r in Self.parseIpFilterRules(try zte.getData("firewall_ipfilter_lua.lua")) where ((r["name"] as? String) ?? "").hasPrefix("GstAG_") {
                    try Self.deleteIpFilterRule(zte, id: (r["id"] as? String) ?? "")
                }
                try zte.loadView("parentCtrl")
                for r in Self.parseParentalRules(try zte.getData("firewall_parentctrl_lua.lua")) where ((r["name"] as? String) ?? "").hasPrefix("GstURL_") {
                    try zte.loadView("parentCtrl")
                    _ = try zte.postData("firewall_parentctrl_lua.lua", [("IF_ACTION", "Delete"), ("_InstID", (r["id"] as? String) ?? "")])
                }
            }
            return ["ok": true, "enable": enable]
        }
    }

    private func saveGuestConfig(_ cfg: [String: Any]) throws -> [String: Any] {
        let essid = ((cfg["essid"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
        let passphrase = (cfg["passphrase"] as? String) ?? ""
        guard !essid.isEmpty && essid.count <= 32 else { throw ZteError.message("El SSID debe tener entre 1 y 32 caracteres.") }
        if !passphrase.isEmpty && (passphrase.count < 8 || passphrase.count > 63) {
            throw ZteError.message("La contraseña WPA2 debe tener entre 8 y 63 caracteres.")
        }
        let enVal = ((cfg["enable"] as? Bool) ?? true) ? "1" : "0"
        let vapIso = ((cfg["vapIsolation"] as? Bool) ?? true) ? "1" : "0"
        return try withRouter(try requireProfile(force: false)) { zte in
            for t in [("DEV.WIFI.AP2", "DEV.WIFI.AP2.PSK1", true), ("DEV.WIFI.AP6", "DEV.WIFI.AP6.PSK1", false)] {
                try zte.loadView("wlanBasic")
                var fields: [(String, String)] = [
                    ("IF_ACTION", "Apply"), ("Enable", enVal), ("_InstID", t.0),
                    ("_WEPCONIG", "N"), ("_PSKCONIG", passphrase.isEmpty ? "N" : "Y"),
                    ("BeaconType", "11i"), ("WEPAuthMode", "None"),
                    ("WPAAuthMode", "PSKAuthentication"), ("11iAuthMode", "PSKAuthentication"),
                    ("WPAEncryptType", "TKIPandAESEncryption"), ("11iEncryptType", "AESEncryption"),
                    ("_InstID_PSK", t.1), ("ESSID", essid), ("ESSIDHideEnable", "0"),
                    ("EncryptionType", "WPA2-PSK-AES"), ("VapIsolationEnable", vapIso), ("MaxUserNum", "32")
                ]
                if t.2 { fields.append(("SSIDSync", "1")) }
                if !passphrase.isEmpty {
                    let k = ZteClient.randomDigits(16)
                    let iv = ZteClient.randomDigits(16)
                    fields.append(("KeyPassphrase", try ZteClient.encodeParaValue(passphrase, key: k, iv: iv)))
                    fields.append(("encode", try zte.asyEncode("\(k)+\(iv)")))
                }
                let resp = try zte.postData("wlan_wlansssidconf_lua.lua", fields)
                let err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR")
                if err != "SUCC" { throw ZteError.message("Error guardando \(t.0): \(err)") }
            }
            return ["ok": true, "essid": essid, "enable": enVal == "1",
                    "summary": "Red de invitados '\(essid)' guardada en 2.4 + 5 GHz\(passphrase.isEmpty ? "." : " con nueva contraseña.")"]
        }
    }

    private func getHealth() throws -> [String: Any] {
        return try withRouter(try requireProfile(force: false)) { zte in
            try zte.loadView("ponopticalinfo")
            let optXml = try zte.getData("optical_info_lua.lua")
            let opt = ZteClient.parseXmlInstances(optXml, "OBJ_PON_OPTICALPARA_ID").first ?? [:]
            let los = ZteClient.parseXmlInstances(optXml, "OBJ_LOS_INFO_ID").first ?? [:]
            let reg = ZteClient.parseXmlInstances(optXml, "OBJ_GPONREGSTATUS_ID").first ?? [:]
            let ponTime = ZteClient.parseXmlInstances(optXml, "OBJ_PON_POWERONTIME_ID").first ?? [:]

            try zte.loadView("statusMgr")
            let sysXml = try zte.getData("devmgr_statusmgr_lua.lua")
            let dev = ZteClient.parseXmlInstances(sysXml, "OBJ_DEVINFO_ID").first ?? [:]
            let cpu = ZteClient.parseXmlInstances(sysXml, "OBJ_CPUMEMUSAGE_ID").first ?? [:]
            let pwr = ZteClient.parseXmlInstances(sysXml, "OBJ_POWERONTIME_ID").first ?? [:]

            try zte.loadView("ethWanStatus")
            let wanXml = try zte.getData("wan_internetstatus_lua.lua&TypeUplink=2&pageType=1")
            let wan = ZteClient.parseXmlInstances(wanXml, "ID_WAN_COMFIG").first ?? [:]

            let cores = ["CpuUsage1", "CpuUsage2", "CpuUsage3", "CpuUsage4"].compactMap { Int(cpu[$0] ?? "") }
            let cpuAvg = cores.isEmpty ? 0 : Int(round(Double(cores.reduce(0, +)) / Double(cores.count)))
            let dns4 = [wan["DNS1"], wan["DNS2"]].compactMap { $0 }.filter { !$0.isEmpty && $0 != "0.0.0.0" }
            let dns6 = [wan["Dns1v6"], wan["Dns2v6"]].compactMap { $0 }.filter { !$0.isEmpty && $0 != "::" }
            let pd = wan["Pd"] ?? ""

            let ponDict: [String: Any] = [
                "rxPower": Double(opt["RxPower"] ?? "") ?? -30.0,
                "txPower": Double(opt["TxPower"] ?? "") ?? 0.0,
                "tempC": Double(opt["Temp"] ?? "") ?? 0.0,
                "voltV": (Double(opt["Volt"] ?? "") ?? 0.0) / 1000.0,
                "currentMa": Double(opt["Current"] ?? "") ?? 0.0,
                "regStatus": Int(reg["RegStatus"] ?? "") ?? 0,
                "los": los["LosInfo"] == "1",
                "ponUptimeSec": Int(ponTime["PONOnTime"] ?? "") ?? 0
            ]
            let sysDict: [String: Any] = [
                "model": dev["ModelName"] ?? "ZXHN F670L1FXS",
                "manufacturer": dev["ManuFacturer"] ?? "ZTE",
                "firmware": dev["SoftwareVer"] ?? "",
                "hardware": dev["HardwareVer"] ?? "",
                "serial": dev["SerialNumber"] ?? "",
                "cpuAvg": cpuAvg,
                "cpuCores": cores,
                "memUsage": Int(cpu["MemUsage"] ?? "") ?? 0,
                "uptimeSec": Int(pwr["PowerOnTime"] ?? "") ?? 0
            ]
            let prefix6Str = pd.isEmpty ? "" : "\(pd)/\(wan["PdLen"] ?? "64")"
            let wanDict: [String: Any] = [
                "status4": wan["ConnStatus"] ?? "Unknown",
                "status6": wan["ConnStatus6"] ?? "Unknown",
                "ip4": wan["IPAddress"] ?? "",
                "gateway4": wan["GateWay"] ?? "",
                "ip6": wan["Gua1"] ?? "",
                "prefix6": prefix6Str,
                "dns4": dns4,
                "dns6": dns6,
                "txBytes": Int64(wan["TxBytes"] ?? "") ?? 0,
                "rxBytes": Int64(wan["RxBytes"] ?? "") ?? 0,
                "uptimeSec": Int(wan["UpTime"] ?? "") ?? 0
            ]
            return [
                "pon": ponDict,
                "system": sysDict,
                "wan": wanDict,
                "timestamp": nowTimeStr()
            ]
        }
    }
}
