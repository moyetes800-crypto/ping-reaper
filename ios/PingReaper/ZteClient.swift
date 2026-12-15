import Foundation
import CryptoKit
import CommonCrypto
import Security

enum ZteError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self {
        case .message(let m): return m
        }
    }
}

private final class TrustAllSessionDelegate: NSObject, URLSessionDelegate {
    var certFingerprint: String = ""

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            if certFingerprint.isEmpty {
                if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let first = chain.first {
                    let der = SecCertificateCopyData(first) as Data
                    let digest = SHA256.hash(data: der)
                    certFingerprint = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
                }
            }
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

final class ZteClient {
    static let defaultHost = "192.168.1.254"
    static let defaultUser = "TELMEX"

    private static let defaultPubKeyB64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV" +
        "7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb" +
        "1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9" +
        "hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc" +
        "fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb" +
        "GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w" +
        "nwIDAQAB"

    let host: String
    let user: String
    private let protocolPref: String
    private var useHttps: Bool
    private var activePubKey: SecKey
    private var integCheck = true
    private var cookies: [String: String] = [:]
    private var token = ""
    private let delegate = TrustAllSessionDelegate()
    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 11
        cfg.timeoutIntervalForResource = 15
        cfg.httpShouldSetCookies = false
        return URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }()

    init(host: String, user: String, protocolPref: String = "auto") {
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let u = user.trimmingCharacters(in: .whitespacesAndNewlines)
        self.host = h.isEmpty ? Self.defaultHost : h
        self.user = u.isEmpty ? Self.defaultUser : u
        self.protocolPref = protocolPref.isEmpty ? "auto" : protocolPref
        self.useHttps = protocolPref.lowercased() != "http"
        self.activePubKey = Self.parsePublicKey(b64: Self.defaultPubKeyB64)!
    }

    deinit {
        session.invalidateAndCancel()
    }

    static func sha256Hex(_ str: String) -> String {
        let d = SHA256.hash(data: Data(str.utf8))
        return d.map { String(format: "%02x", $0) }.joined()
    }

    static func randomDigits(_ len: Int) -> String {
        var out = ""
        for _ in 0..<len { out.append(String(Int.random(in: 0...9))) }
        return out
    }

    private static func stripX509SpkiHeader(_ der: Data) -> Data {
        // Standard 2048-bit RSA X.509 SPKI header is 24 bytes starting with 30 82 ... 00 30 82
        let bytes = [UInt8](der)
        if bytes.count > 24 && bytes[0] == 0x30 {
            for i in 18..<min(32, bytes.count - 2) {
                if bytes[i] == 0x00 && bytes[i + 1] == 0x30 && bytes[i + 2] == 0x82 {
                    return Data(bytes[(i + 1)...])
                }
            }
        }
        return der
    }

    private static func parsePublicKey(b64: String) -> SecKey? {
        let clean = b64.components(separatedBy: .whitespacesAndNewlines).joined()
        guard let der = Data(base64Encoded: clean) else { return nil }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var err: Unmanaged<CFError>?
        if let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &err) {
            return key
        }
        let stripped = stripX509SpkiHeader(der)
        return SecKeyCreateWithData(stripped as CFData, attrs as CFDictionary, &err)
    }

    private func tryExtractPublicKey(_ html: String) {
        let pattern = "-----BEGIN PUBLIC KEY-----([\\\\rn\\sA-Za-z0-9+/=]+)-----END PUBLIC KEY-----"
        guard let re = try? NSRegularExpression(pattern: pattern),
              let match = re.firstMatch(in: html, range: NSRange(html.startIndex..., in: html)),
              let range = Range(match.range(at: 1), in: html) else { return }
        let raw = String(html[range]).replacingOccurrences(of: "\\n", with: "").replacingOccurrences(of: "\\r", with: "")
        if let parsed = Self.parsePublicKey(b64: raw) {
            self.activePubKey = parsed
        }
    }

    func asyEncode(_ str: String) throws -> String {
        var err: Unmanaged<CFError>?
        guard let enc = SecKeyCreateEncryptedData(activePubKey, .rsaEncryptionPKCS1, Data(str.utf8) as CFData, &err) as Data? else {
            throw ZteError.message("RSA encrypt falló")
        }
        return enc.base64EncodedString()
    }

    static func encodeParaValue(_ src: String, key: String, iv: String) throws -> String {
        let bKey = Data(SHA256.hash(data: Data(key.utf8)))
        let bIv = Data(SHA256.hash(data: Data(iv.utf8))).prefix(16)
        var raw = Data(src.utf8)
        let rem = raw.count % 16
        if rem != 0 || raw.isEmpty {
            raw.append(Data(repeating: 0, count: 16 - rem))
        }
        var outBytes = [UInt8](repeating: 0, count: raw.count + kCCBlockSizeAES128)
        var outLen: size_t = 0
        let status = bKey.withUnsafeBytes { keyPtr in
            Data(bIv).withUnsafeBytes { ivPtr in
                raw.withUnsafeBytes { rawPtr in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(0),
                        keyPtr.baseAddress, bKey.count,
                        ivPtr.baseAddress,
                        rawPtr.baseAddress, raw.count,
                        &outBytes, outBytes.count,
                        &outLen
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw ZteError.message("AES-256 encrypt falló (\(status))") }
        return Data(outBytes.prefix(outLen)).base64EncodedString()
    }

    static func probeRouterCertId(host: String) -> String {
        let target = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty, let url = URL(string: "https://\(target)/") else { return "" }
        let del = TrustAllSessionDelegate()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 3
        let sess = URLSession(configuration: cfg, delegate: del, delegateQueue: nil)
        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        sess.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
        _ = sem.wait(timeout: .now() + 3.5)
        sess.invalidateAndCancel()
        return del.certFingerprint
    }

    private func cookieHeader() -> String {
        cookies.map { "\($0.key)=\($0.value)" }.joined(separator: "; ")
    }

    private func updateCookies(from response: HTTPURLResponse) {
        for (k, v) in response.allHeaderFields {
            if String(describing: k).lowercased() == "set-cookie" {
                let raw = String(describing: v)
                // Split multiple Set-Cookie headers separated by comma when not inside Expires=Day, ...
                let segments = raw.components(separatedBy: ";")
                for seg in segments {
                    let trimmed = seg.trimmingCharacters(in: .whitespacesAndNewlines)
                    let lower = trimmed.lowercased()
                    if lower.hasPrefix("path=") || lower.hasPrefix("expires=") || lower.hasPrefix("max-age=")
                        || lower.hasPrefix("domain=") || lower == "httponly" || lower == "secure" || lower.hasPrefix("samesite=") {
                        continue
                    }
                    // Handle comma-joined next cookie name=val
                    let subParts = trimmed.components(separatedBy: ",")
                    for sub in subParts {
                        let s = sub.trimmingCharacters(in: .whitespacesAndNewlines)
                        if let eq = s.firstIndex(of: "=") {
                            let ckName = String(s[..<eq]).trimmingCharacters(in: .whitespaces)
                            let ckVal = String(s[s.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                            if !ckName.isEmpty && !ckName.contains(" ") {
                                cookies[ckName] = ckVal
                            }
                        }
                    }
                }
            }
        }
    }

    func request(_ method: String, _ urlPath: String, body: String? = nil, extraHeaders: [String: String] = [:]) throws -> String {
        let scheme = useHttps ? "https" : "http"
        guard let url = URL(string: "\(scheme)://\(host)\(urlPath)") else {
            throw ZteError.message("URL inválida: \(scheme)://\(host)\(urlPath)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("close", forHTTPHeaderField: "Connection")
        let ck = cookieHeader()
        if !ck.isEmpty { req.setValue(ck, forHTTPHeaderField: "Cookie") }
        for (k, v) in extraHeaders { req.setValue(v, forHTTPHeaderField: k) }
        if let bodyStr = body {
            let data = Data(bodyStr.utf8)
            req.httpBody = data
            req.setValue("application/x-www-form-urlencoded; charset=UTF-8", forHTTPHeaderField: "Content-Type")
            req.setValue(String(data.count), forHTTPHeaderField: "Content-Length")
        }

        let sem = DispatchSemaphore(value: 0)
        var outData: Data?
        var outResp: URLResponse?
        var outErr: Error?

        session.dataTask(with: req) { d, r, e in
            outData = d; outResp = r; outErr = e
            sem.signal()
        }.resume()

        if sem.wait(timeout: .now() + 14) == .timedOut {
            throw ZteError.message("Tiempo de espera agotado al conectar con \(host)")
        }
        if let err = outErr { throw err }
        if let httpResp = outResp as? HTTPURLResponse {
            updateCookies(from: httpResp)
        }
        return String(data: outData ?? Data(), encoding: .utf8) ?? ""
    }

    private static func urlEnc(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    private static func decodeHexEscapes(_ str: String) -> String {
        guard let re = try? NSRegularExpression(pattern: "\\\\x([0-9a-fA-F]{2})") else { return str }
        var result = str
        let matches = re.matches(in: str, range: NSRange(str.startIndex..., in: str)).reversed()
        for m in matches {
            if let full = Range(m.range, in: result), let hex = Range(m.range(at: 1), in: result),
               let code = UInt32(result[hex], radix: 16), let scalar = UnicodeScalar(code) {
                result.replaceSubrange(full, with: String(scalar))
            }
        }
        return result
    }

    private static func extractToken(_ html: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: "_sessionTmpToken\\s*=\\s*\"([^\"]+)\""),
              let m = re.firstMatch(in: html, range: NSRange(html.startIndex..., in: html)),
              let r = Range(m.range(at: 1), in: html) else { return nil }
        return decodeHexEscapes(String(html[r]))
    }

    static func decodeXmlEntities(_ s: String) -> String {
        var out = s
        if let re = try? NSRegularExpression(pattern: "&#(\\d+);") {
            let matches = re.matches(in: out, range: NSRange(out.startIndex..., in: out)).reversed()
            for m in matches {
                if let full = Range(m.range, in: out), let numR = Range(m.range(at: 1), in: out),
                   let code = UInt32(out[numR]), let scalar = UnicodeScalar(code) {
                    out.replaceSubrange(full, with: String(scalar))
                }
            }
        }
        return out
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&apos;", with: "'")
    }

    static func parseXmlTag(_ xml: String, _ tag: String) -> String {
        guard let re = try? NSRegularExpression(pattern: "<\(tag)>([\\s\\S]*?)</\(tag)>"),
              let m = re.firstMatch(in: xml, range: NSRange(xml.startIndex..., in: xml)),
              let r = Range(m.range(at: 1), in: xml) else { return "" }
        return decodeXmlEntities(String(xml[r]))
    }

    static func parseXmlInstances(_ xml: String, _ objName: String) -> [[String: String]] {
        guard let blockRe = try? NSRegularExpression(pattern: "<\(objName)>([\\s\\S]*?)</\(objName)>"),
              let bm = blockRe.firstMatch(in: xml, range: NSRange(xml.startIndex..., in: xml)),
              let br = Range(bm.range(at: 1), in: xml) else { return [] }
        let block = String(xml[br])
        guard let instRe = try? NSRegularExpression(pattern: "<Instance>([\\s\\S]*?)</Instance>"),
              let pairRe = try? NSRegularExpression(pattern: "<ParaName>([\\s\\S]*?)</ParaName>\\s*<ParaValue>([\\s\\S]*?)</ParaValue>") else { return [] }
        var out: [[String: String]] = []
        for im in instRe.matches(in: block, range: NSRange(block.startIndex..., in: block)) {
            guard let ir = Range(im.range(at: 1), in: block) else { continue }
            let instStr = String(block[ir])
            var h: [String: String] = [:]
            for pm in pairRe.matches(in: instStr, range: NSRange(instStr.startIndex..., in: instStr)) {
                if let kr = Range(pm.range(at: 1), in: instStr), let vr = Range(pm.range(at: 2), in: instStr) {
                    h[decodeXmlEntities(String(instStr[kr]))] = decodeXmlEntities(String(instStr[vr]))
                }
            }
            if !h.isEmpty { out.append(h) }
        }
        return out
    }

    private static func parseJsonDict(_ str: String) -> [String: Any] {
        guard let d = str.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return [:] }
        return obj
    }

    func login(password: String) throws {
        if password.isEmpty {
            throw ZteError.message("Ingresa la contraseña del router (\(user)@\(host)).")
        }
        let rInit: String
        do {
            rInit = try request("GET", "/")
        } catch {
            if protocolPref.lowercased() == "auto" && useHttps {
                useHttps = false
                cookies.removeAll()
                rInit = try request("GET", "/")
            } else {
                throw error
            }
        }
        tryExtractPublicKey(rInit)

        let r1 = try request("GET", "/?_type=loginData&_tag=login_entry")
        let j1 = Self.parseJsonDict(r1)
        let sessToken = (j1["sess_token"] as? String) ?? ""

        let r2 = try request("GET", "/?_type=loginData&_tag=login_token")
        let loginToken = Self.parseXmlTag(r2, "ajax_response_xml_root")

        let hash = Self.sha256Hex(password + loginToken)
        let postBody = "action=login&Username=\(Self.urlEnc(user))&Password=\(Self.urlEnc(hash))&_sessionTOKEN=\(Self.urlEnc(sessToken))"
        let r3 = try request("POST", "/?_type=loginData&_tag=login_entry", body: postBody)
        let j3 = Self.parseJsonDict(r3)
        let okRefresh = (j3["login_need_refresh"] as? Bool) ?? ((j3["login_need_refresh"] as? Int) == 1)
        if !okRefresh {
            let errMsg = (j3["loginErrMsg"] as? String) ?? ""
            throw ZteError.message(errMsg.isEmpty ? "Usuario (\(user)) o contraseña incorrectos en \(host)." : errMsg)
        }
        let rHome = try request("GET", "/")
        tryExtractPublicKey(rHome)
        if rHome.range(of: "IntegCheck\\s*[:=]\\s*false", options: [.regularExpression, .caseInsensitive]) != nil {
            self.integCheck = false
        }
        self.token = Self.extractToken(rHome) ?? ((j3["sess_token"] as? String) ?? "")
    }

    func logout() {
        _ = try? request("POST", "/?_type=loginData&_tag=logout_entry", body: "IF_LogOff=1&_sessionTOKEN=\(Self.urlEnc(token))")
    }

    @discardableResult
    func loadView(_ viewTag: String) throws -> String {
        let b = try request("GET", "/?_type=menuView&_tag=\(viewTag)&Menu3Location=0")
        if let tok = Self.extractToken(b), !tok.isEmpty { self.token = tok }
        return b
    }

    func getData(_ dataTag: String) throws -> String {
        try request("GET", "/?_type=menuData&_tag=\(dataTag)")
    }

    func postData(_ dataTag: String, _ fields: [(String, String)]) throws -> String {
        var pairs = fields.map { "\($0.0)=\(Self.urlEnc($0.1))" }
        pairs.append("_sessionTOKEN=\(Self.urlEnc(token))")
        let body = pairs.joined(separator: "&")
        var hdrs: [String: String] = [:]
        if integCheck {
            hdrs["Check"] = try asyEncode(Self.sha256Hex(body))
        }
        return try request("POST", "/?_type=menuData&_tag=\(dataTag)", body: body, extraHeaders: hdrs)
    }
}
