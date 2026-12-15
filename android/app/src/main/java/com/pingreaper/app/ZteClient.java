package com.pingreaper.app;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.*;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure Java client for ZTE ZXHN F670L / F670L1FXS (Telmex Infinitum firmware).
 * Mirrors server.js: SHA-256 login challenge, RSA-2048 Check header,
 * AES-256-CBC ZeroPadding WPA2 passphrase encoding, dual-stack blocking,
 * parental URL/schedules, Guest AP2+AP6 sync, Anti-Games IPFilter, GPON health.
 */
public final class ZteClient {
    public static final String DEFAULT_HOST = "192.168.1.254";
    public static final String DEFAULT_USER = "TELMEX";

    private static final String DEFAULT_PUBKEY_B64 =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV" +
            "7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb" +
            "1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9" +
            "hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc" +
            "fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb" +
            "GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w" +
            "nwIDAQAB";

    private static final SSLSocketFactory TRUST_ALL_SF = createTrustAllFactory();
    private static final HostnameVerifier TRUST_ALL_HV = (h, s) -> true;
    private static final PublicKey DEFAULT_PUBKEY = parsePublicKeyB64(DEFAULT_PUBKEY_B64);
    private static final SecureRandom RNG = new SecureRandom();

    private final String host;
    private final String user;
    private final String protocolPref;
    private boolean useHttps;
    private PublicKey activePubKey = DEFAULT_PUBKEY;
    private boolean integCheck = true;

    private final Map<String, String> cookies = new LinkedHashMap<>();
    private String token = "";
    private String lastCertFingerprint = "";

    public ZteClient(String host, String user, String protocolPref) {
        this.host = (host == null || host.trim().isEmpty()) ? DEFAULT_HOST : host.trim();
        this.user = (user == null || user.trim().isEmpty()) ? DEFAULT_USER : user.trim();
        this.protocolPref = (protocolPref == null || protocolPref.isEmpty()) ? "auto" : protocolPref;
        this.useHttps = !"http".equalsIgnoreCase(this.protocolPref);
    }

    public String getHost() { return host; }
    public String getUser() { return user; }

    private static SSLSocketFactory createTrustAllFactory() {
        try {
            TrustManager[] tm = new TrustManager[]{
                    new X509TrustManager() {
                        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                        public void checkClientTrusted(X509Certificate[] c, String a) {}
                        public void checkServerTrusted(X509Certificate[] c, String a) {}
                    }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, tm, new SecureRandom());
            return sc.getSocketFactory();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static PublicKey parsePublicKeyB64(String b64) {
        try {
            byte[] der = Base64.getDecoder().decode(b64.replaceAll("\\s+", ""));
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private void tryExtractPublicKey(String html) {
        if (html == null || html.isEmpty()) return;
        Matcher m = Pattern.compile("-----BEGIN PUBLIC KEY-----([\\\\rn\\sA-Za-z0-9+/=]+)-----END PUBLIC KEY-----").matcher(html);
        if (m.find()) {
            try {
                String cleanB64 = m.group(1).replace("\\n", "").replace("\\r", "").replaceAll("\\s+", "");
                if (cleanB64.length() > 100) {
                    this.activePubKey = parsePublicKeyB64(cleanB64);
                }
            } catch (Exception ignored) {}
        }
    }

    public static String sha256Hex(String str) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(str.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public String asyEncode(String str) {
        try {
            Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            c.init(Cipher.ENCRYPT_MODE, this.activePubKey != null ? this.activePubKey : DEFAULT_PUBKEY);
            byte[] enc = c.doFinal(str.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(enc);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static String randomDigits(int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) sb.append(RNG.nextInt(10));
        return sb.toString();
    }

    public static String encodeParaValue(String src, String key, String iv) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bKey = md.digest(key.getBytes(StandardCharsets.UTF_8));
            md.reset();
            byte[] ivFull = md.digest(iv.getBytes(StandardCharsets.UTF_8));
            byte[] bIv = Arrays.copyOf(ivFull, 16);

            byte[] raw = src.getBytes(StandardCharsets.UTF_8);
            int rem = raw.length % 16;
            byte[] padded = (rem == 0 && raw.length > 0) ? raw : Arrays.copyOf(raw, raw.length + (16 - rem));

            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(bKey, "AES"), new IvParameterSpec(bIv));
            return Base64.getEncoder().encodeToString(cipher.doFinal(padded));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** Probes the router's TLS certificate SHA-256 fingerprint (first 16 hex chars) for zero-GPS router identification. */
    public static String probeRouterCertId(String host) {
        String target = (host == null || host.trim().isEmpty()) ? DEFAULT_HOST : host.trim();
        HttpsURLConnection conn = null;
        try {
            URL url = new URL("https://" + target + "/");
            conn = (HttpsURLConnection) url.openConnection();
            conn.setSSLSocketFactory(TRUST_ALL_SF);
            conn.setHostnameVerifier(TRUST_ALL_HV);
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("GET");
            conn.connect();
            Certificate[] certs = conn.getServerCertificates();
            if (certs != null && certs.length > 0) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] d = md.digest(certs[0].getEncoded());
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.min(8, d.length); i++) sb.append(String.format("%02x", d[i] & 0xff));
                return sb.toString();
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return "";
    }

    private String getCookieHeader() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cookies.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    private void updateCookies(Map<String, List<String>> hdrs) {
        if (hdrs == null) return;
        for (Map.Entry<String, List<String>> e : hdrs.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase("Set-Cookie") && e.getValue() != null) {
                for (String line : e.getValue()) {
                    if (line == null) continue;
                    String first = line.split(";")[0];
                    int idx = first.indexOf('=');
                    if (idx > 0) cookies.put(first.substring(0, idx).trim(), first.substring(idx + 1).trim());
                }
            }
        }
    }

    public String request(String method, String urlPath, String bodyStr, Map<String, String> extraHeaders) throws Exception {
        HttpURLConnection conn = null;
        try {
            String scheme = useHttps ? "https" : "http";
            URL url = new URL(scheme + "://" + host + urlPath);
            conn = (HttpURLConnection) url.openConnection();
            if (conn instanceof HttpsURLConnection) {
                HttpsURLConnection httpsConn = (HttpsURLConnection) conn;
                httpsConn.setSSLSocketFactory(TRUST_ALL_SF);
                httpsConn.setHostnameVerifier(TRUST_ALL_HV);
            }
            conn.setConnectTimeout(9000);
            conn.setReadTimeout(12000);
            conn.setRequestMethod(method);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Connection", "close");

            String ck = getCookieHeader();
            if (!ck.isEmpty()) conn.setRequestProperty("Cookie", ck);
            if (extraHeaders != null) {
                for (Map.Entry<String, String> e : extraHeaders.entrySet()) {
                    conn.setRequestProperty(e.getKey(), e.getValue());
                }
            }
            if (bodyStr != null) {
                byte[] bytes = bodyStr.getBytes(StandardCharsets.UTF_8);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
                conn.setRequestProperty("Content-Length", String.valueOf(bytes.length));
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                }
            }
            int code = conn.getResponseCode();
            updateCookies(conn.getHeaderFields());
            if (lastCertFingerprint.isEmpty() && conn instanceof HttpsURLConnection) {
                try {
                    Certificate[] certs = ((HttpsURLConnection) conn).getServerCertificates();
                    if (certs != null && certs.length > 0) {
                        MessageDigest md = MessageDigest.getInstance("SHA-256");
                        byte[] d = md.digest(certs[0].getEncoded());
                        StringBuilder sb = new StringBuilder();
                        for (int i = 0; i < Math.min(8, d.length); i++) sb.append(String.format("%02x", d[i] & 0xff));
                        lastCertFingerprint = sb.toString();
                    }
                } catch (Exception ignored) {}
            }
            InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            if (is == null) return "";
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            is.close();
            return baos.toString("UTF-8");
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String urlEnc(String s) {
        try {
            return URLEncoder.encode(s == null ? "" : s, "UTF-8").replace("+", "%20");
        } catch (Exception e) {
            return s == null ? "" : s;
        }
    }

    private static String decodeHexEscapes(String str) {
        Matcher m = Pattern.compile("\\\\x([0-9a-fA-F]{2})").matcher(str);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String extractToken(String html) {
        Matcher m = Pattern.compile("_sessionTmpToken\\s*=\\s*\"([^\"]+)\"").matcher(html);
        return m.find() ? decodeHexEscapes(m.group(1)) : null;
    }

    public static String decodeXmlEntities(String s) {
        if (s == null) return "";
        Matcher m = Pattern.compile("&#(\\d+);").matcher(s);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 10))));
        }
        m.appendTail(sb);
        return sb.toString()
                .replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'");
    }

    public static String parseXmlTag(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([\\s\\S]*?)</" + tag + ">").matcher(xml == null ? "" : xml);
        return m.find() ? decodeXmlEntities(m.group(1)) : "";
    }

    public static List<Map<String, String>> parseXmlInstances(String xml, String objName) {
        List<Map<String, String>> out = new ArrayList<>();
        if (xml == null) return out;
        Matcher bm = Pattern.compile("<" + objName + ">([\\s\\S]*?)</" + objName + ">").matcher(xml);
        if (!bm.find()) return out;
        Matcher im = Pattern.compile("<Instance>([\\s\\S]*?)</Instance>").matcher(bm.group(1));
        Pattern pairPat = Pattern.compile("<ParaName>([\\s\\S]*?)</ParaName>\\s*<ParaValue>([\\s\\S]*?)</ParaValue>");
        while (im.find()) {
            Map<String, String> h = new LinkedHashMap<>();
            Matcher pm = pairPat.matcher(im.group(1));
            while (pm.find()) {
                h.put(decodeXmlEntities(pm.group(1)), decodeXmlEntities(pm.group(2)));
            }
            if (!h.isEmpty()) out.add(h);
        }
        return out;
    }

    public void login(String password) throws Exception {
        if (password == null || password.isEmpty()) {
            throw new IllegalStateException("Ingresa la contraseña del router (" + user + "@" + host + ").");
        }
        String rInit;
        try {
            rInit = request("GET", "/", null, null);
        } catch (Exception e) {
            if ("auto".equalsIgnoreCase(protocolPref) && useHttps) {
                useHttps = false;
                cookies.clear();
                rInit = request("GET", "/", null, null);
            } else {
                throw e;
            }
        }
        tryExtractPublicKey(rInit);

        String r1 = request("GET", "/?_type=loginData&_tag=login_entry", null, null);
        Map<String, Object> j1 = MiniJson.parseObject(r1);
        String sessToken = MiniJson.str(j1, "sess_token", "");

        String r2 = request("GET", "/?_type=loginData&_tag=login_token", null, null);
        Matcher mTok = Pattern.compile("<ajax_response_xml_root>([^<]*)</ajax_response_xml_root>").matcher(r2);
        String loginToken = mTok.find() ? mTok.group(1) : "";

        String hash = sha256Hex(password + loginToken);
        String postBody = "action=login&Username=" + urlEnc(user)
                + "&Password=" + urlEnc(hash)
                + "&_sessionTOKEN=" + urlEnc(sessToken);
        String r3 = request("POST", "/?_type=loginData&_tag=login_entry", postBody, null);
        Map<String, Object> j3 = MiniJson.parseObject(r3);
        if (!MiniJson.bool(j3, "login_need_refresh", false)) {
            String err = MiniJson.str(j3, "loginErrMsg", "");
            throw new IllegalStateException(err.isEmpty() ? "Usuario (" + user + ") o contraseña incorrectos en " + host + "." : err);
        }
        String rHome = request("GET", "/", null, null);
        tryExtractPublicKey(rHome);
        if (Pattern.compile("IntegCheck\\s*[:=]\\s*false", Pattern.CASE_INSENSITIVE).matcher(rHome).find()) {
            this.integCheck = false;
        }
        String tok = extractToken(rHome);
        this.token = (tok != null && !tok.isEmpty()) ? tok : MiniJson.str(j3, "sess_token", "");
    }

    public void logout() {
        try {
            String body = "IF_LogOff=1&_sessionTOKEN=" + urlEnc(this.token);
            request("POST", "/?_type=loginData&_tag=logout_entry", body, null);
        } catch (Exception ignored) {}
    }

    public String loadView(String viewTag) throws Exception {
        String b = request("GET", "/?_type=menuView&_tag=" + viewTag + "&Menu3Location=0", null, null);
        String tok = extractToken(b);
        if (tok != null && !tok.isEmpty()) this.token = tok;
        return b;
    }

    public String getData(String dataTag) throws Exception {
        return request("GET", "/?_type=menuData&_tag=" + dataTag, null, null);
    }

    public String postData(String dataTag, List<String[]> fields) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (String[] kv : fields) {
            if (sb.length() > 0) sb.append('&');
            sb.append(kv[0]).append('=').append(urlEnc(kv[1]));
        }
        if (sb.length() > 0) sb.append('&');
        sb.append("_sessionTOKEN=").append(urlEnc(this.token));
        String body = sb.toString();
        Map<String, String> hdr = null;
        if (this.integCheck) {
            hdr = new HashMap<>();
            hdr.put("Check", asyEncode(sha256Hex(body)));
        }
        return request("POST", "/?_type=menuData&_tag=" + dataTag, body, hdr);
    }

    public static String nowTimeStr() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }

    public static int parseIntSafe(String s, int def) {
        if (s == null || s.trim().isEmpty()) return def;
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }

    public static long parseLongSafe(String s, long def) {
        if (s == null || s.trim().isEmpty()) return def;
        try { return Long.parseLong(s.trim()); } catch (Exception e) { return def; }
    }

    public static double parseDoubleSafe(String s, double def) {
        if (s == null || s.trim().isEmpty()) return def;
        try { return Double.parseDouble(s.trim()); } catch (Exception e) { return def; }
    }
}
