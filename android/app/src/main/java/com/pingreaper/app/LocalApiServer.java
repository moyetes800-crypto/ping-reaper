package com.pingreaper.app;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Lightweight localhost-only HTTP/1.1 server (127.0.0.1:0) bridging WebView <-> RouterService.
 * Enforces per-launch random X-App-Token header on every /api/* call.
 */
public final class LocalApiServer {
    private final StoreProvider store;
    private final RouterService service;
    private final String appToken;
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private ServerSocket serverSocket;
    private volatile boolean running = false;

    public LocalApiServer(StoreProvider store, RouterService service) {
        this.store = store;
        this.service = service;
        byte[] tok = new byte[24];
        new SecureRandom().nextBytes(tok);
        StringBuilder sb = new StringBuilder(48);
        for (byte b : tok) sb.append(String.format("%02x", b & 0xff));
        this.appToken = sb.toString();
    }

    public int start() throws IOException {
        serverSocket = new ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"));
        running = true;
        int port = serverSocket.getLocalPort();
        Thread acceptThread = new Thread(() -> {
            while (running) {
                try {
                    Socket sock = serverSocket.accept();
                    pool.submit(() -> handleClient(sock));
                } catch (IOException ignored) {
                    if (!running) break;
                }
            }
        }, "PingReaper-HTTP");
        acceptThread.setDaemon(true);
        acceptThread.start();
        return port;
    }

    public void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) {}
        pool.shutdownNow();
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(30000);
            InputStream rawIn = s.getInputStream();
            OutputStream out = s.getOutputStream();

            // Read HTTP headers byte-by-byte until \r\n\r\n
            ByteArrayOutputStream hdrBuf = new ByteArrayOutputStream();
            int prev = 0, curr;
            int crlfCount = 0;
            while ((curr = rawIn.read()) != -1) {
                hdrBuf.write(curr);
                if (curr == '\n' && prev == '\r') {
                    crlfCount++;
                    if (crlfCount == 2) break;
                } else if (curr != '\r') {
                    crlfCount = 0;
                }
                prev = curr;
                if (hdrBuf.size() > 32768) return;
            }
            if (hdrBuf.size() == 0) return;

            String hdrStr = hdrBuf.toString("UTF-8");
            String[] lines = hdrStr.split("\r\n");
            if (lines.length == 0) return;
            String[] reqLine = lines[0].split(" ");
            if (reqLine.length < 2) return;
            String method = reqLine[0].toUpperCase(Locale.US);
            String fullPath = reqLine[1];
            int qIdx = fullPath.indexOf('?');
            String path = qIdx >= 0 ? fullPath.substring(0, qIdx) : fullPath;

            Map<String, String> headers = new HashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int c = lines[i].indexOf(':');
                if (c > 0) headers.put(lines[i].substring(0, c).trim().toLowerCase(Locale.US), lines[i].substring(c + 1).trim());
            }

            int contentLen = 0;
            if (headers.containsKey("content-length")) {
                try { contentLen = Integer.parseInt(headers.get("content-length")); } catch (Exception ignored) {}
            }
            String bodyStr = "";
            if (contentLen > 0 && contentLen < 512 * 1024) {
                byte[] bodyBytes = new byte[contentLen];
                int read = 0;
                while (read < contentLen) {
                    int n = rawIn.read(bodyBytes, read, contentLen - read);
                    if (n < 0) break;
                    read += n;
                }
                bodyStr = new String(bodyBytes, 0, read, StandardCharsets.UTF_8);
            }

            dispatch(method, path, headers, bodyStr, out);
        } catch (Exception ignored) {
        }
    }

    @SuppressWarnings("unchecked")
    private void dispatch(String method, String path, Map<String, String> headers, String bodyStr, OutputStream out) throws IOException {
        try {
            if ("GET".equals(method) && "/".equals(path)) {
                String html = new String(store.readAsset("index.html"), StandardCharsets.UTF_8)
                        .replace("__APP_TOKEN__", appToken);
                sendBytes(out, 200, "text/html; charset=utf-8", html.getBytes(StandardCharsets.UTF_8));
                return;
            }
            if ("GET".equals(method) && ("/icon.png".equals(path) || "/favicon.ico".equals(path))) {
                byte[] icon = store.readAsset("app_icon.png");
                sendBytes(out, 200, "image/png", icon);
                return;
            }
            if (path.startsWith("/api/")) {
                if (!appToken.equals(headers.get("x-app-token"))) {
                    sendJson(out, 403, mapOf("error", "Token de sesión no válido."));
                    return;
                }
                Map<String, Object> body = bodyStr.isEmpty() ? Collections.emptyMap() : MiniJson.parseObject(bodyStr);

                if ("GET".equals(method) && "/api/init".equals(path)) {
                    sendJson(out, 200, service.getInitInfo());
                    return;
                }
                if ("POST".equals(method) && "/api/password".equals(path)) {
                    sendJson(out, 200, service.saveProfile(
                            MiniJson.str(body, "host", ""),
                            MiniJson.str(body, "user", ""),
                            MiniJson.str(body, "password", ""),
                            MiniJson.str(body, "protocol", "auto"),
                            MiniJson.bool(body, "remember", true),
                            MiniJson.bool(body, "clearSaved", false)
                    ));
                    return;
                }
                if ("GET".equals(method) && "/api/snapshot".equals(path)) {
                    sendJson(out, 200, service.getSnapshot());
                    return;
                }
                if ("GET".equals(method) && "/api/health".equals(path)) {
                    sendJson(out, 200, service.getHealth());
                    return;
                }
                if ("POST".equals(method) && "/api/block".equals(path)) {
                    sendJson(out, 200, service.blockMac(
                            MiniJson.str(body, "mac", ""),
                            MiniJson.str(body, "label", ""),
                            MiniJson.num(body, "durationMinutes", 0)
                    ));
                    return;
                }
                if ("POST".equals(method) && "/api/unblock".equals(path)) {
                    sendJson(out, 200, service.unblockMac(MiniJson.str(body, "mac", ""), false));
                    return;
                }
                if ("POST".equals(method) && "/api/unblock-all".equals(path)) {
                    sendJson(out, 200, service.unblockMac("", true));
                    return;
                }
                if ("POST".equals(method) && "/api/antigame".equals(path)) {
                    sendJson(out, 200, service.toggleAntiGameIp(
                            MiniJson.str(body, "ip", ""),
                            MiniJson.str(body, "mac", ""),
                            MiniJson.str(body, "label", ""),
                            MiniJson.bool(body, "enable", true)
                    ));
                    return;
                }
                if ("POST".equals(method) && "/api/ipfilter/delete".equals(path)) {
                    sendJson(out, 200, service.deleteIpFilterRule(MiniJson.str(body, "id", "")));
                    return;
                }
                if ("POST".equals(method) && "/api/parental/save".equals(path)) {
                    sendJson(out, 200, service.saveParentalRule(body));
                    return;
                }
                if ("POST".equals(method) && "/api/parental/delete".equals(path)) {
                    sendJson(out, 200, service.deleteParentalRule(MiniJson.str(body, "id", "")));
                    return;
                }
                if ("POST".equals(method) && "/api/parental/toggle".equals(path)) {
                    sendJson(out, 200, service.toggleParentalRule(MiniJson.str(body, "id", ""), MiniJson.bool(body, "enable", true)));
                    return;
                }
                if ("POST".equals(method) && "/api/wifi/radio".equals(path)) {
                    sendJson(out, 200, service.updateRadio(body));
                    return;
                }
                if ("POST".equals(method) && "/api/wifi/guest".equals(path)) {
                    sendJson(out, 200, service.toggleGuestWifi(MiniJson.bool(body, "enable", true)));
                    return;
                }
                if ("POST".equals(method) && "/api/wifi/guest-config".equals(path)) {
                    sendJson(out, 200, service.saveGuestConfig(body));
                    return;
                }
                if ("POST".equals(method) && "/api/wifi/guest-policy".equals(path)) {
                    Map<String, Object> pol = service.saveGuestPolicyLocal(body);
                    Map<String, Object> snap = null;
                    if (!service.getActivePassword(false).isEmpty()) {
                        snap = service.getSnapshot();
                    }
                    Map<String, Object> resp = new LinkedHashMap<>();
                    resp.put("ok", true);
                    resp.put("guestPolicy", pol);
                    resp.put("guestAutoSync", snap != null ? snap.get("guestAutoSync") : mapOf("changed", false));
                    boolean en = MiniJson.bool(pol, "enabled", true);
                    boolean udp = MiniJson.bool(pol, "blockUdpGames", true);
                    boolean bu = MiniJson.bool(pol, "blockHeavyUrls", true);
                    List<?> hu = (List<?>) pol.get("heavyUrls");
                    resp.put("summary", en
                            ? "Modo Invitados guardado (UDP Juegos: " + (udp ? "ON" : "OFF") + ", URLs pesadas: " + (bu && hu != null ? hu.size() : 0) + ")"
                            : "Modo Invitados desactivado y reglas limpiadas.");
                    sendJson(out, 200, resp);
                    return;
                }
                if ("GET".equals(method) && "/api/wifi/wpa-hint".equals(path)) {
                    sendJson(out, 200, mapOf("password", service.getActivePassword(false)));
                    return;
                }
                if ("POST".equals(method) && "/api/reboot".equals(path)) {
                    sendJson(out, 200, service.rebootRouter());
                    return;
                }
                if ("POST".equals(method) && "/api/alias".equals(path)) {
                    Map<String, String> aliases = service.setAlias(MiniJson.str(body, "mac", ""), MiniJson.str(body, "alias", ""));
                    Map<String, Object> resp = new LinkedHashMap<>();
                    resp.put("ok", true); resp.put("aliases", aliases);
                    sendJson(out, 200, resp);
                    return;
                }
                if ("POST".equals(method) && "/api/trust".equals(path)) {
                    List<String> cur = service.loadTrusted();
                    if (cur == null) cur = new ArrayList<>();
                    Set<String> set = new LinkedHashSet<>(cur);
                    if (body.get("trustList") instanceof List) {
                        for (Object o : (List<Object>) body.get("trustList")) set.add(String.valueOf(o).toUpperCase(Locale.US));
                    } else if (body.get("mac") != null) {
                        String m = MiniJson.str(body, "mac", "").trim().toUpperCase(Locale.US);
                        if (MiniJson.bool(body, "trusted", true)) set.add(m);
                        else set.remove(m);
                    }
                    List<String> saved = service.saveTrusted(set);
                    Map<String, Object> resp = new LinkedHashMap<>();
                    resp.put("ok", true); resp.put("trusted", saved);
                    sendJson(out, 200, resp);
                    return;
                }
            }
            sendBytes(out, 404, "text/plain; charset=utf-8", "Not Found".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            sendJson(out, 500, mapOf("error", msg));
        }
    }

    private static Map<String, Object> mapOf(String k, Object v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(k, v);
        return m;
    }

    private static void sendJson(OutputStream out, int status, Object obj) throws IOException {
        sendBytes(out, status, "application/json; charset=utf-8", MiniJson.stringify(obj).getBytes(StandardCharsets.UTF_8));
    }

    private static void sendBytes(OutputStream out, int status, String contentType, byte[] data) throws IOException {
        String reason = status == 200 ? "OK" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Internal Server Error";
        String hdr = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Content-Type: " + contentType + "\r\n"
                + "Content-Length: " + data.length + "\r\n"
                + "Cache-Control: no-store\r\n"
                + "Connection: close\r\n\r\n";
        out.write(hdr.getBytes(StandardCharsets.UTF_8));
        out.write(data);
        out.flush();
    }
}
