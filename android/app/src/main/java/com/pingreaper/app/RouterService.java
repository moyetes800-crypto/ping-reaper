package com.pingreaper.app;

import java.util.*;
import java.util.concurrent.*;

/**
 * Full high-level router automation service mirroring server.js 1:1.
 * Serializes all router sessions via single-thread executor so ZTE's single admin session never collides.
 */
public final class RouterService {
    private static final List<String> DEFAULT_HEAVY_URLS = Arrays.asList(
            "roblox.com", "epicgames.com", "steampowered.com", "riotgames.com",
            "garena.com", "activision.com", "twitch.tv", "netflix.com",
            "disneyplus.com", "primevideo.com", "tiktok.com", "hbomax.com"
    );

    private final StoreProvider store;
    private final ExecutorService routerExec = Executors.newSingleThreadExecutor();
    private final ScheduledExecutorService timerExec = Executors.newScheduledThreadPool(1);

    private final Map<String, String> vault = new ConcurrentHashMap<>();
    private final Map<String, RouterProfile> sessionProfiles = new ConcurrentHashMap<>();
    private final Map<String, TimerEntry> activeTimers = new ConcurrentHashMap<>();
    private final Map<String, TrafficSample> trafficPrev = new ConcurrentHashMap<>();
    private final Set<String> protectedMacs = ConcurrentHashMap.newKeySet();

    private volatile String cachedNetKey = "";
    private volatile String cachedNetLabel = "";
    private volatile long cachedNetTs = 0;

    public static final class RouterProfile {
        public final String host, user, password, protocol;
        public RouterProfile(String host, String user, String password, String protocol) {
            this.host = (host == null || host.trim().isEmpty()) ? ZteClient.DEFAULT_HOST : host.trim();
            this.user = (user == null || user.trim().isEmpty()) ? ZteClient.DEFAULT_USER : user.trim();
            this.password = password == null ? "" : password;
            this.protocol = (protocol == null || protocol.isEmpty()) ? "auto" : protocol;
        }
        String toVaultValue() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("host", host); m.put("user", user); m.put("password", password); m.put("protocol", protocol);
            return MiniJson.stringify(m);
        }
        static RouterProfile fromVaultValue(String raw, String fallbackHost) {
            String gw = (fallbackHost == null || fallbackHost.isEmpty()) ? ZteClient.DEFAULT_HOST : fallbackHost;
            if (raw == null || raw.isEmpty()) return new RouterProfile(gw, ZteClient.DEFAULT_USER, "", "auto");
            if (raw.trim().startsWith("{")) {
                Map<String, Object> m = MiniJson.parseObject(raw);
                return new RouterProfile(
                        MiniJson.str(m, "host", gw),
                        MiniJson.str(m, "user", ZteClient.DEFAULT_USER),
                        MiniJson.str(m, "password", ""),
                        MiniJson.str(m, "protocol", "auto")
                );
            }
            return new RouterProfile(ZteClient.DEFAULT_HOST, ZteClient.DEFAULT_USER, raw, "auto");
        }
    }

    private static final class TimerEntry {
        final long expiresAt;
        final ScheduledFuture<?> future;
        TimerEntry(long exp, ScheduledFuture<?> f) { this.expiresAt = exp; this.future = f; }
    }

    private static final class TrafficSample {
        final long txBytes, rxBytes, ts;
        TrafficSample(long tx, long rx, long ts) { this.txBytes = tx; this.rxBytes = rx; this.ts = ts; }
    }

    @FunctionalInterface
    private interface RouterAction<T> {
        T run(ZteClient zte) throws Exception;
    }

    public RouterService(StoreProvider store) {
        this.store = store;
        Map<String, String> loaded = store.loadVault();
        if (loaded != null) vault.putAll(loaded);
    }

    public void shutdown() {
        for (TimerEntry te : activeTimers.values()) {
            if (te.future != null) te.future.cancel(false);
        }
        activeTimers.clear();
        timerExec.shutdownNow();
        routerExec.shutdownNow();
    }

    private String detectedGateway() {
        String gw = store.getDefaultGateway();
        return (gw != null && !gw.isEmpty() && !"0.0.0.0".equals(gw)) ? gw : ZteClient.DEFAULT_HOST;
    }

    // ---- Multi-Wi-Fi network identification (SSID first, TLS cert fingerprint zero-GPS fallback) ----
    public synchronized String[] detectNetwork(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && !cachedNetKey.isEmpty() && (now - cachedNetTs) < 3000) {
            return new String[]{cachedNetKey, cachedNetLabel};
        }
        String ssid = store.getWifiSsid();
        if (ssid != null && !ssid.isEmpty() && !"<unknown ssid>".equalsIgnoreCase(ssid)) {
            cachedNetKey = "ssid:" + ssid;
            cachedNetLabel = ssid;
            cachedNetTs = now;
            return new String[]{cachedNetKey, cachedNetLabel};
        }
        String gw = detectedGateway();
        String certFp = ZteClient.probeRouterCertId(gw);
        if (certFp != null && !certFp.isEmpty()) {
            cachedNetKey = "cert:" + certFp;
            cachedNetLabel = "Router ZTE (" + gw + ")";
            cachedNetTs = now;
            return new String[]{cachedNetKey, cachedNetLabel};
        }
        cachedNetKey = "gw:" + gw;
        cachedNetLabel = "Red (" + gw + ")";
        cachedNetTs = now;
        return new String[]{cachedNetKey, cachedNetLabel};
    }

    public RouterProfile getActiveProfile(boolean forceNet) {
        String[] net = detectNetwork(forceNet);
        String key = net[0];
        String gw = detectedGateway();
        if (sessionProfiles.containsKey(key)) return sessionProfiles.get(key);
        if (vault.containsKey(key)) return RouterProfile.fromVaultValue(vault.get(key), gw);
        if (key.startsWith("ssid:")) {
            String certFp = ZteClient.probeRouterCertId(gw);
            if (certFp != null && !certFp.isEmpty()) {
                String ck = "cert:" + certFp;
                if (vault.containsKey(ck)) {
                    String raw = vault.get(ck);
                    vault.put(key, raw);
                    try { store.saveVault(new LinkedHashMap<>(vault)); } catch (Exception ignored) {}
                    return RouterProfile.fromVaultValue(raw, gw);
                }
            }
        }
        return new RouterProfile(gw, ZteClient.DEFAULT_USER, "", "auto");
    }

    public String getActivePassword(boolean forceNet) {
        return getActiveProfile(forceNet).password;
    }

    private RouterProfile requireProfile(boolean forceNet) {
        String[] net = detectNetwork(forceNet);
        RouterProfile prof = getActiveProfile(false);
        if (prof.password == null || prof.password.isEmpty()) {
            throw new IllegalStateException("No hay contraseña guardada para \"" + net[1] + "\". Ingresa los datos del router.");
        }
        return prof;
    }

    public Map<String, Object> saveProfile(String host, String user, String password, String protocol, boolean remember, boolean clearSaved) {
        String[] net = detectNetwork(true);
        String key = net[0];
        String label = net[1];
        String cleanHost = (host == null || host.trim().isEmpty()) ? detectedGateway() : host.trim();
        String cleanUser = (user == null || user.trim().isEmpty()) ? ZteClient.DEFAULT_USER : user.trim();
        if (!cleanHost.matches("^[a-zA-Z0-9.\\-:]+$")) {
            throw new IllegalArgumentException("IP o host del router inválido.");
        }
        RouterProfile prof = new RouterProfile(cleanHost, cleanUser, password, protocol);
        if (password != null && !password.isEmpty()) sessionProfiles.put(key, prof);
        else sessionProfiles.remove(key);

        if (remember && password != null && !password.isEmpty()) {
            String val = prof.toVaultValue();
            vault.put(key, val);
            String certFp = ZteClient.probeRouterCertId(cleanHost);
            if (certFp != null && !certFp.isEmpty()) vault.put("cert:" + certFp, val);
            store.saveVault(new LinkedHashMap<>(vault));
        } else if (clearSaved) {
            vault.remove(key);
            store.saveVault(new LinkedHashMap<>(vault));
        }
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("ok", true);
        res.put("ssid", label);
        res.put("routerHost", prof.host);
        res.put("routerUser", prof.user);
        res.put("hasSavedPassword", password != null && !password.isEmpty());
        res.put("savedNetworks", getSavedNetworkLabels());
        return res;
    }

    public List<String> getSavedNetworkLabels() {
        List<String> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (String k : vault.keySet()) {
            if (k.startsWith("ssid:")) seen.add(k.substring(5));
        }
        if (seen.isEmpty()) {
            for (String k : vault.keySet()) seen.add(k);
        }
        out.addAll(seen);
        return out;
    }

    // ---- Local JSON Persistence (Aliases, Trusted, Guest Policy) ----
    public Map<String, String> loadAliases() {
        Map<String, Object> raw = MiniJson.parseObject(store.readTextFile("aliases.json"));
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : raw.entrySet()) {
            if (e.getValue() != null) out.put(e.getKey().toUpperCase(Locale.US), String.valueOf(e.getValue()));
        }
        return out;
    }

    public Map<String, String> setAlias(String mac, String alias) {
        String m = mac == null ? "" : mac.trim().toUpperCase(Locale.US);
        String a = alias == null ? "" : alias.trim();
        Map<String, String> map = loadAliases();
        if (a.isEmpty()) map.remove(m);
        else map.put(m, a);
        store.writeTextFile("aliases.json", MiniJson.stringify(map));
        return map;
    }

    @SuppressWarnings("unchecked")
    public List<String> loadTrusted() {
        String txt = store.readTextFile("trusted.json");
        if (txt == null || txt.trim().isEmpty()) return null;
        Object parsed = MiniJson.parse(txt);
        if (!(parsed instanceof List)) return null;
        Set<String> uniq = new LinkedHashSet<>();
        for (Object o : (List<Object>) parsed) {
            if (o != null) uniq.add(String.valueOf(o).trim().toUpperCase(Locale.US));
        }
        return new ArrayList<>(uniq);
    }

    public List<String> saveTrusted(Collection<String> list) {
        Set<String> uniq = new LinkedHashSet<>();
        for (String s : list) {
            if (s != null && !s.trim().isEmpty()) uniq.add(s.trim().toUpperCase(Locale.US));
        }
        List<String> out = new ArrayList<>(uniq);
        store.writeTextFile("trusted.json", MiniJson.stringify(out));
        return out;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> normalizeGuestPolicy(Map<String, Object> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enabled", MiniJson.bool(raw, "enabled", true));
        out.put("blockUdpGames", MiniJson.bool(raw, "blockUdpGames", true));
        out.put("blockHeavyUrls", MiniJson.bool(raw, "blockHeavyUrls", true));
        List<String> urls = new ArrayList<>();
        if (raw != null && raw.get("heavyUrls") instanceof List) {
            Set<String> seen = new LinkedHashSet<>();
            for (Object o : (List<Object>) raw.get("heavyUrls")) {
                if (o == null) continue;
                String u = String.valueOf(o).trim().toLowerCase(Locale.US);
                if (!u.isEmpty() && seen.size() < 20) seen.add(u);
            }
            urls.addAll(seen);
        } else {
            urls.addAll(DEFAULT_HEAVY_URLS);
        }
        out.put("heavyUrls", urls);
        return out;
    }

    public Map<String, Object> loadGuestPolicy() {
        String txt = store.readTextFile("guest_policy.json");
        if (txt == null || txt.trim().isEmpty()) return normalizeGuestPolicy(null);
        return normalizeGuestPolicy(MiniJson.parseObject(txt));
    }

    public Map<String, Object> saveGuestPolicyLocal(Map<String, Object> cfg) {
        Map<String, Object> clean = normalizeGuestPolicy(cfg);
        store.writeTextFile("guest_policy.json", MiniJson.stringify(clean));
        return clean;
    }

    // ---- Serialized ZTE Router Session Wrapper ----
    private <T> T withRouter(RouterProfile prof, RouterAction<T> fn) throws Exception {
        Future<T> fut = routerExec.submit(() -> {
            ZteClient zte = new ZteClient(prof.host, prof.user, prof.protocol);
            zte.login(prof.password);
            try {
                return fn.run(zte);
            } finally {
                zte.logout();
            }
        });
        try {
            return fut.get(35, TimeUnit.SECONDS);
        } catch (ExecutionException ee) {
            Throwable c = ee.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw new RuntimeException(c);
        }
    }

    private static String macSuffix4(String mac) {
        String clean = mac == null ? "" : mac.replaceAll("[^0-9A-Fa-f]", "").toUpperCase(Locale.US);
        return clean.length() >= 4 ? clean.substring(clean.length() - 4) : "0000";
    }

    private static boolean isValidIpv4(String ip) {
        return ip != null && ip.trim().matches("^(\\d{1,3}\\.){3}\\d{1,3}$");
    }

    private static List<Map<String, Object>> parseIpFilterRules(String xml) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, String> h : ZteClient.parseXmlInstances(xml, "OBJ_FWIP_ID")) {
            if (!h.containsKey("_InstID")) continue;
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("id", h.get("_InstID"));
            r.put("name", h.getOrDefault("Name", ""));
            r.put("enable", "1".equals(h.get("Enable")));
            r.put("filterTarget", h.getOrDefault("FilterTarget", "0"));
            r.put("filterIndex", ZteClient.parseIntSafe(h.get("FilterIndex"), 1));
            r.put("ipVersion", h.getOrDefault("IPVersion", "4"));
            r.put("sourceIp", h.getOrDefault("SourceIP", ""));
            r.put("sourceIpMask", h.getOrDefault("SourceIPMask", ""));
            r.put("protocol", h.getOrDefault("Protocol", "17"));
            r.put("minDstPort", ZteClient.parseIntSafe(h.get("MinDstPort"), -1));
            r.put("maxDstPort", ZteClient.parseIntSafe(h.get("MaxDstPort"), -1));
            out.add(r);
        }
        return out;
    }

    private static List<Map<String, Object>> parseParentalRules(String xml) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, String> h : ZteClient.parseXmlInstances(xml, "OBJ_PARENT_CONTROL_ID")) {
            String cid = h.get("ChildId");
            if (cid == null || cid.isEmpty()) continue;
            List<String> urls = new ArrayList<>();
            int cnt = ZteClient.parseIntSafe(h.get("URLCnt"), 0);
            for (int i = 0; i < Math.max(cnt, 55); i++) {
                String u = h.getOrDefault("URL" + i, "").trim();
                if (!u.isEmpty()) urls.add(u);
            }
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("id", h.get("_InstID"));
            r.put("name", h.getOrDefault("Name", ""));
            r.put("mac", cid.toUpperCase(Locale.US));
            r.put("enable", "1".equals(h.get("Enable")));
            r.put("week", ZteClient.parseIntSafe(h.get("Week"), 127));
            r.put("startHour", ZteClient.parseIntSafe(h.get("StartHour"), 0));
            r.put("startMin", ZteClient.parseIntSafe(h.get("StartMin"), 0));
            r.put("endHour", ZteClient.parseIntSafe(h.get("EndHour"), 23));
            r.put("endMin", ZteClient.parseIntSafe(h.get("EndMin"), 59));
            r.put("filterMode", h.getOrDefault("FilterMode", "NotAllowed"));
            r.put("urls", urls);
            out.add(r);
        }
        return out;
    }

    private static List<String[]> kvList(String... pairs) {
        List<String[]> list = new ArrayList<>(pairs.length / 2);
        for (int i = 0; i + 1 < pairs.length; i += 2) list.add(new String[]{pairs[i], pairs[i + 1]});
        return list;
    }

    private static void createIpFilterUdpBlockInSession(ZteClient zte, String name, String ip, List<Map<String, Object>> existing) throws Exception {
        Set<Integer> used = new HashSet<>();
        for (Map<String, Object> r : existing) used.add(MiniJson.num(r, "filterIndex", 1));
        int idx = 1;
        while (used.contains(idx) && idx < 20) idx++;
        String safeName = name.replaceAll("[^a-zA-Z0-9_\\-]", "_");
        if (safeName.length() > 30) safeName = safeName.substring(0, 30);

        zte.loadView("filterCriteria");
        String resp = zte.postData("firewall_ipfilter_lua.lua", kvList(
                "IF_ACTION", "Apply",
                "Enable", "1",
                "_InstID", "-1",
                "Name", safeName,
                "FilterTarget", "0",
                "FilterIndex", String.valueOf(idx),
                "IPVersion", "4",
                "SourceIP", ip,
                "SourceIPMask", ip + "/32",
                "DestIP", "",
                "DestIPMask", "",
                "Protocol", "17",
                "MinSrcPort", "-1",
                "MaxSrcPort", "-1",
                "MinDstPort", "1024",
                "MaxDstPort", "65535",
                "INCViewName", "DEV.IP.IF1",
                "OUTCViewName", "DEV.IP.IF2",
                "DSCP", "-1"
        ));
        String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
        if (!"SUCC".equals(err)) {
            throw new IllegalStateException("Filtro IP UDP falló: " + err);
        }
    }

    private static void deleteIpFilterRuleInSession(ZteClient zte, String id) throws Exception {
        zte.loadView("filterCriteria");
        String resp = zte.postData("firewall_ipfilter_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", id));
        String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
        if (!"SUCC".equals(err)) throw new IllegalStateException("No se pudo eliminar Filtro IP: " + err);
    }

    private static void saveGuestUrlRuleInSession(ZteClient zte, String id, String name, String mac, List<String> urls) throws Exception {
        String[] parts = mac.split(":");
        zte.loadView("parentCtrl");
        List<String[]> fields = kvList(
                "IF_ACTION", "Apply",
                "Enable", "1",
                "_InstID", (id == null || id.isEmpty()) ? "-1" : id,
                "ChildId", mac,
                "Week", "127",
                "Name", name.length() > 28 ? name.substring(0, 28) : name,
                "sub_ChildId0", parts[0],
                "sub_ChildId1", parts[1],
                "sub_ChildId2", parts[2],
                "sub_ChildId3", parts[3],
                "sub_ChildId4", parts[4],
                "sub_ChildId5", parts[5],
                "StartHour", "0",
                "StartMin", "0",
                "EndHour", "23",
                "EndMin", "59",
                "FilterMode", "BlackList",
                "URLCnt", String.valueOf(urls.size())
        );
        for (int i = 0; i < urls.size(); i++) fields.add(new String[]{"URL" + i, urls.get(i)});
        String resp = zte.postData("firewall_parentctrl_lua.lua", fields);
        String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
        if (!"SUCC".equals(err)) throw new IllegalStateException("Regla URL Invitados falló: " + err);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> syncGuestPoliciesInSession(
            ZteClient zte,
            List<Map<String, Object>> clients,
            List<Map<String, Object>> ipfRules,
            List<Map<String, Object>> parentalRules,
            Map<String, Object> policy,
            boolean guestWifiActive
    ) throws Exception {
        List<String> applied = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        List<Map<String, Object>> curIpf = new ArrayList<>(ipfRules);
        List<Map<String, Object>> curPc = new ArrayList<>(parentalRules);
        boolean changed = false;

        boolean active = MiniJson.bool(policy, "enabled", true) && guestWifiActive;
        boolean blockUdp = MiniJson.bool(policy, "blockUdpGames", true);
        boolean blockUrls = MiniJson.bool(policy, "blockHeavyUrls", true);
        List<String> heavyUrls = (List<String>) policy.get("heavyUrls");
        if (heavyUrls == null) heavyUrls = Collections.emptyList();

        List<Map<String, Object>> guestClients = new ArrayList<>();
        Set<String> mainMacs = new HashSet<>();
        Set<String> mainIps = new HashSet<>();
        Set<String> mainSfx = new HashSet<>();
        for (Map<String, Object> c : clients) {
            boolean isG = MiniJson.bool(c, "isGuest", false);
            boolean isMe = MiniJson.bool(c, "isThisPc", false);
            String mac = MiniJson.str(c, "mac", "");
            String ip = MiniJson.str(c, "ip", "");
            if (isG && !isMe) {
                guestClients.add(c);
            } else if (!isG) {
                mainMacs.add(mac);
                if (!ip.isEmpty()) mainIps.add(ip);
                mainSfx.add(macSuffix4(mac));
            }
        }

        // Cleanup stale Guest IPFilter rules
        for (Map<String, Object> r : new ArrayList<>(curIpf)) {
            String rName = MiniJson.str(r, "name", "");
            if (!rName.startsWith("GstAG_")) continue;
            String sfx = rName.substring(6);
            String srcIp = MiniJson.str(r, "sourceIp", "");
            if (!active || !blockUdp || mainIps.contains(srcIp) || mainSfx.contains(sfx)) {
                String rid = MiniJson.str(r, "id", "");
                deleteIpFilterRuleInSession(zte, rid);
                curIpf.removeIf(x -> rid.equals(MiniJson.str(x, "id", "")));
                removed.add(rName);
                changed = true;
            }
        }

        // Cleanup stale Guest URL rules
        for (Map<String, Object> r : new ArrayList<>(curPc)) {
            String rName = MiniJson.str(r, "name", "");
            if (!rName.startsWith("GstURL_")) continue;
            String rMac = MiniJson.str(r, "mac", "");
            if (!active || !blockUrls || heavyUrls.isEmpty() || mainMacs.contains(rMac)) {
                String rid = MiniJson.str(r, "id", "");
                zte.loadView("parentCtrl");
                zte.postData("firewall_parentctrl_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", rid));
                curPc.removeIf(x -> rid.equals(MiniJson.str(x, "id", "")));
                removed.add(rName);
                changed = true;
            }
        }

        if (active) {
            List<String> sortedDesired = new ArrayList<>(heavyUrls);
            Collections.sort(sortedDesired);
            String desiredJoined = String.join("|", sortedDesired);

            for (Map<String, Object> c : guestClients) {
                String mac = MiniJson.str(c, "mac", "");
                String ip = MiniJson.str(c, "ip", "");
                String host = MiniJson.str(c, "host", "");
                String sfx = macSuffix4(mac);

                if (blockUdp && isValidIpv4(ip)) {
                    String rName = "GstAG_" + sfx;
                    List<Map<String, Object>> matching = new ArrayList<>();
                    boolean exactOk = false;
                    for (Map<String, Object> r : curIpf) {
                        if (rName.equals(MiniJson.str(r, "name", ""))) {
                            matching.add(r);
                            if (MiniJson.bool(r, "enable", false)
                                    && ip.equals(MiniJson.str(r, "sourceIp", ""))
                                    && "0".equals(MiniJson.str(r, "filterTarget", ""))
                                    && "17".equals(MiniJson.str(r, "protocol", ""))) {
                                exactOk = true;
                            }
                        }
                    }
                    if (!exactOk) {
                        for (Map<String, Object> st : matching) {
                            String sid = MiniJson.str(st, "id", "");
                            deleteIpFilterRuleInSession(zte, sid);
                            curIpf.removeIf(x -> sid.equals(MiniJson.str(x, "id", "")));
                            changed = true;
                        }
                        if (curIpf.size() < 20) {
                            createIpFilterUdpBlockInSession(zte, rName, ip, curIpf);
                            Map<String, Object> stub = new LinkedHashMap<>();
                            stub.put("id", "pending"); stub.put("name", rName); stub.put("enable", true);
                            stub.put("sourceIp", ip); stub.put("filterTarget", "0"); stub.put("protocol", "17");
                            stub.put("filterIndex", curIpf.size() + 1);
                            curIpf.add(stub);
                            applied.add((host.isEmpty() ? ip : host) + " (UDP Anti-Juegos)");
                            changed = true;
                        }
                    }
                }

                if (blockUrls && !heavyUrls.isEmpty()) {
                    String rName = "GstURL_" + sfx;
                    Map<String, Object> existing = null;
                    for (Map<String, Object> r : curPc) {
                        if (mac.equals(MiniJson.str(r, "mac", "")) && MiniJson.str(r, "name", "").startsWith("GstURL_")) {
                            existing = r; break;
                        }
                    }
                    String existingJoined = "";
                    if (existing != null && existing.get("urls") instanceof List) {
                        List<String> eu = new ArrayList<>();
                        for (Object o : (List<Object>) existing.get("urls")) eu.add(String.valueOf(o).toLowerCase(Locale.US));
                        Collections.sort(eu);
                        existingJoined = String.join("|", eu);
                    }
                    if (existing == null || !MiniJson.bool(existing, "enable", false) || !desiredJoined.equals(existingJoined)) {
                        saveGuestUrlRuleInSession(zte, existing != null ? MiniJson.str(existing, "id", "-1") : "-1", rName, mac, heavyUrls);
                        applied.add((host.isEmpty() ? mac : host) + " (URLs pesadas)");
                        changed = true;
                    }
                }
            }
        }

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("changed", changed);
        res.put("applied", applied);
        res.put("removed", removed);
        return res;
    }

    // ---- 1. Init Payload ----
    public Map<String, Object> getInitInfo() {
        String[] net = detectNetwork(true);
        RouterProfile prof = getActiveProfile(false);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("hasSavedPassword", prof.password != null && !prof.password.isEmpty());
        out.put("currentSsid", net[1]);
        out.put("savedNetworks", getSavedNetworkLabels());
        out.put("localMacs", new ArrayList<>(protectedMacs));
        out.put("aliases", loadAliases());
        out.put("routerHost", prof.host);
        out.put("routerUser", prof.user);
        out.put("routerProtocol", prof.protocol);
        out.put("detectedGateway", detectedGateway());
        return out;
    }

    // ---- 2. Snapshot ----
    public Map<String, Object> getSnapshot() throws Exception {
        RouterProfile prof = requireProfile(true);
        String[] net = detectNetwork(false);
        Set<String> localIps = store.getLocalIpv4Addresses();

        return withRouter(prof, (zte) -> {
            long nowMs = System.currentTimeMillis();

            // Radios & SSIDs
            zte.loadView("wlanBasic");
            String radXml = zte.getData("wlan_wlanbasicadconf_lua.lua");
            List<Map<String, Object>> radios = new ArrayList<>();
            for (Map<String, String> h : ZteClient.parseXmlInstances(radXml, "OBJ_WLANSETTING_ID")) {
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("id", h.get("_InstID"));
                r.put("band", h.getOrDefault("Band", ""));
                r.put("txPower", h.getOrDefault("TxPower", ""));
                r.put("channel", h.getOrDefault("Channel", ""));
                r.put("autoChannel", "1".equals(h.get("AutoChannelEnabled")));
                r.put("bandwidth", h.getOrDefault("BandWidth", ""));
                r.put("standard", h.getOrDefault("Standard", ""));
                r.put("country", h.getOrDefault("CountryCode", ""));
                radios.add(r);
            }

            String ssidXml = zte.getData("wlan_wlansssidconf_lua.lua");
            Map<String, Object> ssids = new LinkedHashMap<>();
            List<String> wantedAps = Arrays.asList("DEV.WIFI.AP1", "DEV.WIFI.AP2", "DEV.WIFI.AP5", "DEV.WIFI.AP6");
            for (Map<String, String> h : ZteClient.parseXmlInstances(ssidXml, "OBJ_WLANAP_ID")) {
                String id = h.get("_InstID");
                if (wantedAps.contains(id)) {
                    Map<String, Object> s = new LinkedHashMap<>();
                    s.put("id", id);
                    s.put("alias", h.getOrDefault("Alias", ""));
                    s.put("essid", h.getOrDefault("ESSID", ""));
                    s.put("enable", "1".equals(h.get("Enable")));
                    s.put("vapIsolation", "1".equals(h.get("VapIsolationEnable")));
                    s.put("hide", "1".equals(h.get("ESSIDHideEnable")));
                    s.put("maxUsers", ZteClient.parseIntSafe(h.get("MaxUserNum"), 32));
                    ssids.put(id, s);
                }
            }

            // Active status & clients
            zte.loadView("localNetStatus");
            String statXml = zte.getData("wlan_wlanstatus_lua.lua");
            Map<String, String[]> drvMap = new HashMap<>();
            for (Map<String, String> h : ZteClient.parseXmlInstances(statXml, "OBJ_WLANCONFIGDRV_ID")) {
                String id = h.get("_InstID");
                if ("DEV.WIFI.AP1".equals(id) || "DEV.WIFI.AP5".equals(id)) {
                    drvMap.put(h.get("WLANViewName"), new String[]{h.get("ChannelInUsed"), h.get("BandWidthInUsed")});
                }
            }
            for (Map<String, Object> r : radios) {
                String[] info = drvMap.get(MiniJson.str(r, "id", ""));
                if (info != null) {
                    r.put("channelInUsed", info[0]);
                    r.put("bwInUsed", info[1]);
                }
            }

            String cliXml = zte.getData("wlan_client_stat_lua.lua");
            List<Map<String, Object>> clients = new ArrayList<>();
            Map<String, String> bandMap = new HashMap<>();
            bandMap.put("DEV.WIFI.AP1", "2.4 GHz");
            bandMap.put("DEV.WIFI.AP2", "2.4 GHz (Inv)");
            bandMap.put("DEV.WIFI.AP3", "2.4 GHz (3)");
            bandMap.put("DEV.WIFI.AP4", "2.4 GHz (4)");
            bandMap.put("DEV.WIFI.AP5", "5 GHz");
            bandMap.put("DEV.WIFI.AP6", "5 GHz (Inv)");
            bandMap.put("DEV.WIFI.AP7", "5 GHz (3)");
            bandMap.put("DEV.WIFI.AP8", "5 GHz (4)");

            for (Map<String, String> h : ZteClient.parseXmlInstances(cliXml, "OBJ_WLAN_AD_ID")) {
                String rawMac = h.get("MACAddress");
                if (rawMac == null || rawMac.isEmpty()) continue;
                String mac = rawMac.toUpperCase(Locale.US);
                String ip = h.getOrDefault("IPAddress", "");
                boolean isMe = (!ip.isEmpty() && localIps.contains(ip));
                if (isMe) protectedMacs.add(mac);

                long txBytes = ZteClient.parseLongSafe(h.get("TXBytes"), 0);
                long rxBytes = ZteClient.parseLongSafe(h.get("RXBytes"), 0);
                long downBps = 0, upBps = 0;
                TrafficSample prev = trafficPrev.get(mac);
                if (prev != null && nowMs > prev.ts) {
                    double dtSec = (nowMs - prev.ts) / 1000.0;
                    if (dtSec > 0.5 && dtSec < 300.0) {
                        if (txBytes >= prev.txBytes) downBps = Math.round(((txBytes - prev.txBytes) * 8.0) / dtSec);
                        if (rxBytes >= prev.rxBytes) upBps = Math.round(((rxBytes - prev.rxBytes) * 8.0) / dtSec);
                    }
                }
                trafficPrev.put(mac, new TrafficSample(txBytes, rxBytes, nowMs));

                String ap = h.getOrDefault("AliasName", "");
                Map<String, Object> c = new LinkedHashMap<>();
                c.put("host", h.getOrDefault("HostName", ""));
                c.put("ip", ip);
                c.put("mac", mac);
                c.put("apId", ap);
                c.put("isGuest", "DEV.WIFI.AP2".equals(ap) || "DEV.WIFI.AP6".equals(ap));
                c.put("band", bandMap.getOrDefault(ap, ap));
                c.put("mode", h.getOrDefault("CurrentMode", ""));
                c.put("bw", h.getOrDefault("BAND", ""));
                c.put("rssi", ZteClient.parseIntSafe(h.get("RSSI"), -99));
                c.put("noise", ZteClient.parseIntSafe(h.get("NOISE"), -99));
                c.put("snr", ZteClient.parseIntSafe(h.get("SNR"), 0));
                c.put("txMbps", Math.round(ZteClient.parseIntSafe(h.get("TxRate"), 0) / 1000.0));
                c.put("rxMbps", Math.round(ZteClient.parseIntSafe(h.get("RxRate"), 0) / 1000.0));
                c.put("downBytes", txBytes);
                c.put("upBytes", rxBytes);
                c.put("downBps", downBps);
                c.put("upBps", upBps);
                c.put("since", h.getOrDefault("ConnectTime", "").replaceFirst("^\\d{4}/\\d{2}/\\d{2}\\s+\\w+\\s+", ""));
                c.put("isThisPc", isMe);
                clients.add(c);
            }

            // Firewall MAC & IP
            zte.loadView("filterCriteria");
            String fwGlobXml = zte.getData("firewall_filterglobal_lua.lua");
            boolean fwEnabled = false;
            String fwTarget = "Discard";
            for (Map<String, String> h : ZteClient.parseXmlInstances(fwGlobXml, "OBJ_FWBASE_ID")) {
                fwEnabled = "1".equals(h.get("MacFilterEnable"));
                fwTarget = h.getOrDefault("MacFilterTarget", "Discard");
            }
            List<Map<String, Object>> fwRules = new ArrayList<>();
            for (Map<String, String> h : ZteClient.parseXmlInstances(zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID")) {
                String sm = h.get("SrcMacAddr");
                if (sm == null || sm.isEmpty()) continue;
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("id", h.get("_InstID"));
                r.put("name", h.getOrDefault("Name", ""));
                r.put("mac", sm.toUpperCase(Locale.US));
                fwRules.add(r);
            }
            List<Map<String, Object>> ipfRules = parseIpFilterRules(zte.getData("firewall_ipfilter_lua.lua"));

            // Parental Control
            zte.loadView("parentCtrl");
            List<Map<String, Object>> parentalRules = parseParentalRules(zte.getData("firewall_parentctrl_lua.lua"));

            // Guest Auto-Sync
            Map<String, Object> guestPolicy = loadGuestPolicy();
            @SuppressWarnings("unchecked")
            Map<String, Object> ap2 = (Map<String, Object>) ssids.get("DEV.WIFI.AP2");
            @SuppressWarnings("unchecked")
            Map<String, Object> ap6 = (Map<String, Object>) ssids.get("DEV.WIFI.AP6");
            boolean guestWifiActive = MiniJson.bool(ap2, "enable", false) || MiniJson.bool(ap6, "enable", false);
            Map<String, Object> guestAutoSync = new LinkedHashMap<>();
            guestAutoSync.put("changed", false);
            guestAutoSync.put("applied", Collections.emptyList());
            guestAutoSync.put("removed", Collections.emptyList());
            try {
                guestAutoSync = syncGuestPoliciesInSession(zte, clients, ipfRules, parentalRules, guestPolicy, guestWifiActive);
                if (MiniJson.bool(guestAutoSync, "changed", false)) {
                    zte.loadView("filterCriteria");
                    ipfRules = parseIpFilterRules(zte.getData("firewall_ipfilter_lua.lua"));
                    zte.loadView("parentCtrl");
                    parentalRules = parseParentalRules(zte.getData("firewall_parentctrl_lua.lua"));
                }
            } catch (Exception ignored) {}

            List<Map<String, Object>> pcFullBlocks = new ArrayList<>();
            for (Map<String, Object> r : parentalRules) {
                if (MiniJson.bool(r, "enable", false)
                        && "NotAllowed".equals(MiniJson.str(r, "filterMode", ""))
                        && MiniJson.num(r, "week", 0) == 127
                        && MiniJson.num(r, "startHour", -1) == 0
                        && MiniJson.num(r, "endHour", -1) == 23) {
                    pcFullBlocks.add(r);
                }
            }

            List<String> trusted = loadTrusted();
            if (trusted == null) {
                List<String> initTrust = new ArrayList<>(protectedMacs);
                for (Map<String, Object> c : clients) initTrust.add(MiniJson.str(c, "mac", ""));
                trusted = saveTrusted(initTrust);
            }

            // Active timers payload
            Map<String, Object> timersOut = new LinkedHashMap<>();
            for (Map.Entry<String, TimerEntry> e : new ArrayList<>(activeTimers.entrySet())) {
                if (e.getValue().expiresAt > nowMs) timersOut.put(e.getKey(), e.getValue().expiresAt);
                else activeTimers.remove(e.getKey());
            }

            // Use primary SSID name as nice label if Android didn't have GPS permission
            @SuppressWarnings("unchecked")
            Map<String, Object> ap1 = (Map<String, Object>) ssids.get("DEV.WIFI.AP1");
            String displaySsid = net[1];
            if (ap1 != null && !MiniJson.str(ap1, "essid", "").isEmpty()) {
                displaySsid = MiniJson.str(ap1, "essid", displaySsid);
            }

            Map<String, Object> snap = new LinkedHashMap<>();
            snap.put("radios", radios);
            snap.put("ssids", ssids);
            snap.put("clients", clients);
            snap.put("fwEnabled", fwEnabled);
            snap.put("fwTarget", fwTarget);
            snap.put("fwRules", fwRules);
            snap.put("ipfRules", ipfRules);
            snap.put("pcRules", pcFullBlocks);
            snap.put("parentalRules", parentalRules);
            snap.put("guestPolicy", guestPolicy);
            snap.put("guestAutoSync", guestAutoSync);
            snap.put("timers", timersOut);
            snap.put("aliases", loadAliases());
            snap.put("trusted", trusted);
            snap.put("localMacs", new ArrayList<>(protectedMacs));
            snap.put("currentSsid", displaySsid);
            snap.put("routerHost", zte.getHost());
            snap.put("routerUser", zte.getUser());
            snap.put("savedNetworks", getSavedNetworkLabels());
            snap.put("timestamp", ZteClient.nowTimeStr());
            return snap;
        });
    }

    // ---- 3. Block / Timed Block / Unblock ----
    private void clearTimer(String macUpper) {
        TimerEntry prev = activeTimers.remove(macUpper);
        if (prev != null && prev.future != null) prev.future.cancel(false);
    }

    public Map<String, Object> blockMac(String mac, String label, int durationMinutes) throws Exception {
        String macUpper = mac == null ? "" : mac.trim().toUpperCase(Locale.US);
        if (!macUpper.matches("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")) {
            throw new IllegalArgumentException("MAC inválida: " + macUpper);
        }
        if (protectedMacs.contains(macUpper)) {
            throw new IllegalStateException("Protección anti-autobloqueo: no puedes bloquear este mismo dispositivo.");
        }
        RouterProfile prof = requireProfile(false);
        String[] parts = macUpper.split(":");
        String safe = (label == null || label.isEmpty() ? "Dev" : label.replaceAll("[^a-zA-Z0-9_]", "_"));
        if (safe.isEmpty()) safe = "Dev";
        if (safe.length() > 18) safe = safe.substring(0, 18);
        String ruleName = "Blk_" + safe + "_" + parts[4] + parts[5];

        Map<String, Object> res = withRouter(prof, (zte) -> {
            List<String> steps = new ArrayList<>();

            // Layer 1: Control Parental
            zte.loadView("parentCtrl");
            boolean pcExists = false;
            for (Map<String, Object> r : parseParentalRules(zte.getData("firewall_parentctrl_lua.lua"))) {
                if (macUpper.equals(MiniJson.str(r, "mac", ""))
                        && MiniJson.bool(r, "enable", false)
                        && "NotAllowed".equals(MiniJson.str(r, "filterMode", ""))
                        && MiniJson.num(r, "week", 0) == 127
                        && MiniJson.num(r, "startHour", -1) == 0
                        && MiniJson.num(r, "endHour", -1) == 23) {
                    pcExists = true; break;
                }
            }
            if (!pcExists) {
                zte.loadView("parentCtrl");
                String rPc = zte.postData("firewall_parentctrl_lua.lua", kvList(
                        "IF_ACTION", "Apply", "Enable", "1", "_InstID", "-1",
                        "ChildId", macUpper, "Week", "127", "Name", ruleName,
                        "sub_ChildId0", parts[0], "sub_ChildId1", parts[1], "sub_ChildId2", parts[2],
                        "sub_ChildId3", parts[3], "sub_ChildId4", parts[4], "sub_ChildId5", parts[5],
                        "StartHour", "0", "StartMin", "0", "EndHour", "23", "EndMin", "59",
                        "FilterMode", "NotAllowed", "URLCnt", "0"
                ));
                String err = ZteClient.parseXmlTag(rPc, "IF_ERRORSTR");
                if (!"SUCC".equals(err)) throw new IllegalStateException("Control Parental falló: " + err);
                steps.add("Control Parental (IPv4+IPv6) OK");
            } else {
                steps.add("Control Parental ya activo");
            }

            // Layer 2: Firewall MAC
            zte.loadView("filterCriteria");
            boolean fwExists = false;
            for (Map<String, String> h : ZteClient.parseXmlInstances(zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID")) {
                if (macUpper.equalsIgnoreCase(h.getOrDefault("SrcMacAddr", ""))) { fwExists = true; break; }
            }
            if (!fwExists) {
                zte.loadView("filterCriteria");
                String rFw = zte.postData("firewall_macfilterv3_lua.lua", kvList(
                        "IF_ACTION", "Apply", "_InstID", "-1",
                        "SrcMacAddr", macUpper, "Protocol", "ALL", "Name", ruleName, "Type", "Route",
                        "sub_SrcMacAddr0", parts[0], "sub_SrcMacAddr1", parts[1], "sub_SrcMacAddr2", parts[2],
                        "sub_SrcMacAddr3", parts[3], "sub_SrcMacAddr4", parts[4], "sub_SrcMacAddr5", parts[5]
                ));
                String err = ZteClient.parseXmlTag(rFw, "IF_ERRORSTR");
                if (!"SUCC".equals(err)) throw new IllegalStateException("Firewall MAC falló: " + err);
                steps.add("Regla FW MAC OK");
            } else {
                steps.add("Regla FW MAC ya activa");
            }

            zte.loadView("filterCriteria");
            String rGlob = zte.postData("firewall_filterglobal_lua.lua", kvList(
                    "IF_ACTION", "Apply", "_InstID", "IGD",
                    "MacFilterEnable", "1", "MacFilterTarget", "Discard",
                    "UrlFilterEnable", "0", "UrlFilterTarget", "0"
            ));
            if (!"SUCC".equals(ZteClient.parseXmlTag(rGlob, "IF_ERRORSTR"))) {
                throw new IllegalStateException("No se pudo activar Lista Negra FW.");
            }
            steps.add("Lista Negra ON");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("mac", macUpper);
            out.put("summary", String.join(" · ", steps));
            return out;
        });

        clearTimer(macUpper);
        if (durationMinutes > 0) {
            long exp = System.currentTimeMillis() + durationMinutes * 60_000L;
            ScheduledFuture<?> f = timerExec.schedule(() -> {
                activeTimers.remove(macUpper);
                try { unblockMacWithProfile(prof, macUpper, false); } catch (Exception ignored) {}
            }, durationMinutes, TimeUnit.MINUTES);
            activeTimers.put(macUpper, new TimerEntry(exp, f));
            res.put("expiresAt", exp);
            res.put("summary", MiniJson.str(res, "summary", "") + " · Auto-desbloqueo en " + durationMinutes + " min");
        }
        return res;
    }

    public Map<String, Object> unblockMac(String mac, boolean unblockAll) throws Exception {
        return unblockMacWithProfile(requireProfile(false), mac, unblockAll);
    }

    private Map<String, Object> unblockMacWithProfile(RouterProfile prof, String mac, boolean unblockAll) throws Exception {
        String macUpper = mac == null ? "" : mac.trim().toUpperCase(Locale.US);
        if (unblockAll) {
            for (String m : new ArrayList<>(activeTimers.keySet())) clearTimer(m);
        } else if (!macUpper.isEmpty()) {
            clearTimer(macUpper);
        }

        return withRouter(prof, (zte) -> {
            int rmPc = 0, rmFw = 0, rmAcl = 0, rmIpf = 0;

            zte.loadView("parentCtrl");
            for (Map<String, Object> r : parseParentalRules(zte.getData("firewall_parentctrl_lua.lua"))) {
                boolean isInstant = "NotAllowed".equals(MiniJson.str(r, "filterMode", ""))
                        && MiniJson.num(r, "week", 0) == 127
                        && MiniJson.num(r, "startHour", -1) == 0
                        && MiniJson.num(r, "endHour", -1) == 23;
                if (unblockAll || (macUpper.equals(MiniJson.str(r, "mac", "")) && isInstant)) {
                    zte.loadView("parentCtrl");
                    zte.postData("firewall_parentctrl_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", MiniJson.str(r, "id", "")));
                    rmPc++;
                }
            }

            zte.loadView("filterCriteria");
            int fwLeft = 0;
            for (Map<String, String> h : ZteClient.parseXmlInstances(zte.getData("firewall_macfilterv3_lua.lua"), "OBJ_MACFILTER_ID")) {
                if (unblockAll || macUpper.equalsIgnoreCase(h.getOrDefault("SrcMacAddr", ""))) {
                    zte.loadView("filterCriteria");
                    zte.postData("firewall_macfilterv3_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", h.get("_InstID")));
                    rmFw++;
                } else fwLeft++;
            }
            if (fwLeft == 0 || unblockAll) {
                zte.loadView("filterCriteria");
                zte.postData("firewall_filterglobal_lua.lua", kvList(
                        "IF_ACTION", "Apply", "_InstID", "IGD",
                        "MacFilterEnable", "0", "MacFilterTarget", "Discard",
                        "UrlFilterEnable", "0", "UrlFilterTarget", "0"
                ));
            }

            zte.loadView("wlanAdvanced");
            int aclLeft = 0;
            for (Map<String, String> h : ZteClient.parseXmlInstances(zte.getData("wlan_macfilterrule_lua.lua"), "OBJ_ACLCFG_ID")) {
                if (unblockAll || macUpper.equalsIgnoreCase(h.getOrDefault("MACAddress", ""))) {
                    zte.loadView("wlanAdvanced");
                    zte.postData("wlan_macfilterrule_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", h.get("_InstID")));
                    rmAcl++;
                } else aclLeft++;
            }
            if ((rmAcl > 0 || unblockAll) && aclLeft == 0) {
                zte.loadView("wlanAdvanced");
                zte.postData("wlan_macfilteraclpolicy_lua.lua", kvList(
                        "IF_ACTION", "Apply", "_InstNum", "8",
                        "_InstID_0", "DEV.WIFI.AP1", "ACLPolicy_0", "Disabled",
                        "_InstID_1", "DEV.WIFI.AP2", "ACLPolicy_1", "Disabled",
                        "_InstID_2", "DEV.WIFI.AP3", "ACLPolicy_2", "Disabled",
                        "_InstID_3", "DEV.WIFI.AP4", "ACLPolicy_3", "Disabled",
                        "_InstID_4", "DEV.WIFI.AP5", "ACLPolicy_4", "Disabled",
                        "_InstID_5", "DEV.WIFI.AP6", "ACLPolicy_5", "Disabled",
                        "_InstID_6", "DEV.WIFI.AP7", "ACLPolicy_6", "Disabled",
                        "_InstID_7", "DEV.WIFI.AP8", "ACLPolicy_7", "Disabled"
                ));
            }

            if (unblockAll) {
                zte.loadView("filterCriteria");
                for (Map<String, Object> r : parseIpFilterRules(zte.getData("firewall_ipfilter_lua.lua"))) {
                    deleteIpFilterRuleInSession(zte, MiniJson.str(r, "id", ""));
                    rmIpf++;
                }
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("summary", "Reglas eliminadas (Parental: " + rmPc + ", FW MAC: " + rmFw + ", IP UDP: " + rmIpf + ", ACL: " + rmAcl + ")");
            return out;
        });
    }

    // ---- 4. Anti-Games IPFilter ----
    public Map<String, Object> toggleAntiGameIp(String ip, String mac, String label, boolean enable) throws Exception {
        String macUpper = mac == null ? "" : mac.trim().toUpperCase(Locale.US);
        String ipTrim = ip == null ? "" : ip.trim();
        if (protectedMacs.contains(macUpper)) {
            throw new IllegalStateException("Protección anti-autobloqueo: no puedes activar Anti-Juegos en este dispositivo.");
        }
        if (!isValidIpv4(ipTrim)) throw new IllegalArgumentException("IP IPv4 inválida: " + ipTrim);

        String sfx = macSuffix4(macUpper.isEmpty() ? ipTrim : macUpper);
        String safe = (label == null || label.isEmpty() ? "Dev" : label.replaceAll("[^a-zA-Z0-9_]", "_"));
        if (safe.isEmpty()) safe = "Dev";
        if (safe.length() > 16) safe = safe.substring(0, 16);
        String ruleName = "AG_" + safe + "_" + sfx;

        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("filterCriteria");
            List<Map<String, Object>> cur = parseIpFilterRules(zte.getData("firewall_ipfilter_lua.lua"));
            List<Map<String, Object>> matching = new ArrayList<>();
            for (Map<String, Object> r : cur) {
                String rn = MiniJson.str(r, "name", "");
                if (ipTrim.equals(MiniJson.str(r, "sourceIp", ""))
                        || (!"0000".equals(sfx) && rn.endsWith("_" + sfx) && (rn.startsWith("AG_") || rn.startsWith("GstAG_")))) {
                    matching.add(r);
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("enable", enable);
            if (enable) {
                boolean already = false;
                for (Map<String, Object> r : matching) {
                    if (MiniJson.bool(r, "enable", false) && ipTrim.equals(MiniJson.str(r, "sourceIp", ""))
                            && "17".equals(MiniJson.str(r, "protocol", "")) && "0".equals(MiniJson.str(r, "filterTarget", ""))) {
                        already = true; break;
                    }
                }
                if (!already) {
                    for (Map<String, Object> st : matching) deleteIpFilterRuleInSession(zte, MiniJson.str(st, "id", ""));
                    createIpFilterUdpBlockInSession(zte, ruleName, ipTrim, cur);
                }
                out.put("summary", "Anti-Juegos UDP 1024–65535 activado para " + (label != null && !label.isEmpty() ? label : ipTrim));
            } else {
                int removed = 0;
                for (Map<String, Object> r : matching) {
                    deleteIpFilterRuleInSession(zte, MiniJson.str(r, "id", ""));
                    removed++;
                }
                out.put("summary", "Anti-Juegos desactivado (" + removed + " regla(s) eliminada(s))");
            }
            return out;
        });
    }

    public Map<String, Object> deleteIpFilterRule(String id) throws Exception {
        return withRouter(requireProfile(false), (zte) -> {
            deleteIpFilterRuleInSession(zte, id);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            return out;
        });
    }

    // ---- 5. Parental Control CRUD ----
    @SuppressWarnings("unchecked")
    public Map<String, Object> saveParentalRule(Map<String, Object> cfg) throws Exception {
        String macUpper = MiniJson.str(cfg, "mac", "").trim().toUpperCase(Locale.US);
        if (!macUpper.matches("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")) throw new IllegalArgumentException("MAC inválida: " + macUpper);
        String filterMode = "BlackList".equals(MiniJson.str(cfg, "filterMode", "")) ? "BlackList" : "NotAllowed";
        if (protectedMacs.contains(macUpper) && "NotAllowed".equals(filterMode)) {
            throw new IllegalStateException("Protección anti-autobloqueo: no puedes programar corte total a este dispositivo.");
        }
        String[] parts = macUpper.split(":");
        String name = MiniJson.str(cfg, "name", "Regla").replaceAll("[^a-zA-Z0-9_\\- ]", "").trim();
        if (name.isEmpty()) name = "Regla";
        if (name.length() > 28) name = name.substring(0, 28);
        int week = Math.max(1, Math.min(127, MiniJson.num(cfg, "week", 127)));
        int sh = Math.max(0, Math.min(23, MiniJson.num(cfg, "startHour", 0)));
        int sm = Math.max(0, Math.min(59, MiniJson.num(cfg, "startMin", 0)));
        int eh = Math.max(0, Math.min(23, MiniJson.num(cfg, "endHour", 23)));
        int em = Math.max(0, Math.min(59, MiniJson.num(cfg, "endMin", 59)));

        List<String> urls = new ArrayList<>();
        if ("BlackList".equals(filterMode) && cfg.get("urls") instanceof List) {
            for (Object o : (List<Object>) cfg.get("urls")) {
                String u = o == null ? "" : String.valueOf(o).trim();
                if (!u.isEmpty() && urls.size() < 20) urls.add(u);
            }
        }
        if ("BlackList".equals(filterMode) && urls.isEmpty()) {
            throw new IllegalArgumentException("Agrega al menos un sitio/URL para bloquear.");
        }
        String finalName = name;
        String instId = MiniJson.str(cfg, "id", "-1");
        boolean en = MiniJson.bool(cfg, "enable", true);

        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("parentCtrl");
            List<String[]> fields = kvList(
                    "IF_ACTION", "Apply", "Enable", en ? "1" : "0", "_InstID", instId.isEmpty() ? "-1" : instId,
                    "ChildId", macUpper, "Week", String.valueOf(week), "Name", finalName,
                    "sub_ChildId0", parts[0], "sub_ChildId1", parts[1], "sub_ChildId2", parts[2],
                    "sub_ChildId3", parts[3], "sub_ChildId4", parts[4], "sub_ChildId5", parts[5],
                    "StartHour", String.valueOf(sh), "StartMin", String.valueOf(sm),
                    "EndHour", String.valueOf(eh), "EndMin", String.valueOf(em),
                    "FilterMode", filterMode, "URLCnt", String.valueOf(urls.size())
            );
            for (int i = 0; i < urls.size(); i++) fields.add(new String[]{"URL" + i, urls.get(i)});
            String resp = zte.postData("firewall_parentctrl_lua.lua", fields);
            String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
            if (!"SUCC".equals(err)) throw new IllegalStateException("No se pudo guardar regla: " + err);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("summary", "Regla '" + finalName + "' guardada (" + filterMode + ")");
            return out;
        });
    }

    public Map<String, Object> deleteParentalRule(String id) throws Exception {
        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("parentCtrl");
            String resp = zte.postData("firewall_parentctrl_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", id));
            if (!"SUCC".equals(ZteClient.parseXmlTag(resp, "IF_ERRORSTR"))) throw new IllegalStateException("No se pudo eliminar regla.");
            Map<String, Object> out = new LinkedHashMap<>(); out.put("ok", true); return out;
        });
    }

    public Map<String, Object> toggleParentalRule(String id, boolean enable) throws Exception {
        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("parentCtrl");
            String resp = zte.postData("firewall_parentctrl_lua.lua", kvList("IF_ACTION", "Apply", "Enable", enable ? "1" : "0", "_InstID", id));
            if (!"SUCC".equals(ZteClient.parseXmlTag(resp, "IF_ERRORSTR"))) throw new IllegalStateException("No se pudo cambiar estado.");
            Map<String, Object> out = new LinkedHashMap<>(); out.put("ok", true); return out;
        });
    }

    // ---- 6. Wi-Fi Radio & Guest Config ----
    public Map<String, Object> updateRadio(Map<String, Object> cfg) throws Exception {
        String id = MiniJson.str(cfg, "id", "");
        if (!"DEV.WIFI.RD1".equals(id) && !"DEV.WIFI.RD2".equals(id)) throw new IllegalArgumentException("Radio inválido.");
        String txPower = MiniJson.str(cfg, "txPower", "");
        if (!Arrays.asList("Maximum", "High", "Medium", "Low").contains(txPower)) throw new IllegalArgumentException("Potencia inválida.");
        String channel = MiniJson.str(cfg, "channel", "Auto");
        String bandwidth = MiniJson.str(cfg, "bandwidth", "");

        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("wlanBasic");
            Map<String, String> cur = null;
            for (Map<String, String> h : ZteClient.parseXmlInstances(zte.getData("wlan_wlanbasicadconf_lua.lua"), "OBJ_WLANSETTING_ID")) {
                if (id.equals(h.get("_InstID"))) { cur = h; break; }
            }
            if (cur == null) throw new IllegalStateException("No se encontró " + id);
            boolean isAuto = "Auto".equals(channel);
            zte.loadView("wlanBasic");
            String resp = zte.postData("wlan_wlanbasicadconf_lua.lua", kvList(
                    "IF_ACTION", "Apply", "_InstID", id,
                    "BasicDataRates", cur.getOrDefault("BasicDataRates", ""),
                    "OpDataRates", cur.getOrDefault("OpDataRates", ""),
                    "11nMode", cur.getOrDefault("11nMode", ""),
                    "GreenField", cur.getOrDefault("GreenField", ""),
                    "AutoChannelEnabled", isAuto ? "1" : "0",
                    "Band", cur.getOrDefault("Band", ""),
                    "Channel", isAuto ? "NULL" : channel,
                    "SideBand", cur.getOrDefault("SideBand", "AboveControlChannel"),
                    "Standard", cur.getOrDefault("Standard", ""),
                    "BandWidth", bandwidth.isEmpty() ? cur.getOrDefault("BandWidth", "") : bandwidth,
                    "AutoChRange", "",
                    "MUMIMOEnable", cur.getOrDefault("MUMIMOEnable", "1"),
                    "SSIDIsolationEnable", cur.getOrDefault("SSIDIsolationEnable", "0"),
                    "SGIEnabled", cur.getOrDefault("SGIEnabled", "0"),
                    "BeaconInterval", cur.getOrDefault("BeaconInterval", "100"),
                    "TxPower", txPower,
                    "PreambleType", cur.getOrDefault("PreambleType", "0")
            ));
            if (!"SUCC".equals(ZteClient.parseXmlTag(resp, "IF_ERRORSTR"))) throw new IllegalStateException("Error guardando radio.");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("summary", cur.getOrDefault("Band", id) + " actualizado (Potencia: " + txPower + ", Canal: " + channel + ")");
            return out;
        });
    }

    public Map<String, Object> toggleGuestWifi(boolean enable) throws Exception {
        String val = enable ? "1" : "0";
        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("wlanBasic");
            String r24 = zte.postData("wlan_wlansssidconf_lua.lua", kvList("IF_ACTION", "Apply", "Enable", val, "_InstID", "DEV.WIFI.AP2"));
            if (!"SUCC".equals(ZteClient.parseXmlTag(r24, "IF_ERRORSTR"))) throw new IllegalStateException("Error cambiando Invitados 2.4 GHz");
            zte.loadView("wlanBasic");
            String r5 = zte.postData("wlan_wlansssidconf_lua.lua", kvList("IF_ACTION", "Apply", "Enable", val, "_InstID", "DEV.WIFI.AP6"));
            if (!"SUCC".equals(ZteClient.parseXmlTag(r5, "IF_ERRORSTR"))) throw new IllegalStateException("Error cambiando Invitados 5 GHz");

            if (!enable) {
                zte.loadView("filterCriteria");
                for (Map<String, Object> r : parseIpFilterRules(zte.getData("firewall_ipfilter_lua.lua"))) {
                    if (MiniJson.str(r, "name", "").startsWith("GstAG_")) deleteIpFilterRuleInSession(zte, MiniJson.str(r, "id", ""));
                }
                zte.loadView("parentCtrl");
                for (Map<String, Object> r : parseParentalRules(zte.getData("firewall_parentctrl_lua.lua"))) {
                    if (MiniJson.str(r, "name", "").startsWith("GstURL_")) {
                        zte.loadView("parentCtrl");
                        zte.postData("firewall_parentctrl_lua.lua", kvList("IF_ACTION", "Delete", "_InstID", MiniJson.str(r, "id", "")));
                    }
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true); out.put("enable", enable);
            return out;
        });
    }

    public Map<String, Object> saveGuestConfig(Map<String, Object> cfg) throws Exception {
        String essid = MiniJson.str(cfg, "essid", "").trim();
        String passphrase = MiniJson.str(cfg, "passphrase", "");
        if (essid.isEmpty() || essid.length() > 32) throw new IllegalArgumentException("El SSID debe tener entre 1 y 32 caracteres.");
        if (!passphrase.isEmpty() && (passphrase.length() < 8 || passphrase.length() > 63)) {
            throw new IllegalArgumentException("La contraseña WPA2 debe tener entre 8 y 63 caracteres.");
        }
        String enVal = MiniJson.bool(cfg, "enable", true) ? "1" : "0";
        String vapIso = MiniJson.bool(cfg, "vapIsolation", true) ? "1" : "0";

        return withRouter(requireProfile(false), (zte) -> {
            String[][] targets = {{"DEV.WIFI.AP2", "DEV.WIFI.AP2.PSK1", "1"}, {"DEV.WIFI.AP6", "DEV.WIFI.AP6.PSK1", "0"}};
            for (String[] t : targets) {
                zte.loadView("wlanBasic");
                List<String[]> fields = kvList(
                        "IF_ACTION", "Apply", "Enable", enVal, "_InstID", t[0],
                        "_WEPCONIG", "N", "_PSKCONIG", passphrase.isEmpty() ? "N" : "Y",
                        "BeaconType", "11i", "WEPAuthMode", "None",
                        "WPAAuthMode", "PSKAuthentication", "11iAuthMode", "PSKAuthentication",
                        "WPAEncryptType", "TKIPandAESEncryption", "11iEncryptType", "AESEncryption",
                        "_InstID_PSK", t[1], "ESSID", essid, "ESSIDHideEnable", "0",
                        "EncryptionType", "WPA2-PSK-AES", "VapIsolationEnable", vapIso, "MaxUserNum", "32"
                );
                if ("1".equals(t[2])) fields.add(new String[]{"SSIDSync", "1"});
                if (!passphrase.isEmpty()) {
                    String k = ZteClient.randomDigits(16);
                    String iv = ZteClient.randomDigits(16);
                    fields.add(new String[]{"KeyPassphrase", ZteClient.encodeParaValue(passphrase, k, iv)});
                    fields.add(new String[]{"encode", zte.asyEncode(k + "+" + iv)});
                }
                String resp = zte.postData("wlan_wlansssidconf_lua.lua", fields);
                String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
                if (!"SUCC".equals(err)) throw new IllegalStateException("Error guardando " + t[0] + ": " + err);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true); out.put("essid", essid); out.put("enable", "1".equals(enVal));
            out.put("summary", "Red de invitados '" + essid + "' guardada en 2.4 + 5 GHz" + (passphrase.isEmpty() ? "." : " con nueva contraseña."));
            return out;
        });
    }

    // ---- 7. GPON Fiber, WAN & System Health + Reboot ----
    public Map<String, Object> getHealth() throws Exception {
        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("ponopticalinfo");
            String optXml = zte.getData("optical_info_lua.lua");
            Map<String, String> opt = firstOrEmpty(ZteClient.parseXmlInstances(optXml, "OBJ_PON_OPTICALPARA_ID"));
            Map<String, String> los = firstOrEmpty(ZteClient.parseXmlInstances(optXml, "OBJ_LOS_INFO_ID"));
            Map<String, String> reg = firstOrEmpty(ZteClient.parseXmlInstances(optXml, "OBJ_GPONREGSTATUS_ID"));
            Map<String, String> ponTime = firstOrEmpty(ZteClient.parseXmlInstances(optXml, "OBJ_PON_POWERONTIME_ID"));

            zte.loadView("statusMgr");
            String sysXml = zte.getData("devmgr_statusmgr_lua.lua");
            Map<String, String> dev = firstOrEmpty(ZteClient.parseXmlInstances(sysXml, "OBJ_DEVINFO_ID"));
            Map<String, String> cpu = firstOrEmpty(ZteClient.parseXmlInstances(sysXml, "OBJ_CPUMEMUSAGE_ID"));
            Map<String, String> pwr = firstOrEmpty(ZteClient.parseXmlInstances(sysXml, "OBJ_POWERONTIME_ID"));

            zte.loadView("ethWanStatus");
            String wanXml = zte.getData("wan_internetstatus_lua.lua&TypeUplink=2&pageType=1");
            Map<String, String> wan = firstOrEmpty(ZteClient.parseXmlInstances(wanXml, "ID_WAN_COMFIG"));

            List<Integer> cores = new ArrayList<>();
            for (String k : new String[]{"CpuUsage1", "CpuUsage2", "CpuUsage3", "CpuUsage4"}) {
                if (cpu.containsKey(k)) cores.add(ZteClient.parseIntSafe(cpu.get(k), 0));
            }
            int cpuAvg = 0;
            if (!cores.isEmpty()) {
                int sum = 0; for (int v : cores) sum += v;
                cpuAvg = Math.round((float) sum / cores.size());
            }

            Map<String, Object> ponMap = new LinkedHashMap<>();
            ponMap.put("rxPower", ZteClient.parseDoubleSafe(opt.get("RxPower"), -30.0));
            ponMap.put("txPower", ZteClient.parseDoubleSafe(opt.get("TxPower"), 0.0));
            ponMap.put("tempC", ZteClient.parseDoubleSafe(opt.get("Temp"), 0.0));
            ponMap.put("voltV", ZteClient.parseDoubleSafe(opt.get("Volt"), 0.0) / 1000.0);
            ponMap.put("currentMa", ZteClient.parseDoubleSafe(opt.get("Current"), 0.0));
            ponMap.put("regStatus", ZteClient.parseIntSafe(reg.get("RegStatus"), 0));
            ponMap.put("los", "1".equals(los.get("LosInfo")));
            ponMap.put("ponUptimeSec", ZteClient.parseIntSafe(ponTime.get("PONOnTime"), 0));

            Map<String, Object> sysMap = new LinkedHashMap<>();
            sysMap.put("model", dev.getOrDefault("ModelName", "ZXHN F670L1FXS"));
            sysMap.put("manufacturer", dev.getOrDefault("ManuFacturer", "ZTE"));
            sysMap.put("firmware", dev.getOrDefault("SoftwareVer", ""));
            sysMap.put("hardware", dev.getOrDefault("HardwareVer", ""));
            sysMap.put("serial", dev.getOrDefault("SerialNumber", ""));
            sysMap.put("cpuAvg", cpuAvg);
            sysMap.put("cpuCores", cores);
            sysMap.put("memUsage", ZteClient.parseIntSafe(cpu.get("MemUsage"), 0));
            sysMap.put("uptimeSec", ZteClient.parseIntSafe(pwr.get("PowerOnTime"), 0));

            List<String> dns4 = new ArrayList<>();
            for (String d : new String[]{wan.get("DNS1"), wan.get("DNS2")}) {
                if (d != null && !d.isEmpty() && !"0.0.0.0".equals(d)) dns4.add(d);
            }
            List<String> dns6 = new ArrayList<>();
            for (String d : new String[]{wan.get("Dns1v6"), wan.get("Dns2v6")}) {
                if (d != null && !d.isEmpty() && !"::".equals(d)) dns6.add(d);
            }
            String pd = wan.getOrDefault("Pd", "");
            Map<String, Object> wanMap = new LinkedHashMap<>();
            wanMap.put("status4", wan.getOrDefault("ConnStatus", "Unknown"));
            wanMap.put("status6", wan.getOrDefault("ConnStatus6", "Unknown"));
            wanMap.put("ip4", wan.getOrDefault("IPAddress", ""));
            wanMap.put("gateway4", wan.getOrDefault("GateWay", ""));
            wanMap.put("ip6", wan.getOrDefault("Gua1", ""));
            wanMap.put("prefix6", pd.isEmpty() ? "" : pd + "/" + wan.getOrDefault("PdLen", "64"));
            wanMap.put("dns4", dns4);
            wanMap.put("dns6", dns6);
            wanMap.put("txBytes", ZteClient.parseLongSafe(wan.get("TxBytes"), 0));
            wanMap.put("rxBytes", ZteClient.parseLongSafe(wan.get("RxBytes"), 0));
            wanMap.put("uptimeSec", ZteClient.parseIntSafe(wan.get("UpTime"), 0));

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("pon", ponMap);
            out.put("system", sysMap);
            out.put("wan", wanMap);
            out.put("timestamp", ZteClient.nowTimeStr());
            return out;
        });
    }

    public Map<String, Object> rebootRouter() throws Exception {
        return withRouter(requireProfile(false), (zte) -> {
            zte.loadView("rebootAndReset");
            String resp = zte.postData("devmgr_restartmgr_lua.lua", kvList("IF_ACTION", "Restart"));
            String err = ZteClient.parseXmlTag(resp, "IF_ERRORSTR");
            if (!err.isEmpty() && !"SUCC".equals(err)) throw new IllegalStateException("Error al reiniciar: " + err);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true); out.put("summary", "Orden de reinicio enviada al router.");
            return out;
        });
    }

    private static Map<String, String> firstOrEmpty(List<Map<String, String>> list) {
        return (list != null && !list.isEmpty()) ? list.get(0) : Collections.emptyMap();
    }
}
