package com.pingreaper.app;

import android.content.Context;
import android.net.DhcpInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.*;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.*;

/**
 * Android implementation of StoreProvider using hardware-backed Android KeyStore (AES-256-GCM)
 * for the multi-network credential vault.
 */
public final class AndroidStoreProvider implements StoreProvider {
    private static final String KEY_ALIAS = "ping_reaper_vault_key_v1";
    private static final String VAULT_FILE = "creds_vault.enc";
    private final Context appCtx;

    public AndroidStoreProvider(Context context) {
        this.appCtx = context.getApplicationContext();
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    @Override
    public Map<String, String> loadVault() {
        Map<String, String> out = new LinkedHashMap<>();
        File f = new File(appCtx.getFilesDir(), VAULT_FILE);
        if (!f.exists()) return out;
        try {
            String raw = readFileString(f);
            if (raw == null || raw.isEmpty()) return out;
            String[] parts = raw.trim().split(":", 2);
            if (parts.length != 2) return out;
            byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
            byte[] ct = Base64.decode(parts[1], Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(128, iv));
            String json = new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
            Map<String, Object> parsed = MiniJson.parseObject(json);
            for (Map.Entry<String, Object> e : parsed.entrySet()) {
                if (e.getValue() != null) out.put(e.getKey(), String.valueOf(e.getValue()));
            }
        } catch (Exception ignored) {}
        return out;
    }

    @Override
    public void saveVault(Map<String, String> vault) {
        File f = new File(appCtx.getFilesDir(), VAULT_FILE);
        if (vault == null || vault.isEmpty()) {
            if (f.exists()) f.delete();
            return;
        }
        try {
            String json = MiniJson.stringify(vault);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
            String encoded = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
            writeFileString(f, encoded);
        } catch (Exception ignored) {}
    }

    @Override
    public String readTextFile(String name) {
        File f = new File(appCtx.getFilesDir(), name);
        return f.exists() ? readFileString(f) : "";
    }

    @Override
    public void writeTextFile(String name, String content) {
        File f = new File(appCtx.getFilesDir(), name);
        writeFileString(f, content == null ? "" : content);
    }

    @Override
    @SuppressWarnings("deprecation")
    public String getWifiSsid() {
        try {
            WifiManager wm = (WifiManager) appCtx.getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            WifiInfo info = wm.getConnectionInfo();
            if (info == null) return null;
            String ssid = info.getSSID();
            if (ssid == null) return null;
            if (ssid.startsWith("\"") && ssid.endsWith("\"") && ssid.length() >= 2) {
                ssid = ssid.substring(1, ssid.length() - 1);
            }
            if (ssid.isEmpty() || "<unknown ssid>".equalsIgnoreCase(ssid)) return null;
            return ssid;
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public String getDefaultGateway() {
        try {
            WifiManager wm = (WifiManager) appCtx.getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            DhcpInfo dhcp = wm.getDhcpInfo();
            if (dhcp == null || dhcp.gateway == 0) return null;
            int g = dhcp.gateway;
            return (g & 0xff) + "." + ((g >> 8) & 0xff) + "." + ((g >> 16) & 0xff) + "." + ((g >> 24) & 0xff);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public Set<String> getLocalIpv4Addresses() {
        Set<String> ips = new HashSet<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        String hostAddr = a.getHostAddress();
                        if (hostAddr != null && !hostAddr.isEmpty()) ips.add(hostAddr);
                    }
                }
            }
        } catch (Exception ignored) {}
        return ips;
    }

    @Override
    public byte[] readAsset(String assetPath) throws Exception {
        try (InputStream is = appCtx.getAssets().open(assetPath);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toByteArray();
        }
    }

    private static String readFileString(File f) {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toString("UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static void writeFileString(File f, String content) {
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {}
    }
}
