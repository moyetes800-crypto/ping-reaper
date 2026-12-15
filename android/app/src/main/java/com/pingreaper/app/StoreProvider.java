package com.pingreaper.app;

import java.util.Map;
import java.util.Set;

/** Storage & platform interface decoupled from Android SDK for clean unit/javac checking. */
public interface StoreProvider {
    Map<String, String> loadVault();
    void saveVault(Map<String, String> vault);

    String readTextFile(String name);
    void writeTextFile(String name, String content);

    /** Returns current Wi-Fi SSID if available, or null when unavailable/no Location permission. */
    String getWifiSsid();

    /** Returns active IPv4 default gateway (e.g. 192.168.1.254 or 192.168.1.1), or null if unknown. */
    String getDefaultGateway();

    /** Returns local non-loopback IPv4 addresses of this phone (for anti-self-block). */
    Set<String> getLocalIpv4Addresses();

    /** Reads bundled UI asset (index.html / app_icon.png). */
    byte[] readAsset(String assetPath) throws Exception;
}
