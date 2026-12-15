# ping-reaper

A zero-dependency Windows & Android control panel for **ZTE GPON routers** (`ZXHN F670L / F670L1FXS / F680 / F6600P` — Telmex Infinitum, Totalplay, Megacable, and other ZTE Lua/XML firmwares), built with pure Node.js (Windows) and native Java (Android). It replaces the router's slow legacy web interface with a fast app window offering real-time device monitoring, dual-stack internet cutoffs, guest anti-gaming rules, schedules, Wi-Fi QR sharing, automatic RSA key & HTTPS/HTTP detection, and live GPON fiber telemetry.

![ping-reaper Devices Dashboard](docs/01-devices.png)

---

## Screenshots

<details>
<summary><strong>Schedules, URL Filtering & Active Firewall Rules</strong></summary>

![Schedules and URL Filtering](docs/02-schedules-urls.png)

</details>

<details open>
<summary><strong>Wi-Fi Radios, Dual-Band Guest Network, QR & Guest Anti-Gaming Mode</strong></summary>

![Wi-Fi, Guest Network, QR and Anti-Gaming Mode](docs/03-wifi-guest-antigame.png)

</details>

<details>
<summary><strong>GPON Fiber Optical Diagnostics, CPU/RAM & Dual-Stack WAN</strong></summary>

![GPON Fiber and Router Health](docs/04-gpon-health.png)

</details>

---

## Features

### 1. Real-Time Device Management
- **Live client monitor (8 s polling):** Displays IP, MAC, band (`2.4 GHz`, `5 GHz`, or `Guest`), RSSI/SNR signal quality, link rate, and live per-device throughput (`Mbps` down/up).
- **1-click IPv4 + IPv6 kill switch:** Combines Parental Control (`NotAllowed`) and MAC Firewall (`Discard`) rules to cut both IPv4 and IPv6 traffic immediately.
- **Timed internet pause:** Temporarily block any device for `5m`, `15m`, `30m`, `1h`, or `2h` with a live countdown and automatic unblock.
- **Per-device Anti-Gaming toggle:** Creates an IP Firewall rule dropping outbound high UDP ports (`1024-65535`) to disrupt online multiplayer games while keeping messaging and web browsing intact.
- **Unknown device alerts:** Mark trusted devices and get notified when an unrecognized MAC joins the network.
- **Local aliases & anti-self-block:** Assign custom names to devices locally; the host PC's own MAC addresses are protected from accidental lockouts.

### 2. Schedules & URL Filtering
- Create router-native Parental Control rules scoped by day of week and time window.
- Block specific domains (blacklist mode, up to 20 domains per rule) or schedule full internet cutoffs.
- View, pause, resume, or delete active Parental Control and IP Firewall rules from a single list.

### 3. Wi-Fi Radios, Guest Network, Anti-Gaming Mode & QR
- **2.4 GHz & 5 GHz radio tuning:** Configure transmit power (`Maximum`, `High`, `Medium`, `Low`), channel (including non-DFS UNII-3 channels `149-161` on 5 GHz), and channel width.
- **Dual-band Guest Wi-Fi (`SSID2` on `AP2` + `AP6`):** Enable, disable, rename, enable client isolation (`VapIsolation`), and update WPA2-AES passphrases across both bands simultaneously using the firmware's AES-256-CBC + RSA payload encryption so Band Steering does not disconnect dual-band clients.
- **Guest Anti-Gaming & Lightweight-Only Mode:**
  - Automatically detects clients connected to the Guest Wi-Fi (`AP2` / `AP6`) and applies two router-level restrictions:
    1. **IP Firewall UDP `1024-65535` Drop:** Blocks high-port UDP multiplayer gaming traffic while leaving DNS (`53`) and standard HTTP/HTTPS (`80`/`443`) untouched.
    2. **Heavy-Platform URL Blacklist:** Customizable list of gaming and high-bandwidth streaming domains (e.g., Roblox, Steam, Epic Games, Riot, Garena, Twitch, Netflix, TikTok, Disney+, Prime Video, Max).
  - Main Wi-Fi clients remain completely unrestricted. Rules are automatically removed if a device switches back to the main SSID or when Guest Wi-Fi is disabled.
- **Zero-dependency QR generator:** Generates standard `WIFI:` ISO/IEC 18004 SVG QR codes for instant scanning or `.svg` export.

### 4. GPON Fiber, WAN & System Health
- Live GPON optical diagnostics: RX/TX optical power (`dBm`), transceiver temperature, voltage, laser bias current, and OLT registration state (`O5`).
- Router CPU usage, RAM utilization, uptime, hardware/firmware version, and serial number.
- Dual-stack WAN status (IPv4 address/gateway, delegated IPv6 prefix, DNS servers, and total WAN counters).
- Confirmed remote router reboot.

---

## Requirements

- **Windows 10 / 11**
- **Node.js 18+** ([nodejs.org](https://nodejs.org/))
- **Google Chrome** or **Microsoft Edge** (launched in `--app` mode for a frameless window)
- Supported router: **ZTE ZXHN F670L / F670L1FXS** (Telmex Infinitum firmware at `https://192.168.1.254/`)

No `npm install` is required. The backend uses only built-in Node.js modules (`http`, `https`, `crypto`, `fs`, `os`, `child_process`).

---

## Quick Start

1. Clone the repository:
   ```bash
   git clone https://github.com/moyetes800-crypto/ping-reaper.git
   cd ping-reaper
   ```
2. Run **`Abrir_Control_WiFi.bat`** (or double-click **`launch.vbs`** to launch without a console window).
3. On first launch, enter your router's **Gateway IP** (auto-detected, e.g. `192.168.1.254` or `192.168.1.1`), **username** (e.g. `TELMEX`, `admin`, `user`, `root`), and **password**. Both the router's RSA public key and HTTP/HTTPS transport are detected automatically.
4. The password is stored locally in a per-SSID encrypted **Windows DPAPI** vault (`creds_vault.dpapi`, scoped to the current Windows user), so switching between multiple Wi-Fi networks automatically selects the matching saved router password without overwriting others.

### Optional Environment Variables
Override the default router gateway or username if needed:
```powershell
$env:ZTE_HOST = "192.168.1.254"
$env:ZTE_USER = "TELMEX"
node server.js
```

---

## Android App (.apk)

`ping-reaper` also includes a standalone native **Android app** (under `android/`, built automatically via GitHub Actions) that runs independently on your phone without requiring a PC or Termux:

1. Download **`ping-reaper-android.apk`** from the [Latest Android Release](https://github.com/moyetes800-crypto/ping-reaper/releases/tag/android-latest).
2. Install the APK on Android 8.0+ (allow installing from your browser/files app when prompted).
3. Connect to your ZTE Wi-Fi and sign in once — passwords are stored in a **hardware-backed Android KeyStore AES-256-GCM vault** keyed automatically per Wi-Fi network (with TLS certificate fingerprint fallback if Location/GPS is off).

---

## iOS Support (iPhone / iPad)

Two options are included for iOS users:

1. **Native iOS App (`.ipa`, standalone without PC):**
   - Download **`ping-reaper-ios.ipa`** from the [Latest iOS Release](https://github.com/moyetes800-crypto/ping-reaper/releases/tag/ios-latest) (built automatically via GitHub Actions on `macos-latest` in pure Swift + Keychain).
   - Install onto your iPhone/iPad using **AltStore**, **SideStore**, **Sideloadly**, or **TrollStore** (no paid Apple Developer account required).
2. **Safari PWA Mode from Windows (zero sideloading, never expires):**
   - In the Windows desktop app, open **Wi-Fi, Invitados y QR** and enable **Acceso desde iPhone / Safari (PWA en tu Wi-Fi)**.
   - Scan the generated QR code from Safari on iPhone and tap **Share → Add to Home Screen** for a full-screen native-feeling app while your PC is running.

---

## Security & Privacy

- **Localhost-only API:** The embedded HTTP server binds strictly to `127.0.0.1` on an ephemeral port and authenticates every API request with a per-launch random `X-App-Token` header.
- **Per-SSID encrypted credentials:** `creds_vault.dpapi` uses `[Security.Cryptography.ProtectedData]` (`CurrentUser`) to store credentials keyed by Windows Wi-Fi SSID. Passwords are never saved in plaintext and switching networks never overwrites your home router credentials.
- **Clean router sessions:** Authenticates with SHA-256 challenge hashing and RSA request integrity headers (`Check`), and logs out cleanly (`logout_entry`) after every operation to avoid locking the router's single admin session.
- **Ignored local state:** `cred.dpapi`, `creds_vault.dpapi`, `aliases.json`, `trusted.json`, `guest_policy.json`, and `.ui_profile/` are excluded via `.gitignore`.

---

## Project Structure

| File | Description |
|---|---|
| `server.js` | Pure Node.js backend: ZTE HTTPS XML/Lua client, RSA/AES-256 request signing, DPAPI storage, and local REST API. |
| `index.html` | 4-tab dark UI, pure-JS ISO-18004 SVG QR generator, and live polling controller. |
| `launch.vbs` | Silent Windows launcher (hides the Node.js console window). |
| `Abrir_Control_WiFi.bat` | Quick-start batch wrapper. |
| `app_icon.png` / `app_icon.ico` | Custom desktop shortcut, Android mipmap, and iOS AppIcon. |
| `android/` | Native Android Gradle app (Java 17, KeyStore multi-Wi-Fi vault). |
| `ios/` | Native iOS XcodeGen app (Swift 5, WKWebView bridge, Keychain vault). |
| `docs/Documentacion_Completa_PingReaper.pdf` | Full Spanish technical and functional documentation PDF (architecture, RF notes, multi-platform design, API reference). |

---

## Disclaimer

This tool is intended strictly for managing your own home network and authorized devices. Use responsibly and in accordance with local laws.

## License

Released under the [MIT License](LICENSE).
