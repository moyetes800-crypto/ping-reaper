# ⚡ ping-reaper — Panel de Control Wi-Fi para ZTE ZXHN F670L (Telmex)

Panel de escritorio ligero para **Windows** construido en **Node.js puro (cero dependencias externas)** que reemplaza la lenta interfaz web del módem **ZTE ZXHN F670L1FXS** (Telmex Infinitum) por una app moderna en modo ventana nativa, con control real en tiempo real sobre dispositivos, red de invitados, horarios, filtros anti-juegos y telemetría de fibra óptica GPON.

---

## ✨ Funciones Principales

### 1. 📱 Control de Dispositivos en Tiempo Real
- **Lista en vivo (auto-actualización cada 8 s):** muestra IP, MAC, banda (`2.4 GHz` / `5 GHz` / `Invitados`), señal RSSI/SNR, velocidad de enlace y **consumo de tráfico en vivo (`↓ Mbps` / `↑ Mbps`)** con barra relativa.
- **Corte real de internet (IPv4 + IPv6) en 1 clic:** combina **Control Parental (`NotAllowed`)** + **Firewall MAC (`Discard`)** para cortar tanto IPv4 como IPv6 al instante sin dejar tráfico residual.
- **Temporizador de pausa (`⏱`):** pausa el internet de cualquier dispositivo por `5m`, `15m`, `30m`, `1h` o `2h` con cuenta regresiva en vivo y auto-desbloqueo automático.
- **Botón Anti-Juegos por dispositivo (`🎮`):** bloquea puertos altos UDP (`1024–65535`) en el Firewall IP del módem para cortar partidas online manteniendo WhatsApp y navegación web.
- **Alerta de intrusos:** marca tus dispositivos de confianza (`★`) y recibe alerta instantánea si se conecta un equipo desconocido.
- **Apodos locales y protección anti-autobloqueo:** asigna nombres amigables a cada MAC; tu propia PC queda protegida automáticamente contra bloqueos accidentales.

### 2. 📅 Horarios y Bloqueo de Sitios / URLs
- Crea reglas programadas por **días de la semana y rangos de horario** directamente en el módem ZTE.
- Bloqueo por lista negra de dominios (presets de 1 clic para YouTube, TikTok, Instagram, Facebook, Netflix, Roblox, Twitch, X, etc.) o corte total por horario.
- Visualiza, pausa o elimina reglas activas tanto de Control Parental como de Firewall IP Anti-Juegos.

### 3. 📡 Wi-Fi, Red de Invitados, QR y Modo Anti-Juegos
- **Ajuste de Radios 2.4 GHz y 5 GHz:** cambia potencia de transmisión (`Máximo / Alta / Medio / Baja`), canal (incluyendo canales UNII-3 `149–161` sin DFS en 5 GHz) y ancho de banda.
- **Red de Invitados Dual-Band (`SSID2` en `AP2` + `AP6`):** enciende, apaga y personaliza nombre SSID, aislamiento de clientes (`VapIsolation`) y contraseña WPA2-AES (cifrada con AES-256-CBC + RSA tal como exige el firmware ZTE) en ambas bandas simultáneamente para evitar desconexiones por Band Steering.
- **🎮 Modo Invitados: Anti-Juegos y Solo Plataformas Ligeras:**
  - Detecta automáticamente a cualquier dispositivo conectado a la **Red de Invitados (`AP2` / `AP6`)** y le aplica en el módem:
    1. **Firewall IP UDP `1024–65535` (Descartar):** corta juegos online (Free Fire, COD, Fortnite, Warzone, PUBG, Roblox, Valorant, FIFA, Minecraft, etc.) dejando intactos WhatsApp, DNS y navegación web.
    2. **Bloqueo de plataformas pesadas (URLs):** lista personalizable con chips de 1 clic (Roblox, Steam, Epic, Riot, Garena, Twitch, Netflix, TikTok, Disney+, Prime Video, Max, etc.).
  - Tu red principal queda 100% libre y, si un dispositivo regresa a la red principal o apagas la red de invitados, sus reglas de invitado se limpian automáticamente.
- **Generador de Código QR (SVG sin librerías):** genera códigos QR estándar `WIFI:` listos para escanear desde iPhone/Android o descargar en `.svg`.

### 4. 🌐 Salud de Fibra Óptica (GPON), WAN y Mantenimiento
- Lectura en vivo de potencia óptica **RX / TX (dBm)**, temperatura del transceptor, voltaje, corriente láser y estado de registro GPON (`O5`).
- Uso de **CPU**, **Memoria RAM**, tiempo encendido (*uptime*), versión de firmware y modelo.
- Estado **WAN dual-stack IPv4 + IPv6** (IP pública, gateway, prefijo delegado, DNS y tráfico total).
- Reinicio remoto seguro del módem con confirmación.

---

## 🛠️ Requisitos

- **Windows 10 / 11**
- **Node.js v18+** ([nodejs.org](https://nodejs.org/))
- **Google Chrome** o **Microsoft Edge** instalado (usado en modo `--app` para ventana limpia)
- Módem compatible **ZTE ZXHN F670L / F670L1FXS** (firmware Telmex Infinitum en `https://192.168.1.254/`)

> **Cero `npm install`:** todo funciona únicamente con módulos nativos de Node.js (`http`, `https`, `crypto`, `fs`, `os`, `child_process`).

---

## 🚀 Instalación y Uso

1. Clona o descarga este repositorio:
   ```bash
   git clone https://github.com/moyetes800-crypto/ping-reaper.git
   cd ping-reaper
   ```
2. Ejecuta **`Abrir_Control_WiFi.bat`** (o haz doble clic en **`launch.vbs`** para abrir sin ventana negra de consola).
3. En el primer arranque, ingresa la contraseña de administrador de tu módem (usuario `TELMEX`, normalmente la clave WPA impresa en la etiqueta del módem).
4. La contraseña se guarda cifrada localmente con **Windows DPAPI** (`cred.dpapi`, vinculada únicamente a tu usuario de Windows).

### Variables de entorno opcionales
Si tu módem usa otra IP o usuario:
```powershell
$env:ZTE_HOST = "192.168.1.254"
$env:ZTE_USER = "TELMEX"
node server.js
```

---

## 🔒 Seguridad y Privacidad

- **Solo red local (`127.0.0.1`):** el servidor web interno escucha exclusivamente en `localhost` en un puerto efímero y valida un token aleatorio por sesión (`X-App-Token`).
- **Cifrado de credenciales:** `cred.dpapi` usa `[Security.Cryptography.ProtectedData]` (`CurrentUser`). Ninguna contraseña se guarda en texto plano.
- **Sesión limpia:** cada operación inicia sesión con firma SHA-256 + verificación de integridad RSA (`Check`) y cierra sesión (`logout_entry`) al terminar para no bloquear el acceso web del router.
- **Archivos locales ignorados en Git:** `cred.dpapi`, `aliases.json`, `trusted.json`, `guest_policy.json` y `.ui_profile/` están en `.gitignore` para proteger tu privacidad.

---

## 📁 Estructura del Proyecto

| Archivo | Descripción |
|---|---|
| `server.js` | Backend Node.js puro: cliente HTTPS para API XML/Lua del ZTE F670L, cifrado RSA/AES-256, DPAPI y API REST local. |
| `index.html` | Interfaz oscura de 4 pestañas, generador QR ISO-18004 puro en JS y lógica de tiempo real. |
| `launch.vbs` | Lanzador silencioso en Windows (oculta la consola de Node.js). |
| `Abrir_Control_WiFi.bat` | Acceso directo rápido para iniciar la app. |
| `app_icon.png` / `app_icon.ico` | Ícono personalizado para barra de tareas y acceso directo de escritorio. |

---

## ⚠️ Aviso Legal

Este proyecto está pensado únicamente para administrar **tu propia red doméstica** y equipos autorizados. El autor no se hace responsable del uso indebido en redes ajenas.

## 📄 Licencia

Distribuido bajo licencia [MIT](LICENSE).
