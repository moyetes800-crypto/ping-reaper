'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn, execFileSync } = require('child_process');

const APP_DIR = __dirname;
const CRED_FILE = path.join(APP_DIR, 'cred.dpapi');
const VAULT_FILE = path.join(APP_DIR, 'creds_vault.dpapi');
const ALIAS_FILE = path.join(APP_DIR, 'aliases.json');
const TRUSTED_FILE = path.join(APP_DIR, 'trusted.json');
const GUEST_POLICY_FILE = path.join(APP_DIR, 'guest_policy.json');
const UI_PROFILE = path.join(APP_DIR, '.ui_profile');

const DEFAULT_GUEST_POLICY = {
  enabled: true,
  blockUdpGames: true,
  blockHeavyUrls: true,
  heavyUrls: [
    'roblox.com',
    'epicgames.com',
    'steampowered.com',
    'riotgames.com',
    'garena.com',
    'activision.com',
    'twitch.tv',
    'netflix.com',
    'disneyplus.com',
    'primevideo.com',
    'tiktok.com',
    'hbomax.com',
  ],
};
const INDEX_FILE = path.join(APP_DIR, 'index.html');
const ICON_FILE = path.join(APP_DIR, 'app_icon.png');

const DEFAULT_HOST = process.env.ZTE_HOST || '192.168.1.254';
const DEFAULT_USER = process.env.ZTE_USER || 'TELMEX';
const DEFAULT_PUBKEY =
  '-----BEGIN PUBLIC KEY-----\n' +
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV\n' +
  '7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb\n' +
  '1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9\n' +
  'hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc\n' +
  'fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb\n' +
  'GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w\n' +
  'nwIDAQAB\n' +
  '-----END PUBLIC KEY-----';

const APP_TOKEN = crypto.randomBytes(24).toString('hex');
const LAN_TOKEN = crypto.randomBytes(12).toString('hex');
let lanServer = null;
let lanPort = 0;
let forcedCliProfile = null;
const sessionProfiles = {};
let ssidCache = { value: '__ETHERNET__', ts: 0 };
let gwCache = { value: DEFAULT_HOST, ts: 0 };

// Active timed blocks: mac -> { expiresAt, timeoutId, label }
const activeTimers = new Map();
// Previous traffic counters per MAC for live speed calculation
const trafficPrev = new Map();

function getLocalLanIpv4() {
  const ifaces = os.networkInterfaces();
  let fallback = '';
  for (const [name, list] of Object.entries(ifaces)) {
    if (!list) continue;
    for (const info of list) {
      if (info.family === 'IPv4' && !info.internal && info.address) {
        if (/wi-?fi|wlan|ethernet/i.test(name) && /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(info.address)) {
          return info.address;
        }
        if (!fallback && /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(info.address)) {
          fallback = info.address;
        }
      }
    }
  }
  return fallback || '127.0.0.1';
}

function getLanShareStatus() {
  const active = Boolean(lanServer && lanServer.listening);
  const ip = getLocalLanIpv4();
  return {
    enabled: active,
    ip,
    port: active ? lanPort : 0,
    url: active ? `http://${ip}:${lanPort}/?k=${LAN_TOKEN}` : '',
  };
}

function toggleLanShare(enable) {
  return new Promise((resolve, reject) => {
    if (!enable) {
      if (lanServer) {
        try { lanServer.close(); } catch {}
        lanServer = null;
        lanPort = 0;
      }
      return resolve(getLanShareStatus());
    }
    if (lanServer && lanServer.listening) return resolve(getLanShareStatus());
    const srv = http.createServer((req, res) => handleHttpRequest(req, res, true));
    srv.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        srv.listen(0, '0.0.0.0', () => {
          lanServer = srv;
          lanPort = srv.address().port;
          resolve(getLanShareStatus());
        });
      } else {
        reject(err);
      }
    });
    srv.listen(8787, '0.0.0.0', () => {
      lanServer = srv;
      lanPort = srv.address().port;
      resolve(getLanShareStatus());
    });
  });
}

// ---- Local MAC detection (anti-self-block) ----
function getLocalMacs() {
  const ifaces = os.networkInterfaces();
  const macs = new Set();
  for (const list of Object.values(ifaces)) {
    if (!list) continue;
    for (const info of list) {
      if (info.mac && info.mac !== '00:00:00:00:00:00') {
        macs.add(info.mac.toUpperCase());
      }
    }
  }
  return Array.from(macs);
}
const LOCAL_MACS = getLocalMacs();

// ---- Current Wi-Fi SSID & Default Gateway detection (Windows) ----
function getCurrentSsid(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && now - ssidCache.ts < 2500) return ssidCache.value;
  let ssid = '__ETHERNET__';
  try {
    const out = execFileSync('netsh', ['wlan', 'show', 'interfaces'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 3000,
    });
    const connected = /:\s*(connected|conectado)\b/i.test(out);
    if (connected) {
      const m = out.match(/^\s*SSID\s*:\s*(.+)$/m);
      if (m && m[1].trim()) ssid = m[1].trim();
    }
  } catch {}
  ssidCache = { value: ssid, ts: now };
  return ssid;
}

function detectDefaultGateway(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && now - gwCache.ts < 5000) return gwCache.value;
  let gw = DEFAULT_HOST;
  try {
    const out = execFileSync('route', ['PRINT', '0.0.0.0'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 3000,
    });
    const m = out.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\b/m);
    if (m && m[1] && m[1] !== '0.0.0.0') gw = m[1];
  } catch {}
  gwCache = { value: gw, ts: now };
  return gw;
}

function normalizeProfile(entry, fallbackHost = null) {
  const gw = fallbackHost || detectDefaultGateway();
  if (!entry) return { host: gw, user: DEFAULT_USER, password: '', protocol: 'auto' };
  if (typeof entry === 'string') {
    return { host: DEFAULT_HOST, user: DEFAULT_USER, password: entry, protocol: 'auto' };
  }
  const host = String(entry.host || gw || DEFAULT_HOST).trim();
  const user = String(entry.user || DEFAULT_USER).trim() || DEFAULT_USER;
  const password = String(entry.password || '');
  const protocol = ['https', 'http', 'auto'].includes(entry.protocol) ? entry.protocol : 'auto';
  return { host, user, password, protocol };
}

// ---- DPAPI encrypted multi-network credential vault ----
function dpapiUnprotectFile(filePath) {
  if (!fs.existsSync(filePath)) return '';
  try {
    const ps =
      'Add-Type -AssemblyName System.Security; ' +
      '$b64 = (Get-Content -LiteralPath $env:ZTE_CRED_FILE -Raw).Trim(); ' +
      '$dec = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($b64), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
      '[Console]::Out.Write([Text.Encoding]::UTF8.GetString($dec))';
    return execFileSync('powershell.exe', ['-NoProfile', '-Command', ps], {
      env: { ...process.env, ZTE_CRED_FILE: filePath },
      encoding: 'utf8',
      windowsHide: true,
      timeout: 6000,
    });
  } catch {
    return '';
  }
}

function dpapiProtectFile(filePath, plain) {
  if (!plain) {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    return;
  }
  const ps =
    'Add-Type -AssemblyName System.Security; ' +
    '$bytes = [Text.Encoding]::UTF8.GetBytes($env:ZTE_PLAIN_PWD); ' +
    '$enc = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
    '[Convert]::ToBase64String($enc) | Out-File -LiteralPath $env:ZTE_CRED_FILE -Encoding ascii -Force';
  execFileSync('powershell.exe', ['-NoProfile', '-Command', ps], {
    env: { ...process.env, ZTE_CRED_FILE: filePath, ZTE_PLAIN_PWD: plain },
    windowsHide: true,
    timeout: 6000,
  });
}

function loadEncryptedPassword(filePath = CRED_FILE) {
  return dpapiUnprotectFile(filePath);
}

let credVault = {};
function loadVault() {
  const raw = dpapiUnprotectFile(VAULT_FILE);
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch {}
  }
  return {};
}
function saveVault(vaultObj) {
  credVault = { ...vaultObj };
  const keys = Object.keys(credVault).filter((k) => credVault[k]);
  if (keys.length === 0) {
    if (fs.existsSync(VAULT_FILE)) fs.unlinkSync(VAULT_FILE);
    return;
  }
  dpapiProtectFile(VAULT_FILE, JSON.stringify(credVault));
}

// Initialize vault & seamlessly migrate legacy cred.dpapi for the current SSID
credVault = loadVault();
{
  const initialSsid = getCurrentSsid(true);
  if (Object.keys(credVault).length === 0 && fs.existsSync(CRED_FILE)) {
    const legacy = loadEncryptedPassword(CRED_FILE);
    if (legacy) {
      credVault[initialSsid] = { host: detectDefaultGateway(true), user: DEFAULT_USER, password: legacy, protocol: 'auto' };
      try { saveVault(credVault); } catch {}
    }
  }
}

function getActiveProfile(forceRefresh = false) {
  const ssid = getCurrentSsid(forceRefresh);
  const detectedGw = detectDefaultGateway(forceRefresh);
  if (forcedCliProfile) return { ssid, detectedGw, ...normalizeProfile(forcedCliProfile, detectedGw) };
  if (sessionProfiles[ssid]) return { ssid, detectedGw, ...normalizeProfile(sessionProfiles[ssid], detectedGw) };
  if (credVault[ssid]) return { ssid, detectedGw, ...normalizeProfile(credVault[ssid], detectedGw) };
  return { ssid, detectedGw, host: detectedGw, user: DEFAULT_USER, password: '', protocol: 'auto' };
}

function requireActiveProfile(forceRefresh = false) {
  const prof = getActiveProfile(forceRefresh);
  if (!prof.password) {
    const label = prof.ssid === '__ETHERNET__' ? 'esta red (Ethernet)' : `la red "${prof.ssid}"`;
    throw new Error(`No hay contraseña guardada para ${label}. Ingresa los datos del router.`);
  }
  return prof;
}

// ---- Local JSON persistence (Aliases & Trusted MACs) ----
function loadJsonFile(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return fallback;
  }
}
function loadAliases() {
  const raw = loadJsonFile(ALIAS_FILE, {});
  const out = {};
  for (const [k, v] of Object.entries(raw)) out[k.toUpperCase()] = String(v);
  return out;
}
function saveAliases(map) {
  fs.writeFileSync(ALIAS_FILE, JSON.stringify(map, null, 2), 'utf8');
}
function loadTrusted() {
  const arr = loadJsonFile(TRUSTED_FILE, null);
  if (!Array.isArray(arr)) return null; // null = not initialized yet
  return Array.from(new Set(arr.map((m) => String(m).toUpperCase())));
}
function saveTrusted(arr) {
  const uniq = Array.from(new Set(arr.map((m) => String(m).toUpperCase())));
  fs.writeFileSync(TRUSTED_FILE, JSON.stringify(uniq, null, 2), 'utf8');
  return uniq;
}
function normalizeGuestPolicy(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const urls = Array.isArray(src.heavyUrls)
    ? Array.from(new Set(src.heavyUrls.map((u) => String(u).trim().toLowerCase()).filter(Boolean))).slice(0, 20)
    : DEFAULT_GUEST_POLICY.heavyUrls.slice();
  return {
    enabled: src.enabled !== undefined ? Boolean(src.enabled) : DEFAULT_GUEST_POLICY.enabled,
    blockUdpGames: src.blockUdpGames !== undefined ? Boolean(src.blockUdpGames) : DEFAULT_GUEST_POLICY.blockUdpGames,
    blockHeavyUrls: src.blockHeavyUrls !== undefined ? Boolean(src.blockHeavyUrls) : DEFAULT_GUEST_POLICY.blockHeavyUrls,
    heavyUrls: urls,
  };
}
function loadGuestPolicy() {
  const raw = loadJsonFile(GUEST_POLICY_FILE, null);
  return normalizeGuestPolicy(raw);
}
function saveGuestPolicy(cfg) {
  const clean = normalizeGuestPolicy(cfg);
  fs.writeFileSync(GUEST_POLICY_FILE, JSON.stringify(clean, null, 2), 'utf8');
  return clean;
}

// ---- ZTE Router Crypto & XML helpers ----
function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}
function asyEncodeWithKey(str, pubKeyPem = DEFAULT_PUBKEY) {
  return crypto
    .publicEncrypt({ key: pubKeyPem || DEFAULT_PUBKEY, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(str, 'utf8'))
    .toString('base64');
}
function extractRsaPubKey(html) {
  const m = String(html || '').match(/-----BEGIN PUBLIC KEY-----[\\r\\n\sA-Za-z0-9+/=]+-----END PUBLIC KEY-----/);
  if (!m) return null;
  const pem = m[0].replace(/\\n/g, '\n').replace(/\\r/g, '').trim();
  return pem.includes('\n') ? pem : null;
}
function randomDigits(len) {
  let out = '';
  for (let i = 0; i < len; i++) out += Math.floor(Math.random() * 10);
  return out;
}
function encodeParaValue(src, key, iv) {
  const bKey = crypto.createHash('sha256').update(key, 'utf8').digest();
  const bIv = crypto.createHash('sha256').update(iv, 'utf8').digest().subarray(0, 16);
  const raw = Buffer.from(src, 'utf8');
  const rem = raw.length % 16;
  const padded = rem === 0 && raw.length > 0 ? raw : Buffer.concat([raw, Buffer.alloc(16 - rem)]);
  const cipher = crypto.createCipheriv('aes-256-cbc', bKey, bIv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(padded), cipher.final()]).toString('base64');
}
function decodeHexEscapes(str) {
  return str.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}
function extractToken(html) {
  const m = html.match(/_sessionTmpToken\s*=\s*"([^"]+)"/);
  return m ? decodeHexEscapes(m[1]) : null;
}
function decodeXmlEntities(s) {
  return s
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(parseInt(n, 10)))
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}
function parseXmlTag(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));
  return m ? decodeXmlEntities(m[1]) : '';
}
function parseXmlInstances(xml, objName) {
  const blockMatch = xml.match(new RegExp(`<${objName}>([\\s\\S]*?)</${objName}>`));
  if (!blockMatch) return [];
  const instances = [];
  const instRe = /<Instance>([\s\S]*?)<\/Instance>/g;
  let im;
  while ((im = instRe.exec(blockMatch[1])) !== null) {
    const h = {};
    const pairRe = /<ParaName>([\s\S]*?)<\/ParaName>\s*<ParaValue>([\s\S]*?)<\/ParaValue>/g;
    let pm;
    while ((pm = pairRe.exec(im[1])) !== null) {
      h[decodeXmlEntities(pm[1])] = decodeXmlEntities(pm[2]);
    }
    if (Object.keys(h).length > 0) instances.push(h);
  }
  return instances;
}

class ZteClient {
  constructor(profile = {}) {
    const p = normalizeProfile(profile);
    this.host = p.host;
    this.user = p.user;
    this.protocolPref = p.protocol;
    this.useHttps = p.protocol !== 'http';
    this.pubKey = DEFAULT_PUBKEY;
    this.integCheck = true;
    this.cookies = new Map();
    this.token = '';
    this.httpsAgent = new https.Agent({ rejectUnauthorized: false, keepAlive: false });
    this.httpAgent = new http.Agent({ keepAlive: false });
  }
  asyEncode(str) {
    return asyEncodeWithKey(str, this.pubKey);
  }
  getCookieHeader() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }
  updateCookies(setCookieHeaders) {
    if (!setCookieHeaders) return;
    const arr = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];
    for (const line of arr) {
      const first = line.split(';')[0];
      const idx = first.indexOf('=');
      if (idx > 0) this.cookies.set(first.slice(0, idx).trim(), first.slice(idx + 1).trim());
    }
  }
  request(method, urlPath, bodyStr = null, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const headers = { ...extraHeaders };
      const ck = this.getCookieHeader();
      if (ck) headers['Cookie'] = ck;
      if (bodyStr !== null) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';
        headers['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
      }
      const mod = this.useHttps ? https : http;
      const req = mod.request(
        {
          hostname: this.host,
          port: this.useHttps ? 443 : 80,
          path: urlPath,
          method,
          headers,
          agent: this.useHttps ? this.httpsAgent : this.httpAgent,
          timeout: 12000,
        },
        (res) => {
          this.updateCookies(res.headers['set-cookie']);
          const chunks = [];
          res.on('data', (d) => chunks.push(d));
          res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      req.on('timeout', () => req.destroy(new Error(`Tiempo de espera agotado al conectar con ${this.host}`)));
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr, 'utf8');
      req.end();
    });
  }
  async login(password) {
    if (!password) throw new Error(`Ingresa la contraseña del router (${this.user}@${this.host}).`);
    let rInit;
    try {
      rInit = await this.request('GET', '/');
    } catch (e) {
      if (this.protocolPref === 'auto' && this.useHttps) {
        this.useHttps = false;
        this.cookies.clear();
        rInit = await this.request('GET', '/');
      } else {
        throw e;
      }
    }
    const initKey = extractRsaPubKey(rInit.body);
    if (initKey) this.pubKey = initKey;

    const r1 = await this.request('GET', '/?_type=loginData&_tag=login_entry');
    const j1 = JSON.parse(r1.body);
    const r2 = await this.request('GET', '/?_type=loginData&_tag=login_token');
    const mTok = r2.body.match(/<ajax_response_xml_root>([^<]*)<\/ajax_response_xml_root>/);
    const loginToken = mTok ? mTok[1] : '';
    const hash = sha256Hex(password + loginToken);
    const postBody = `action=login&Username=${encodeURIComponent(this.user)}&Password=${encodeURIComponent(hash)}&_sessionTOKEN=${encodeURIComponent(j1.sess_token)}`;
    const r3 = await this.request('POST', '/?_type=loginData&_tag=login_entry', postBody);
    const j3 = JSON.parse(r3.body);
    if (!j3.login_need_refresh) {
      throw new Error(j3.loginErrMsg || `Usuario (${this.user}) o contraseña incorrectos en ${this.host}.`);
    }
    const rHome = await this.request('GET', '/');
    const homeKey = extractRsaPubKey(rHome.body);
    if (homeKey) this.pubKey = homeKey;
    if (/IntegCheck\s*[:=]\s*false/i.test(rHome.body)) this.integCheck = false;
    this.token = extractToken(rHome.body) || j3.sess_token || '';
  }
  async logout() {
    try {
      const body = `IF_LogOff=1&_sessionTOKEN=${encodeURIComponent(this.token)}`;
      await this.request('POST', '/?_type=loginData&_tag=logout_entry', body);
    } catch {}
  }
  async loadView(viewTag) {
    const r = await this.request('GET', `/?_type=menuView&_tag=${viewTag}&Menu3Location=0`);
    const tok = extractToken(r.body);
    if (tok) this.token = tok;
    return r.body;
  }
  async getData(dataTag) {
    const r = await this.request('GET', `/?_type=menuData&_tag=${dataTag}`);
    return r.body;
  }
  async postData(dataTag, fieldsArr) {
    const pairs = fieldsArr.map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`);
    pairs.push(`_sessionTOKEN=${encodeURIComponent(this.token)}`);
    const body = pairs.join('&');
    const hdrs = this.integCheck ? { Check: this.asyEncode(sha256Hex(body)) } : {};
    const r = await this.request('POST', `/?_type=menuData&_tag=${dataTag}`, body, hdrs);
    return r.body;
  }
}

let routerQueue = Promise.resolve();
function withRouter(profileOrPwd, fn) {
  const prof = normalizeProfile(profileOrPwd);
  const task = routerQueue.then(async () => {
    const zte = new ZteClient(prof);
    await zte.login(prof.password);
    try {
      return await fn(zte);
    } finally {
      await zte.logout();
    }
  });
  routerQueue = task.catch(() => {});
  return task;
}

function clearTimerForMac(macUpper) {
  if (activeTimers.has(macUpper)) {
    clearTimeout(activeTimers.get(macUpper).timeoutId);
    activeTimers.delete(macUpper);
  }
}

function getTimersPayload() {
  const out = {};
  const now = Date.now();
  for (const [mac, info] of activeTimers.entries()) {
    if (info.expiresAt > now) out[mac] = info.expiresAt;
    else activeTimers.delete(mac);
  }
  return out;
}

// ---- Parse IPFilter rules cleanly ----
function parseIpFilterRules(xml) {
  return parseXmlInstances(xml, 'OBJ_FWIP_ID')
    .filter((h) => h._InstID)
    .map((h) => ({
      id: h._InstID,
      name: h.Name || '',
      enable: h.Enable === '1',
      filterTarget: h.FilterTarget || '0',
      filterIndex: parseInt(h.FilterIndex, 10) || 1,
      ipVersion: h.IPVersion || '4',
      sourceIp: h.SourceIP || '',
      sourceIpMask: h.SourceIPMask || '',
      protocol: h.Protocol || '17',
      minDstPort: parseInt(h.MinDstPort, 10),
      maxDstPort: parseInt(h.MaxDstPort, 10),
    }));
}

function macSuffix4(mac) {
  const clean = String(mac || '').replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
  return clean.slice(-4) || '0000';
}

function isValidIpv4(ip) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(String(ip || '').trim());
}

async function createIpFilterUdpBlockInSession(zte, { name, ip, existingRules }) {
  const usedIdx = new Set((existingRules || []).map((r) => r.filterIndex));
  let idx = 1;
  while (usedIdx.has(idx) && idx < 20) idx++;
  const safeName = String(name || 'AG_Rule').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 30);
  await zte.loadView('filterCriteria');
  const resp = await zte.postData('firewall_ipfilter_lua.lua', [
    ['IF_ACTION', 'Apply'],
    ['Enable', '1'],
    ['_InstID', '-1'],
    ['Name', safeName],
    ['FilterTarget', '0'],
    ['FilterIndex', String(idx)],
    ['IPVersion', '4'],
    ['SourceIP', ip],
    ['SourceIPMask', `${ip}/32`],
    ['DestIP', ''],
    ['DestIPMask', ''],
    ['Protocol', '17'],
    ['MinSrcPort', '-1'],
    ['MaxSrcPort', '-1'],
    ['MinDstPort', '1024'],
    ['MaxDstPort', '65535'],
    ['INCViewName', 'DEV.IP.IF1'],
    ['OUTCViewName', 'DEV.IP.IF2'],
    ['DSCP', '-1'],
  ]);
  const err = parseXmlTag(resp, 'IF_ERRORSTR');
  if (err !== 'SUCC') {
    throw new Error(`Filtro IP UDP falló: ${err} (${parseXmlTag(resp, 'IF_ERRORPARAM')})`);
  }
}

async function deleteIpFilterRuleInSession(zte, instId) {
  await zte.loadView('filterCriteria');
  const resp = await zte.postData('firewall_ipfilter_lua.lua', [
    ['IF_ACTION', 'Delete'],
    ['_InstID', String(instId)],
  ]);
  const err = parseXmlTag(resp, 'IF_ERRORSTR');
  if (err !== 'SUCC') {
    throw new Error(`No se pudo eliminar Filtro IP: ${err}`);
  }
}

async function saveGuestUrlRuleInSession(zte, { id, name, mac, urls }) {
  const parts = mac.split(':');
  await zte.loadView('parentCtrl');
  const fields = [
    ['IF_ACTION', 'Apply'],
    ['Enable', '1'],
    ['_InstID', id || '-1'],
    ['ChildId', mac],
    ['Week', '127'],
    ['Name', name.slice(0, 28)],
    ['sub_ChildId0', parts[0]],
    ['sub_ChildId1', parts[1]],
    ['sub_ChildId2', parts[2]],
    ['sub_ChildId3', parts[3]],
    ['sub_ChildId4', parts[4]],
    ['sub_ChildId5', parts[5]],
    ['StartHour', '0'],
    ['StartMin', '0'],
    ['EndHour', '23'],
    ['EndMin', '59'],
    ['FilterMode', 'BlackList'],
    ['URLCnt', String(urls.length)],
  ];
  for (let i = 0; i < urls.length; i++) fields.push([`URL${i}`, urls[i]]);
  const resp = await zte.postData('firewall_parentctrl_lua.lua', fields);
  const err = parseXmlTag(resp, 'IF_ERRORSTR');
  if (err !== 'SUCC') {
    throw new Error(`Regla URL Invitados falló: ${err} (${parseXmlTag(resp, 'IF_ERRORPARAM')})`);
  }
}

async function syncGuestPoliciesInSession(zte, clients, ipfRules, parentalRules, policy, guestWifiActive) {
  const applied = [];
  const removed = [];
  let curIpf = ipfRules.slice();
  let curPc = parentalRules.slice();
  let changed = false;

  const active = Boolean(policy.enabled && guestWifiActive);
  const guestClients = clients.filter((c) => c.isGuest && !c.isThisPc);
  const mainClients = clients.filter((c) => !c.isGuest);
  const mainMacs = new Set(mainClients.map((c) => c.mac));
  const mainIps = new Set(mainClients.map((c) => c.ip).filter(Boolean));
  const mainSfx = new Set(mainClients.map((c) => macSuffix4(c.mac)));

  // 1. Cleanup stale/disabled/switched-to-main Guest rules
  for (const r of curIpf.slice()) {
    if (!r.name.startsWith('GstAG_')) continue;
    const sfx = r.name.slice(6);
    const shouldRemove =
      !active ||
      !policy.blockUdpGames ||
      mainIps.has(r.sourceIp) ||
      mainSfx.has(sfx);
    if (shouldRemove) {
      await deleteIpFilterRuleInSession(zte, r.id);
      curIpf = curIpf.filter((x) => x.id !== r.id);
      removed.push(r.name);
      changed = true;
    }
  }

  for (const r of curPc.slice()) {
    if (!r.name.startsWith('GstURL_')) continue;
    const shouldRemove =
      !active ||
      !policy.blockHeavyUrls ||
      policy.heavyUrls.length === 0 ||
      mainMacs.has(r.mac);
    if (shouldRemove) {
      await zte.loadView('parentCtrl');
      await zte.postData('firewall_parentctrl_lua.lua', [
        ['IF_ACTION', 'Delete'],
        ['_InstID', r.id],
      ]);
      curPc = curPc.filter((x) => x.id !== r.id);
      removed.push(r.name);
      changed = true;
    }
  }

  // 2. Apply/update rules for all connected Guest Wi-Fi clients
  if (active) {
    const desiredUrlsSorted = [...policy.heavyUrls].sort().join('|');
    for (const c of guestClients) {
      const sfx = macSuffix4(c.mac);

      // Layer A: UDP 1024-65535 Anti-Games
      if (policy.blockUdpGames && isValidIpv4(c.ip)) {
        const ruleName = `GstAG_${sfx}`;
        const existing = curIpf.filter((r) => r.name === ruleName);
        const exactOk = existing.some(
          (r) => r.enable && r.sourceIp === c.ip && r.filterTarget === '0' && r.protocol === '17'
        );
        if (!exactOk) {
          for (const stale of existing) {
            await deleteIpFilterRuleInSession(zte, stale.id);
            curIpf = curIpf.filter((x) => x.id !== stale.id);
            changed = true;
          }
          if (curIpf.length < 20) {
            await createIpFilterUdpBlockInSession(zte, { name: ruleName, ip: c.ip, existingRules: curIpf });
            curIpf.push({ id: 'pending', name: ruleName, enable: true, sourceIp: c.ip, filterTarget: '0', protocol: '17', filterIndex: curIpf.length + 1 });
            applied.push(`${c.host || c.ip} (UDP Anti-Juegos)`);
            changed = true;
          }
        }
      }

      // Layer B: Heavy Platforms URL BlackList
      if (policy.blockHeavyUrls && policy.heavyUrls.length > 0) {
        const ruleName = `GstURL_${sfx}`;
        const existing = curPc.find((r) => r.mac === c.mac && r.name.startsWith('GstURL_'));
        const existingSorted = existing ? [...existing.urls].map((u) => u.toLowerCase()).sort().join('|') : '';
        if (!existing || !existing.enable || existingSorted !== desiredUrlsSorted) {
          await saveGuestUrlRuleInSession(zte, {
            id: existing ? existing.id : '-1',
            name: ruleName,
            mac: c.mac,
            urls: policy.heavyUrls,
          });
          applied.push(`${c.host || c.mac} (URLs pesadas)`);
          changed = true;
        }
      }
    }
  }

  return { changed, applied, removed };
}

// ---- Parse Parental Control rule cleanly ----
function parseParentalRules(xml) {
  return parseXmlInstances(xml, 'OBJ_PARENT_CONTROL_ID')
    .filter((h) => h.ChildId)
    .map((h) => {
      const urls = [];
      const cnt = parseInt(h.URLCnt, 10) || 0;
      for (let i = 0; i < Math.max(cnt, 55); i++) {
        const u = (h[`URL${i}`] || '').trim();
        if (u) urls.push(u);
      }
      return {
        id: h._InstID,
        name: h.Name || '',
        mac: h.ChildId.toUpperCase(),
        enable: h.Enable === '1',
        week: parseInt(h.Week, 10) || 127,
        startHour: parseInt(h.StartHour, 10) || 0,
        startMin: parseInt(h.StartMin, 10) || 0,
        endHour: parseInt(h.EndHour, 10) || 23,
        endMin: parseInt(h.EndMin, 10) || 59,
        filterMode: h.FilterMode || 'NotAllowed',
        urls,
      };
    });
}

// ---- 1. Devices & Blocking Snapshot (with live traffic delta + trusted check) ----
async function getSnapshot(password) {
  return withRouter(password, async (zte) => {
    const nowMs = Date.now();

    // Radios & SSIDs
    await zte.loadView('wlanBasic');
    const radXml = await zte.getData('wlan_wlanbasicadconf_lua.lua');
    const radios = parseXmlInstances(radXml, 'OBJ_WLANSETTING_ID').map((h) => ({
      id: h._InstID,
      band: h.Band,
      txPower: h.TxPower,
      channel: h.Channel,
      autoChannel: h.AutoChannelEnabled === '1',
      bandwidth: h.BandWidth,
      standard: h.Standard,
      country: h.CountryCode,
    }));
    const ssidXml = await zte.getData('wlan_wlansssidconf_lua.lua');
    const ssids = {};
    for (const h of parseXmlInstances(ssidXml, 'OBJ_WLANAP_ID')) {
      if (['DEV.WIFI.AP1', 'DEV.WIFI.AP2', 'DEV.WIFI.AP5', 'DEV.WIFI.AP6'].includes(h._InstID)) {
        ssids[h._InstID] = {
          id: h._InstID,
          alias: h.Alias,
          essid: h.ESSID,
          enable: h.Enable === '1',
          vapIsolation: h.VapIsolationEnable === '1',
          hide: h.ESSIDHideEnable === '1',
          maxUsers: parseInt(h.MaxUserNum, 10) || 32,
        };
      }
    }

    // Active radio status & clients
    await zte.loadView('localNetStatus');
    const statXml = await zte.getData('wlan_wlanstatus_lua.lua');
    const drvMap = {};
    for (const h of parseXmlInstances(statXml, 'OBJ_WLANCONFIGDRV_ID')) {
      if (h._InstID === 'DEV.WIFI.AP1' || h._InstID === 'DEV.WIFI.AP5') {
        drvMap[h.WLANViewName] = { channelInUsed: h.ChannelInUsed, bwInUsed: h.BandWidthInUsed };
      }
    }
    for (const r of radios) {
      if (drvMap[r.id]) {
        r.channelInUsed = drvMap[r.id].channelInUsed;
        r.bwInUsed = drvMap[r.id].bwInUsed;
      }
    }

    const cliXml = await zte.getData('wlan_client_stat_lua.lua');
    const clients = parseXmlInstances(cliXml, 'OBJ_WLAN_AD_ID')
      .filter((h) => h.MACAddress)
      .map((h) => {
        const mac = h.MACAddress.toUpperCase();
        // Router TXBytes = router -> client (device DOWNLOAD); RXBytes = client -> router (device UPLOAD)
        const txBytes = Number(h.TXBytes) || 0;
        const rxBytes = Number(h.RXBytes) || 0;
        let downBps = 0;
        let upBps = 0;
        const prev = trafficPrev.get(mac);
        if (prev && nowMs > prev.ts) {
          const dtSec = (nowMs - prev.ts) / 1000;
          if (dtSec > 0.5 && dtSec < 300) {
            if (txBytes >= prev.txBytes) downBps = Math.round(((txBytes - prev.txBytes) * 8) / dtSec);
            if (rxBytes >= prev.rxBytes) upBps = Math.round(((rxBytes - prev.rxBytes) * 8) / dtSec);
          }
        }
        trafficPrev.set(mac, { txBytes, rxBytes, ts: nowMs });

        const bandMap = {
          'DEV.WIFI.AP1': '2.4 GHz',
          'DEV.WIFI.AP2': '2.4 GHz (Inv)',
          'DEV.WIFI.AP3': '2.4 GHz (3)',
          'DEV.WIFI.AP4': '2.4 GHz (4)',
          'DEV.WIFI.AP5': '5 GHz',
          'DEV.WIFI.AP6': '5 GHz (Inv)',
          'DEV.WIFI.AP7': '5 GHz (3)',
          'DEV.WIFI.AP8': '5 GHz (4)',
        };
        return {
          host: h.HostName || '',
          ip: h.IPAddress || '',
          mac,
          apId: h.AliasName || '',
          isGuest: h.AliasName === 'DEV.WIFI.AP2' || h.AliasName === 'DEV.WIFI.AP6',
          band: bandMap[h.AliasName] || h.AliasName,
          mode: h.CurrentMode || '',
          bw: h.BAND || '',
          rssi: parseInt(h.RSSI, 10) || -99,
          noise: parseInt(h.NOISE, 10) || -99,
          snr: parseInt(h.SNR, 10) || 0,
          txMbps: Math.round((parseInt(h.TxRate, 10) || 0) / 1000),
          rxMbps: Math.round((parseInt(h.RxRate, 10) || 0) / 1000),
          downBytes: txBytes,
          upBytes: rxBytes,
          downBps,
          upBps,
          since: (h.ConnectTime || '').replace(/^\d{4}\/\d{2}\/\d{2}\s+\w+\s+/, ''),
          isThisPc: LOCAL_MACS.includes(mac),
        };
      });

    // Firewall MAC
    await zte.loadView('filterCriteria');
    const fwGlobXml = await zte.getData('firewall_filterglobal_lua.lua');
    let fwEnabled = false;
    let fwTarget = 'Discard';
    for (const h of parseXmlInstances(fwGlobXml, 'OBJ_FWBASE_ID')) {
      fwEnabled = h.MacFilterEnable === '1';
      fwTarget = h.MacFilterTarget || 'Discard';
    }
    const fwRulesXml = await zte.getData('firewall_macfilterv3_lua.lua');
    const fwRules = parseXmlInstances(fwRulesXml, 'OBJ_MACFILTER_ID')
      .filter((h) => h.SrcMacAddr)
      .map((h) => ({ id: h._InstID, name: h.Name, mac: h.SrcMacAddr.toUpperCase() }));

    // Firewall IP (Anti-Games UDP 1024-65535 rules)
    const ipfXml = await zte.getData('firewall_ipfilter_lua.lua');
    let ipfRules = parseIpFilterRules(ipfXml);

    // Parental Control (ALL rules: instant 24/7 blocks, schedules, and URL blacklists)
    await zte.loadView('parentCtrl');
    const pcXml = await zte.getData('firewall_parentctrl_lua.lua');
    let parentalRules = parseParentalRules(pcXml);

    // Auto-enforce Guest Wi-Fi Anti-Games / Lightweight-Only policy on AP2/AP6 clients
    const guestPolicy = loadGuestPolicy();
    const guestWifiActive = Boolean(ssids['DEV.WIFI.AP2']?.enable || ssids['DEV.WIFI.AP6']?.enable);
    let guestAutoSync = { changed: false, applied: [], removed: [] };
    try {
      guestAutoSync = await syncGuestPoliciesInSession(zte, clients, ipfRules, parentalRules, guestPolicy, guestWifiActive);
      if (guestAutoSync.changed) {
        await zte.loadView('filterCriteria');
        ipfRules = parseIpFilterRules(await zte.getData('firewall_ipfilter_lua.lua'));
        await zte.loadView('parentCtrl');
        parentalRules = parseParentalRules(await zte.getData('firewall_parentctrl_lua.lua'));
      }
    } catch {}

    const pcFullBlocks = parentalRules.filter(
      (r) => r.enable && r.filterMode === 'NotAllowed' && r.week === 127 && r.startHour === 0 && r.endHour === 23
    );

    // Initialize trusted list automatically on first ever run with currently connected + local MACs
    let trusted = loadTrusted();
    if (trusted === null) {
      trusted = saveTrusted([...LOCAL_MACS, ...clients.map((c) => c.mac)]);
    }

    return {
      radios,
      ssids,
      clients,
      fwEnabled,
      fwTarget,
      fwRules,
      ipfRules,
      pcRules: pcFullBlocks,
      parentalRules,
      guestPolicy,
      guestAutoSync,
      timers: getTimersPayload(),
      aliases: loadAliases(),
      trusted,
      localMacs: LOCAL_MACS,
      currentSsid: getCurrentSsid(),
      routerHost: zte.host,
      routerUser: zte.user,
      savedNetworks: Object.keys(credVault),
      timestamp: new Date().toLocaleTimeString('es-MX', { hour12: false }),
    };
  });
}

// ---- 2. Block / Timed Block / Unblock ----
async function blockMac(password, mac, label, durationMinutes = 0) {
  const macUpper = String(mac || '').trim().toUpperCase();
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(macUpper)) throw new Error(`MAC inválida: ${macUpper}`);
  if (LOCAL_MACS.includes(macUpper)) throw new Error('Protección anti-autobloqueo: no puedes bloquear esta misma PC.');
  const parts = macUpper.split(':');
  const safe = (String(label || 'Dev').replace(/[^a-zA-Z0-9_]/g, '_') || 'Dev').slice(0, 18);
  const ruleName = `Blk_${safe}_${parts[4]}${parts[5]}`;

  const result = await withRouter(password, async (zte) => {
    const steps = [];

    // Layer 1: Control Parental (IPv4 + IPv6 24/7 NotAllowed)
    await zte.loadView('parentCtrl');
    const pcXml = await zte.getData('firewall_parentctrl_lua.lua');
    const pcExists = parseParentalRules(pcXml).some(
      (r) => r.mac === macUpper && r.enable && r.filterMode === 'NotAllowed' && r.week === 127 && r.startHour === 0 && r.endHour === 23
    );
    if (!pcExists) {
      await zte.loadView('parentCtrl');
      const rPc = await zte.postData('firewall_parentctrl_lua.lua', [
        ['IF_ACTION', 'Apply'],
        ['Enable', '1'],
        ['_InstID', '-1'],
        ['ChildId', macUpper],
        ['Week', '127'],
        ['Name', ruleName],
        ['sub_ChildId0', parts[0]],
        ['sub_ChildId1', parts[1]],
        ['sub_ChildId2', parts[2]],
        ['sub_ChildId3', parts[3]],
        ['sub_ChildId4', parts[4]],
        ['sub_ChildId5', parts[5]],
        ['StartHour', '0'],
        ['StartMin', '0'],
        ['EndHour', '23'],
        ['EndMin', '59'],
        ['FilterMode', 'NotAllowed'],
        ['URLCnt', '0'],
      ]);
      const err = parseXmlTag(rPc, 'IF_ERRORSTR');
      if (err !== 'SUCC') throw new Error(`Control Parental falló: ${err}`);
      steps.push('Control Parental (IPv4+IPv6) OK');
    } else {
      steps.push('Control Parental ya activo');
    }

    // Layer 2: Firewall MAC (Type=Route, ALL, Discard)
    await zte.loadView('filterCriteria');
    const fwXml = await zte.getData('firewall_macfilterv3_lua.lua');
    const fwExists = parseXmlInstances(fwXml, 'OBJ_MACFILTER_ID').some(
      (h) => (h.SrcMacAddr || '').toUpperCase() === macUpper
    );
    if (!fwExists) {
      await zte.loadView('filterCriteria');
      const rFw = await zte.postData('firewall_macfilterv3_lua.lua', [
        ['IF_ACTION', 'Apply'],
        ['_InstID', '-1'],
        ['SrcMacAddr', macUpper],
        ['Protocol', 'ALL'],
        ['Name', ruleName],
        ['Type', 'Route'],
        ['sub_SrcMacAddr0', parts[0]],
        ['sub_SrcMacAddr1', parts[1]],
        ['sub_SrcMacAddr2', parts[2]],
        ['sub_SrcMacAddr3', parts[3]],
        ['sub_SrcMacAddr4', parts[4]],
        ['sub_SrcMacAddr5', parts[5]],
      ]);
      const err = parseXmlTag(rFw, 'IF_ERRORSTR');
      if (err !== 'SUCC') throw new Error(`Firewall MAC falló: ${err}`);
      steps.push('Regla FW MAC OK');
    } else {
      steps.push('Regla FW MAC ya activa');
    }

    await zte.loadView('filterCriteria');
    const rGlob = await zte.postData('firewall_filterglobal_lua.lua', [
      ['IF_ACTION', 'Apply'],
      ['_InstID', 'IGD'],
      ['MacFilterEnable', '1'],
      ['MacFilterTarget', 'Discard'],
      ['UrlFilterEnable', '0'],
      ['UrlFilterTarget', '0'],
    ]);
    if (parseXmlTag(rGlob, 'IF_ERRORSTR') !== 'SUCC') throw new Error('No se pudo activar Lista Negra FW.');
    steps.push('Lista Negra ON');
    return { ok: true, mac: macUpper, summary: steps.join(' · ') };
  });

  // Schedule auto-unblock timer if durationMinutes > 0
  clearTimerForMac(macUpper);
  const mins = Number(durationMinutes) || 0;
  if (mins > 0) {
    const expiresAt = Date.now() + mins * 60 * 1000;
    const timeoutId = setTimeout(async () => {
      activeTimers.delete(macUpper);
      try {
        await unblockMac(password, macUpper, false);
      } catch {}
    }, mins * 60 * 1000);
    activeTimers.set(macUpper, { expiresAt, timeoutId, label: label || macUpper });
    result.expiresAt = expiresAt;
    result.summary += ` · Auto-desbloqueo en ${mins} min`;
  }
  return result;
}

async function unblockMac(password, mac, unblockAll = false) {
  const macUpper = mac ? String(mac).trim().toUpperCase() : '';
  if (unblockAll) {
    for (const m of Array.from(activeTimers.keys())) clearTimerForMac(m);
  } else if (macUpper) {
    clearTimerForMac(macUpper);
  }

  return withRouter(password, async (zte) => {
    let rmPc = 0;
    let rmFw = 0;
    let rmAcl = 0;
    let rmIpf = 0;

    // 1. Parental Control (only remove full instant blocks on per-device unblock, OR all on unblockAll)
    await zte.loadView('parentCtrl');
    const pcXml = await zte.getData('firewall_parentctrl_lua.lua');
    for (const r of parseParentalRules(pcXml)) {
      const isInstantFull = r.filterMode === 'NotAllowed' && r.week === 127 && r.startHour === 0 && r.endHour === 23;
      if (unblockAll || (r.mac === macUpper && isInstantFull)) {
        await zte.loadView('parentCtrl');
        await zte.postData('firewall_parentctrl_lua.lua', [
          ['IF_ACTION', 'Delete'],
          ['_InstID', r.id],
        ]);
        rmPc++;
      }
    }

    // 2. Firewall MAC
    await zte.loadView('filterCriteria');
    const fwXml = await zte.getData('firewall_macfilterv3_lua.lua');
    let fwLeft = 0;
    for (const h of parseXmlInstances(fwXml, 'OBJ_MACFILTER_ID')) {
      if (unblockAll || (h.SrcMacAddr || '').toUpperCase() === macUpper) {
        await zte.loadView('filterCriteria');
        await zte.postData('firewall_macfilterv3_lua.lua', [
          ['IF_ACTION', 'Delete'],
          ['_InstID', h._InstID],
        ]);
        rmFw++;
      } else {
        fwLeft++;
      }
    }
    if (fwLeft === 0 || unblockAll) {
      await zte.loadView('filterCriteria');
      await zte.postData('firewall_filterglobal_lua.lua', [
        ['IF_ACTION', 'Apply'],
        ['_InstID', 'IGD'],
        ['MacFilterEnable', '0'],
        ['MacFilterTarget', 'Discard'],
        ['UrlFilterEnable', '0'],
        ['UrlFilterTarget', '0'],
      ]);
    }

    // 3. Legacy WLAN ACL cleanup
    await zte.loadView('wlanAdvanced');
    const aclXml = await zte.getData('wlan_macfilterrule_lua.lua');
    let aclLeft = 0;
    for (const h of parseXmlInstances(aclXml, 'OBJ_ACLCFG_ID')) {
      if (unblockAll || (h.MACAddress || '').toUpperCase() === macUpper) {
        await zte.loadView('wlanAdvanced');
        await zte.postData('wlan_macfilterrule_lua.lua', [
          ['IF_ACTION', 'Delete'],
          ['_InstID', h._InstID],
        ]);
        rmAcl++;
      } else {
        aclLeft++;
      }
    }
    if ((rmAcl > 0 || unblockAll) && aclLeft === 0) {
      await zte.loadView('wlanAdvanced');
      await zte.postData('wlan_macfilteraclpolicy_lua.lua', [
        ['IF_ACTION', 'Apply'],
        ['_InstNum', '8'],
        ['_InstID_0', 'DEV.WIFI.AP1'], ['ACLPolicy_0', 'Disabled'],
        ['_InstID_1', 'DEV.WIFI.AP2'], ['ACLPolicy_1', 'Disabled'],
        ['_InstID_2', 'DEV.WIFI.AP3'], ['ACLPolicy_2', 'Disabled'],
        ['_InstID_3', 'DEV.WIFI.AP4'], ['ACLPolicy_3', 'Disabled'],
        ['_InstID_4', 'DEV.WIFI.AP5'], ['ACLPolicy_4', 'Disabled'],
        ['_InstID_5', 'DEV.WIFI.AP6'], ['ACLPolicy_5', 'Disabled'],
        ['_InstID_6', 'DEV.WIFI.AP7'], ['ACLPolicy_6', 'Disabled'],
        ['_InstID_7', 'DEV.WIFI.AP8'], ['ACLPolicy_7', 'Disabled'],
      ]);
    }

    // 4. Firewall IP (Anti-Games UDP) cleanup on unblockAll
    if (unblockAll) {
      await zte.loadView('filterCriteria');
      const ipfXml = await zte.getData('firewall_ipfilter_lua.lua');
      for (const r of parseIpFilterRules(ipfXml)) {
        await deleteIpFilterRuleInSession(zte, r.id);
        rmIpf++;
      }
    }

    return { ok: true, summary: `Reglas eliminadas (Parental: ${rmPc}, FW MAC: ${rmFw}, IP UDP: ${rmIpf}, ACL: ${rmAcl})` };
  });
}

// ---- 2B. Anti-Games UDP IPFilter (per device & direct delete) ----
async function toggleAntiGameIp(password, { ip, mac, label, enable }) {
  const macUpper = String(mac || '').trim().toUpperCase();
  const ipTrim = String(ip || '').trim();
  if (LOCAL_MACS.includes(macUpper)) {
    throw new Error('Protección anti-autobloqueo: no puedes activar Anti-Juegos en esta misma PC.');
  }
  if (!isValidIpv4(ipTrim)) {
    throw new Error(`IP IPv4 inválida para regla Anti-Juegos: ${ipTrim || 'sin IP'}`);
  }
  const sfx = macSuffix4(macUpper || ipTrim);
  const safe = (String(label || 'Dev').replace(/[^a-zA-Z0-9_]/g, '_') || 'Dev').slice(0, 16);
  const ruleName = `AG_${safe}_${sfx}`;

  return withRouter(password, async (zte) => {
    await zte.loadView('filterCriteria');
    const cur = parseIpFilterRules(await zte.getData('firewall_ipfilter_lua.lua'));
    const matching = cur.filter(
      (r) => r.sourceIp === ipTrim || (sfx !== '0000' && (r.name.endsWith(`_${sfx}`) && (r.name.startsWith('AG_') || r.name.startsWith('GstAG_'))))
    );

    if (enable) {
      const already = matching.some((r) => r.enable && r.sourceIp === ipTrim && r.protocol === '17' && r.filterTarget === '0');
      if (!already) {
        for (const stale of matching) {
          await deleteIpFilterRuleInSession(zte, stale.id);
        }
        await createIpFilterUdpBlockInSession(zte, { name: ruleName, ip: ipTrim, existingRules: cur });
      }
      return { ok: true, enable: true, summary: `Anti-Juegos UDP 1024–65535 activado para ${label || ipTrim}` };
    } else {
      let removed = 0;
      for (const r of matching) {
        await deleteIpFilterRuleInSession(zte, r.id);
        removed++;
      }
      return { ok: true, enable: false, summary: `Anti-Juegos desactivado (${removed} regla(s) eliminada(s))` };
    }
  });
}

async function deleteIpFilterRule(password, id) {
  return withRouter(password, async (zte) => {
    await deleteIpFilterRuleInSession(zte, id);
    return { ok: true };
  });
}

// ---- 3. Parental Control Schedules & URL Blacklists ----
async function saveParentalRule(password, cfg) {
  const macUpper = String(cfg.mac || '').trim().toUpperCase();
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(macUpper)) throw new Error(`MAC inválida: ${macUpper}`);
  if (LOCAL_MACS.includes(macUpper) && cfg.filterMode === 'NotAllowed') {
    throw new Error('Protección anti-autobloqueo: no puedes programar bloqueo total a esta misma PC.');
  }
  const parts = macUpper.split(':');
  const name = String(cfg.name || 'Regla').replace(/[^a-zA-Z0-9_\- ]/g, '').trim().slice(0, 28) || 'Regla';
  const filterMode = cfg.filterMode === 'BlackList' ? 'BlackList' : 'NotAllowed';
  const week = Math.max(1, Math.min(127, parseInt(cfg.week, 10) || 127));
  const startHour = Math.max(0, Math.min(23, parseInt(cfg.startHour, 10) || 0));
  const startMin = Math.max(0, Math.min(59, parseInt(cfg.startMin, 10) || 0));
  const endHour = Math.max(0, Math.min(23, parseInt(cfg.endHour, 10) || 23));
  const endMin = Math.max(0, Math.min(59, parseInt(cfg.endMin, 10) || 59));
  const urls = filterMode === 'BlackList'
    ? (Array.isArray(cfg.urls) ? cfg.urls : []).map((u) => String(u).trim()).filter(Boolean).slice(0, 20)
    : [];
  if (filterMode === 'BlackList' && urls.length === 0) {
    throw new Error('Agrega al menos un sitio/URL para bloquear.');
  }

  return withRouter(password, async (zte) => {
    await zte.loadView('parentCtrl');
    const fields = [
      ['IF_ACTION', 'Apply'],
      ['Enable', cfg.enable === false ? '0' : '1'],
      ['_InstID', cfg.id || '-1'],
      ['ChildId', macUpper],
      ['Week', String(week)],
      ['Name', name],
      ['sub_ChildId0', parts[0]],
      ['sub_ChildId1', parts[1]],
      ['sub_ChildId2', parts[2]],
      ['sub_ChildId3', parts[3]],
      ['sub_ChildId4', parts[4]],
      ['sub_ChildId5', parts[5]],
      ['StartHour', String(startHour)],
      ['StartMin', String(startMin)],
      ['EndHour', String(endHour)],
      ['EndMin', String(endMin)],
      ['FilterMode', filterMode],
      ['URLCnt', String(urls.length)],
    ];
    for (let i = 0; i < urls.length; i++) {
      fields.push([`URL${i}`, urls[i]]);
    }
    const resp = await zte.postData('firewall_parentctrl_lua.lua', fields);
    const err = parseXmlTag(resp, 'IF_ERRORSTR');
    if (err !== 'SUCC') throw new Error(`No se pudo guardar regla: ${err} (${parseXmlTag(resp, 'IF_ERRORPARAM')})`);
    return { ok: true, summary: `Regla '${name}' guardada (${filterMode})` };
  });
}

async function deleteParentalRule(password, id) {
  return withRouter(password, async (zte) => {
    await zte.loadView('parentCtrl');
    const resp = await zte.postData('firewall_parentctrl_lua.lua', [
      ['IF_ACTION', 'Delete'],
      ['_InstID', String(id)],
    ]);
    const err = parseXmlTag(resp, 'IF_ERRORSTR');
    if (err !== 'SUCC') throw new Error(`No se pudo eliminar regla: ${err}`);
    return { ok: true };
  });
}

async function toggleParentalRule(password, id, enable) {
  return withRouter(password, async (zte) => {
    await zte.loadView('parentCtrl');
    const resp = await zte.postData('firewall_parentctrl_lua.lua', [
      ['IF_ACTION', 'Apply'],
      ['Enable', enable ? '1' : '0'],
      ['_InstID', String(id)],
    ]);
    const err = parseXmlTag(resp, 'IF_ERRORSTR');
    if (err !== 'SUCC') throw new Error(`No se pudo cambiar estado: ${err}`);
    return { ok: true };
  });
}

// ---- 4. Wi-Fi Radio Settings & Guest Wi-Fi ----
async function updateRadio(password, cfg) {
  const instId = cfg.id === 'DEV.WIFI.RD1' ? 'DEV.WIFI.RD1' : cfg.id === 'DEV.WIFI.RD2' ? 'DEV.WIFI.RD2' : '';
  if (!instId) throw new Error('Radio inválido.');
  const allowedPower = ['Maximum', 'High', 'Medium', 'Low'];
  if (!allowedPower.includes(cfg.txPower)) throw new Error('Potencia inválida.');

  return withRouter(password, async (zte) => {
    await zte.loadView('wlanBasic');
    const radXml = await zte.getData('wlan_wlanbasicadconf_lua.lua');
    const cur = parseXmlInstances(radXml, 'OBJ_WLANSETTING_ID').find((h) => h._InstID === instId);
    if (!cur) throw new Error(`No se encontró ${instId}`);

    const isAuto = String(cfg.channel) === 'Auto';
    const fields = [
      ['IF_ACTION', 'Apply'],
      ['_InstID', instId],
      ['BasicDataRates', cur.BasicDataRates],
      ['OpDataRates', cur.OpDataRates],
      ['11nMode', cur['11nMode']],
      ['GreenField', cur.GreenField],
      ['AutoChannelEnabled', isAuto ? '1' : '0'],
      ['Band', cur.Band],
      ['Channel', isAuto ? 'NULL' : String(cfg.channel)],
      ['SideBand', cur.SideBand || 'AboveControlChannel'],
      ['Standard', cur.Standard],
      ['BandWidth', cfg.bandwidth || cur.BandWidth],
      ['AutoChRange', ''],
      ['MUMIMOEnable', cur.MUMIMOEnable || '1'],
      ['SSIDIsolationEnable', cur.SSIDIsolationEnable || '0'],
      ['SGIEnabled', cur.SGIEnabled || '0'],
      ['BeaconInterval', cur.BeaconInterval || '100'],
      ['TxPower', cfg.txPower],
      ['PreambleType', cur.PreambleType || '0'],
    ];
    await zte.loadView('wlanBasic');
    const resp = await zte.postData('wlan_wlanbasicadconf_lua.lua', fields);
    const err = parseXmlTag(resp, 'IF_ERRORSTR');
    if (err !== 'SUCC') throw new Error(`Error guardando radio: ${err}`);
    return { ok: true, summary: `${cur.Band} actualizado (Potencia: ${cfg.txPower}, Canal: ${cfg.channel})` };
  });
}

async function toggleGuestWifi(password, enable) {
  const val = enable ? '1' : '0';
  return withRouter(password, async (zte) => {
    // Enable/disable BOTH AP2 (2.4 GHz) and AP6 (5 GHz) so Band Steering (SSIDSync=1) never kicks clients to a disabled 5 GHz radio
    await zte.loadView('wlanBasic');
    const r24 = await zte.postData('wlan_wlansssidconf_lua.lua', [
      ['IF_ACTION', 'Apply'],
      ['Enable', val],
      ['_InstID', 'DEV.WIFI.AP2'],
    ]);
    const err24 = parseXmlTag(r24, 'IF_ERRORSTR');
    if (err24 !== 'SUCC') throw new Error(`Error cambiando Red Invitados 2.4 GHz: ${err24}`);

    await zte.loadView('wlanBasic');
    const r5 = await zte.postData('wlan_wlansssidconf_lua.lua', [
      ['IF_ACTION', 'Apply'],
      ['Enable', val],
      ['_InstID', 'DEV.WIFI.AP6'],
    ]);
    const err5 = parseXmlTag(r5, 'IF_ERRORSTR');
    if (err5 !== 'SUCC') throw new Error(`Error cambiando Red Invitados 5 GHz: ${err5}`);

    // If turning Guest Wi-Fi OFF, clean up auto-applied Guest Anti-Games / URL rules immediately
    if (!enable) {
      await zte.loadView('filterCriteria');
      const ipf = parseIpFilterRules(await zte.getData('firewall_ipfilter_lua.lua'));
      for (const r of ipf) {
        if (r.name.startsWith('GstAG_')) await deleteIpFilterRuleInSession(zte, r.id);
      }
      await zte.loadView('parentCtrl');
      const pcs = parseParentalRules(await zte.getData('firewall_parentctrl_lua.lua'));
      for (const r of pcs) {
        if (r.name.startsWith('GstURL_')) {
          await zte.loadView('parentCtrl');
          await zte.postData('firewall_parentctrl_lua.lua', [
            ['IF_ACTION', 'Delete'],
            ['_InstID', r.id],
          ]);
        }
      }
    }

    return { ok: true, enable: Boolean(enable) };
  });
}

async function saveGuestConfig(password, cfg) {
  const essid = String(cfg.essid || '').trim();
  const passphrase = String(cfg.passphrase || '');
  if (essid.length < 1 || essid.length > 32) throw new Error('El nombre SSID debe tener entre 1 y 32 caracteres.');
  if (passphrase && (passphrase.length < 8 || passphrase.length > 63)) {
    throw new Error('La contraseña WPA2 debe tener entre 8 y 63 caracteres.');
  }
  const enableVal = cfg.enable === false ? '0' : '1';
  const vapIso = cfg.vapIsolation ? '1' : '0';

  return withRouter(password, async (zte) => {
    const applyOne = async (apId, pskId, includeSync) => {
      await zte.loadView('wlanBasic');
      const fields = [
        ['IF_ACTION', 'Apply'],
        ['Enable', enableVal],
        ['_InstID', apId],
        ['_WEPCONIG', 'N'],
        ['_PSKCONIG', passphrase ? 'Y' : 'N'],
        ['BeaconType', '11i'],
        ['WEPAuthMode', 'None'],
        ['WPAAuthMode', 'PSKAuthentication'],
        ['11iAuthMode', 'PSKAuthentication'],
        ['WPAEncryptType', 'TKIPandAESEncryption'],
        ['11iEncryptType', 'AESEncryption'],
        ['_InstID_PSK', pskId],
        ['ESSID', essid],
        ['ESSIDHideEnable', '0'],
        ['EncryptionType', 'WPA2-PSK-AES'],
        ['VapIsolationEnable', vapIso],
        ['MaxUserNum', '32'],
      ];
      if (includeSync) fields.push(['SSIDSync', '1']);
      if (passphrase) {
        const k = randomDigits(16);
        const iv = randomDigits(16);
        fields.push(['KeyPassphrase', encodeParaValue(passphrase, k, iv)]);
        fields.push(['encode', zte.asyEncode(`${k}+${iv}`)]);
      }
      const resp = await zte.postData('wlan_wlansssidconf_lua.lua', fields);
      const err = parseXmlTag(resp, 'IF_ERRORSTR');
      if (err !== 'SUCC') throw new Error(`Error guardando ${apId}: ${err} (${parseXmlTag(resp, 'IF_ERRORPARAM')})`);
    };

    await applyOne('DEV.WIFI.AP2', 'DEV.WIFI.AP2.PSK1', true);
    await applyOne('DEV.WIFI.AP6', 'DEV.WIFI.AP6.PSK1', false);

    return {
      ok: true,
      essid,
      enable: enableVal === '1',
      summary: `Red de invitados '${essid}' guardada en 2.4 + 5 GHz${passphrase ? ' con nueva contraseña' : ''}.`,
    };
  });
}

// ---- 5. Fiber (GPON), WAN & System Health + Reboot ----
async function getHealth(password) {
  return withRouter(password, async (zte) => {
    // GPON Optical
    await zte.loadView('ponopticalinfo');
    const optXml = await zte.getData('optical_info_lua.lua');
    const opt = parseXmlInstances(optXml, 'OBJ_PON_OPTICALPARA_ID')[0] || {};
    const los = parseXmlInstances(optXml, 'OBJ_LOS_INFO_ID')[0] || {};
    const reg = parseXmlInstances(optXml, 'OBJ_GPONREGSTATUS_ID')[0] || {};
    const ponTime = parseXmlInstances(optXml, 'OBJ_PON_POWERONTIME_ID')[0] || {};

    // System Status (CPU, RAM, Firmware, Uptime)
    await zte.loadView('statusMgr');
    const sysXml = await zte.getData('devmgr_statusmgr_lua.lua');
    const dev = parseXmlInstances(sysXml, 'OBJ_DEVINFO_ID')[0] || {};
    const cpu = parseXmlInstances(sysXml, 'OBJ_CPUMEMUSAGE_ID')[0] || {};
    const pwr = parseXmlInstances(sysXml, 'OBJ_POWERONTIME_ID')[0] || {};

    // WAN Status
    await zte.loadView('ethWanStatus');
    const wanXml = await zte.getData('wan_internetstatus_lua.lua&TypeUplink=2&pageType=1');
    const wan = parseXmlInstances(wanXml, 'ID_WAN_COMFIG')[0] || {};

    const cpuCores = [cpu.CpuUsage1, cpu.CpuUsage2, cpu.CpuUsage3, cpu.CpuUsage4]
      .map((v) => parseInt(v, 10))
      .filter((n) => !Number.isNaN(n));
    const cpuAvg = cpuCores.length ? Math.round(cpuCores.reduce((a, b) => a + b, 0) / cpuCores.length) : 0;

    return {
      pon: {
        rxPower: parseFloat(opt.RxPower),
        txPower: parseFloat(opt.TxPower),
        tempC: parseFloat(opt.Temp),
        voltV: (parseFloat(opt.Volt) || 0) / 1000,
        currentMa: parseFloat(opt.Current),
        regStatus: parseInt(reg.RegStatus, 10) || 0,
        los: los.LosInfo === '1',
        ponUptimeSec: parseInt(ponTime.PONOnTime, 10) || 0,
      },
      system: {
        model: dev.ModelName || 'ZXHN F670L1FXS',
        manufacturer: dev.ManuFacturer || 'ZTE',
        firmware: dev.SoftwareVer || '',
        hardware: dev.HardwareVer || '',
        serial: dev.SerialNumber || '',
        cpuAvg,
        cpuCores,
        memUsage: parseInt(cpu.MemUsage, 10) || 0,
        uptimeSec: parseInt(pwr.PowerOnTime, 10) || 0,
      },
      wan: {
        status4: wan.ConnStatus || 'Unknown',
        status6: wan.ConnStatus6 || 'Unknown',
        ip4: wan.IPAddress || '',
        gateway4: wan.GateWay || '',
        ip6: wan.Gua1 || '',
        prefix6: wan.Pd ? `${wan.Pd}/${wan.PdLen || 64}` : '',
        dns4: [wan.DNS1, wan.DNS2].filter((d) => d && d !== '0.0.0.0'),
        dns6: [wan.Dns1v6, wan.Dns2v6].filter((d) => d && d !== '::'),
        txBytes: Number(wan.TxBytes) || 0,
        rxBytes: Number(wan.RxBytes) || 0,
        uptimeSec: parseInt(wan.UpTime, 10) || 0,
      },
      currentSsid: getCurrentSsid(),
      routerHost: zte.host,
      routerUser: zte.user,
      savedNetworks: Object.keys(credVault),
      timestamp: new Date().toLocaleTimeString('es-MX', { hour12: false }),
    };
  });
}

async function rebootRouter(password) {
  return withRouter(password, async (zte) => {
    await zte.loadView('rebootAndReset');
    const resp = await zte.postData('devmgr_restartmgr_lua.lua', [['IF_ACTION', 'Restart']]);
    const err = parseXmlTag(resp, 'IF_ERRORSTR');
    if (err && err !== 'SUCC') throw new Error(`Error al reiniciar: ${err}`);
    return { ok: true, summary: 'Orden de reinicio enviada al router.' };
  });
}

// ---- HTTP Server ----
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const s = Buffer.concat(chunks).toString('utf8');
        resolve(s ? JSON.parse(s) : {});
      } catch {
        reject(new Error('JSON inválido'));
      }
    });
    req.on('error', reject);
  });
}
function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}

async function handleHttpRequest(req, res, isLan = false) {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/') {
      if (isLan) {
        const k = url.searchParams.get('k') || '';
        const ck = String(req.headers.cookie || '');
        const hasCookie = ck.includes(`pr_lan=${LAN_TOKEN}`);
        if (k !== LAN_TOKEN && !hasCookie) {
          res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end('<html><body style="background:#0b1220;color:#e2e8f0;font-family:sans-serif;padding:40px;text-align:center;"><h2>ping-reaper</h2><p>Escanea el código QR desde la app de Windows para acceder desde iPhone/Safari.</p></body></html>');
          return;
        }
        const html = fs.readFileSync(INDEX_FILE, 'utf8').replace('__APP_TOKEN__', APP_TOKEN);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': `pr_lan=${LAN_TOKEN}; Path=/; HttpOnly; SameSite=Lax`,
        });
        res.end(html);
        return;
      }
      const html = fs.readFileSync(INDEX_FILE, 'utf8').replace('__APP_TOKEN__', APP_TOKEN);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/manifest.json') {
      const manifest = {
        name: 'ping-reaper',
        short_name: 'ping-reaper',
        start_url: isLan ? `/?k=${LAN_TOKEN}` : '/',
        display: 'standalone',
        background_color: '#0b1220',
        theme_color: '#0b1220',
        icons: [{ src: '/icon.png', sizes: '512x512', type: 'image/png' }],
      };
      sendJson(res, 200, manifest);
      return;
    }

    if (req.method === 'GET' && (url.pathname === '/icon.png' || url.pathname === '/favicon.ico')) {
      if (fs.existsSync(ICON_FILE)) {
        res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' });
        res.end(fs.readFileSync(ICON_FILE));
        return;
      }
    }

    if (url.pathname.startsWith('/api/')) {
      if (req.headers['x-app-token'] !== APP_TOKEN) {
        sendJson(res, 403, { error: 'Token de sesión no válido.' });
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/lan-share') {
        sendJson(res, 200, { ...getLanShareStatus(), isLanClient: isLan });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/lan-share') {
        if (isLan) {
          sendJson(res, 403, { error: 'Solo se puede activar o apagar el modo LAN desde la PC.' });
          return;
        }
        const body = await readJsonBody(req);
        sendJson(res, 200, await toggleLanShare(Boolean(body.enable)));
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/init') {
        const active = getActiveProfile(true);
        sendJson(res, 200, {
          hasSavedPassword: Boolean(active.password),
          currentSsid: active.ssid,
          savedNetworks: Object.keys(credVault),
          localMacs: LOCAL_MACS,
          aliases: loadAliases(),
          routerHost: active.host,
          routerUser: active.user,
          routerProtocol: active.protocol,
          detectedGateway: active.detectedGw,
        });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/password') {
        const body = await readJsonBody(req);
        const ssid = String(body.ssid || getCurrentSsid(true)).trim() || '__ETHERNET__';
        const host = String(body.host || detectDefaultGateway(true) || DEFAULT_HOST).trim();
        const user = String(body.user || DEFAULT_USER).trim() || DEFAULT_USER;
        const pwd = String(body.password || '');
        const protocol = ['https', 'http', 'auto'].includes(body.protocol) ? body.protocol : 'auto';
        if (!/^[a-zA-Z0-9.\-:]+$/.test(host)) throw new Error('IP o host del router inválido.');
        const profile = { host, user, password: pwd, protocol };
        if (pwd) sessionProfiles[ssid] = profile;
        else delete sessionProfiles[ssid];
        if (body.remember && pwd) {
          credVault[ssid] = profile;
          saveVault(credVault);
        } else if (body.clearSaved) {
          delete credVault[ssid];
          saveVault(credVault);
        }
        sendJson(res, 200, {
          ok: true,
          ssid,
          routerHost: host,
          routerUser: user,
          hasSavedPassword: Boolean(pwd),
          savedNetworks: Object.keys(credVault),
        });
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/snapshot') {
        sendJson(res, 200, await getSnapshot(requireActiveProfile(true)));
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/health') {
        sendJson(res, 200, await getHealth(requireActiveProfile()));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/block') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await blockMac(requireActiveProfile(), body.mac, body.label, body.durationMinutes));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/unblock') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await unblockMac(requireActiveProfile(), body.mac, false));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/unblock-all') {
        sendJson(res, 200, await unblockMac(requireActiveProfile(), '', true));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/antigame') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await toggleAntiGameIp(requireActiveProfile(), body));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/ipfilter/delete') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await deleteIpFilterRule(requireActiveProfile(), body.id));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/wifi/guest-policy') {
        const body = await readJsonBody(req);
        const policy = saveGuestPolicy(body);
        const active = getActiveProfile();
        const snap = active.password ? await getSnapshot(active) : null;
        sendJson(res, 200, {
          ok: true,
          guestPolicy: policy,
          guestAutoSync: snap?.guestAutoSync || { changed: false, applied: [], removed: [] },
          summary: policy.enabled
            ? `Modo Invitados guardado (UDP Juegos: ${policy.blockUdpGames ? 'ON' : 'OFF'}, URLs pesadas: ${policy.blockHeavyUrls ? policy.heavyUrls.length : 0})`
            : 'Modo Invitados desactivado y reglas de invitados limpiadas.',
        });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/parental/save') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await saveParentalRule(requireActiveProfile(), body));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/parental/delete') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await deleteParentalRule(requireActiveProfile(), body.id));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/parental/toggle') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await toggleParentalRule(requireActiveProfile(), body.id, body.enable));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/wifi/radio') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await updateRadio(requireActiveProfile(), body));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/wifi/guest') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await toggleGuestWifi(requireActiveProfile(), body.enable));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/wifi/guest-config') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await saveGuestConfig(requireActiveProfile(), body));
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/wifi/wpa-hint') {
        // Returns the active network's saved router password only on explicit user click inside authenticated local app for QR generation
        sendJson(res, 200, { password: getActiveProfile().password });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/reboot') {
        sendJson(res, 200, await rebootRouter(requireActiveProfile()));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/alias') {
        const body = await readJsonBody(req);
        const mac = String(body.mac || '').trim().toUpperCase();
        const alias = String(body.alias || '').trim();
        const map = loadAliases();
        if (!alias) delete map[mac];
        else map[mac] = alias;
        saveAliases(map);
        sendJson(res, 200, { ok: true, aliases: map });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/trust') {
        const body = await readJsonBody(req);
        let cur = loadTrusted() || [];
        if (Array.isArray(body.trustList)) {
          cur = saveTrusted([...cur, ...body.trustList]);
        } else if (body.mac) {
          const m = String(body.mac).trim().toUpperCase();
          if (body.trusted) cur = saveTrusted([...cur, m]);
          else cur = saveTrusted(cur.filter((x) => x !== m));
        }
        sendJson(res, 200, { ok: true, trusted: cur });
        return;
      }
    }

    res.writeHead(404);
    res.end('Not Found');
  } catch (err) {
    sendJson(res, 500, { error: err.message || String(err) });
  }
}

const server = http.createServer((req, res) => handleHttpRequest(req, res, false));

function findBrowser() {
  const candidates = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

// ---- CLI Self-Test Mode ----
if (process.argv.includes('--self-test')) {
  (async () => {
    try {
      const argIdx = process.argv.indexOf('--cred');
      if (argIdx > -1 && process.argv[argIdx + 1]) {
        forcedCliProfile = { host: detectDefaultGateway(true), user: DEFAULT_USER, password: loadEncryptedPassword(process.argv[argIdx + 1]), protocol: 'auto' };
      }
      const testProf = getActiveProfile(true);
      if (!testProf.password) throw new Error('No hay clave cargada para self-test.');

      const s0 = await getSnapshot(testProf);
      console.log(`1) Snapshot OK: ssid=${s0.currentSsid}, host=${s0.routerHost}, user=${s0.routerUser}, clients=${s0.clients.length}, radios=${s0.radios.length}, guestEnabled=${s0.ssids['DEV.WIFI.AP2']?.enable}`);

      const h = await getHealth(testProf);
      console.log(`2) Health OK: PON Rx=${h.pon.rxPower}dBm Temp=${h.pon.tempC}C CPU=${h.system.cpuAvg}% RAM=${h.system.memUsage}% WAN4=${h.wan.status4} WAN6=${h.wan.status6}`);

      // Test dummy Parental URL BlackList + schedule
      const pcRes = await saveParentalRule(testProf, {
        mac: 'AA:BB:CC:DD:EE:FF',
        name: 'TestURL_V4',
        filterMode: 'BlackList',
        week: 62, // Mon-Fri
        startHour: 22,
        startMin: 0,
        endHour: 23,
        endMin: 30,
        urls: ['youtube.com', 'tiktok.com'],
      });
      console.log(`3) Parental URL/Schedule OK: ${pcRes.summary}`);

      const s1 = await getSnapshot(testProf);
      const created = s1.parentalRules.find((r) => r.mac === 'AA:BB:CC:DD:EE:FF');
      if (!created) throw new Error('No se encontró la regla dummy recién creada!');
      console.log(`4) Verified rule: id=${created.id} mode=${created.filterMode} week=${created.week} urls=${created.urls.join(',')}`);

      await deleteParentalRule(testProf, created.id);

      // Test dummy IPFilter Anti-Games UDP 1024-65535 on unused IP 192.168.1.249
      const agOn = await toggleAntiGameIp(testProf, {
        ip: '192.168.1.249',
        mac: 'AA:BB:CC:DD:EE:FF',
        label: 'TestGuest',
        enable: true,
      });
      console.log(`5) Anti-Games IPFilter ON OK: ${agOn.summary}`);
      const sAg = await getSnapshot(testProf);
      const agRule = sAg.ipfRules.find((r) => r.sourceIp === '192.168.1.249');
      if (!agRule) throw new Error('No se encontró la regla dummy IPFilter Anti-Juegos!');
      console.log(`6) Verified IPFilter rule: id=${agRule.id} name=${agRule.name} proto=${agRule.protocol} dst=${agRule.minDstPort}-${agRule.maxDstPort}`);
      await toggleAntiGameIp(testProf, {
        ip: '192.168.1.249',
        mac: 'AA:BB:CC:DD:EE:FF',
        label: 'TestGuest',
        enable: false,
      });

      const s2 = await getSnapshot(testProf);
      console.log(`7) Deleted & clean: parentalRules=${s2.parentalRules.length}, fwRules=${s2.fwRules.length}, ipfRules=${s2.ipfRules.length}`);
      process.exit(0);
    } catch (e) {
      console.error('SELF-TEST FAILED:', e.message);
      process.exit(1);
    }
  })();
} else {
  server.listen(0, '127.0.0.1', () => {
    const port = server.address().port;
    const appUrl = `http://127.0.0.1:${port}/`;
    const browser = findBrowser();
    if (!browser) {
      spawn('cmd.exe', ['/c', 'start', '', appUrl], { windowsHide: true });
      return;
    }
    const child = spawn(
      browser,
      [
        `--app=${appUrl}`,
        '--window-size=1180,790',
        `--user-data-dir=${UI_PROFILE}`,
        '--no-first-run',
        '--no-default-browser-check',
      ],
      { stdio: 'ignore' }
    );
    child.on('exit', () => {
      for (const m of Array.from(activeTimers.keys())) clearTimerForMac(m);
      if (lanServer) { try { lanServer.close(); } catch {} }
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 500);
    });
  });
}
