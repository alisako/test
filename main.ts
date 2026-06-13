/**
 * RVG Gateway · Deno Deploy / deno.com
 * پورت کامل پروژه Python/FastAPI به TypeScript/Deno
 * 
 * Deploy: https://dash.deno.com → New Project → از این فایل
 * یا: deployctl deploy --project=rvg-gateway main.ts
 *
 * متغیرهای محیطی:
 *   SECRET_KEY       - کلید مخفی (اگر نباشد خودکار ساخته می‌شود)
 *   ADMIN_PASSWORD   - رمز پنل مدیریت (پیش‌فرض: 123456)
 *   HOST             - دامنه سرور (Deno Deploy خودکار پر می‌کند)
 */

// ───────── Types ─────────
interface LinkRecord {
  label: string;
  limitBytes: number;
  usedBytes: number;
  createdAt: string;
  active: boolean;
}

interface ConnectionRecord {
  uuid: string;
  connectedAt: string;
  bytes: number;
}

// ───────── State (in-memory) ─────────
const connections = new Map<string, ConnectionRecord>();
const links = new Map<string, LinkRecord>();
const sessions = new Map<string, number>(); // token -> expiry timestamp (ms)
const errorLogs: Array<{ error: string; time: string; url?: string }> = [];
const hourlyTraffic: Record<string, number> = {};

const stats = {
  totalBytes: 0,
  totalRequests: 0,
  totalErrors: 0,
  startTime: Date.now(),
};

// ───────── Config ─────────
const SECRET_KEY = Deno.env.get("SECRET_KEY") ?? crypto.randomUUID().replace(/-/g, "");
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000; // 7 days ms
const SESSION_COOKIE = "rvg_session";

function getHost(): string {
  return Deno.env.get("DENO_DEPLOYMENT_ID")
    ? (Deno.env.get("HOST") ?? "your-project.deno.dev")
    : (Deno.env.get("HOST") ?? "localhost:8000");
}

// ───────── Auth ─────────
async function hashPassword(pw: string): Promise<string> {
  const data = new TextEncoder().encode(pw + SECRET_KEY);
  const buf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

let adminPasswordHash = await hashPassword(Deno.env.get("ADMIN_PASSWORD") ?? "123456");

function createSession(): string {
  const token = crypto.randomUUID().replace(/-/g, "") + crypto.randomUUID().replace(/-/g, "");
  sessions.set(token, Date.now() + SESSION_TTL);
  return token;
}

function isValidSession(token: string | null): boolean {
  if (!token) return false;
  const exp = sessions.get(token);
  if (!exp) return false;
  if (exp < Date.now()) { sessions.delete(token); return false; }
  return true;
}

function destroySession(token: string | null): void {
  if (token) sessions.delete(token);
}

function getCookie(req: Request, name: string): string | null {
  const header = req.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const [k, v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v ?? "");
  }
  return null;
}

// ───────── Helpers ─────────
function generateUUID(): string {
  return crypto.randomUUID();
}

function generateVlessLink(uuid: string, host: string, remark = "RVG-Deno"): string {
  const path = `/ws/${uuid}`;
  const params = new URLSearchParams({
    encryption: "none",
    security: "tls",
    type: "ws",
    host,
    path,
    sni: host,
    fp: "chrome",
    alpn: "http/1.1",
  });
  return `vless://${uuid}@${host}:443?${params.toString()}#${encodeURIComponent(remark)}`;
}

function uptime(): string {
  const secs = Math.floor((Date.now() - stats.startTime) / 1000);
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function parseSizeToBytes(value: number, unit: string): number {
  switch (unit.toUpperCase()) {
    case "GB": return Math.floor(value * 1024 * 1024 * 1024);
    case "MB": return Math.floor(value * 1024 * 1024);
    case "KB": return Math.floor(value * 1024);
    default: return Math.floor(value);
  }
}

function tokenHex(n: number): string {
  const arr = new Uint8Array(n);
  crypto.getRandomValues(arr);
  return Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function nowHour(): string {
  return new Date().toISOString().slice(11, 13) + ":00";
}

async function ensureDefaultLink(): Promise<void> {
  if (links.size === 0) {
    const host = getHost();
    const uid = generateUUID();
    const seed = `default-${SECRET_KEY}`;
    const data = new TextEncoder().encode(seed);
    const buf = await crypto.subtle.digest("SHA-256", data);
    const h = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    const stableUid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
    links.set(stableUid, {
      label: "پیش‌فرض (بدون محدودیت)",
      limitBytes: 0,
      usedBytes: 0,
      createdAt: new Date().toISOString(),
      active: true,
    });
  }
}

function checkQuota(uid: string, extraBytes: number): boolean {
  const link = links.get(uid);
  if (!link) return true;
  if (!link.active) return false;
  if (link.limitBytes === 0) return true;
  return (link.usedBytes + extraBytes) <= link.limitBytes;
}

function addUsage(uid: string, n: number): void {
  const link = links.get(uid);
  if (link) link.usedBytes += n;
}

function trackTraffic(bytes: number): void {
  stats.totalBytes += bytes;
  stats.totalRequests++;
  const h = nowHour();
  hourlyTraffic[h] = (hourlyTraffic[h] ?? 0) + bytes;
}

// ───────── VLESS Header Parser ─────────
interface VlessHeader {
  uuid: Uint8Array;
  command: number;
  address: string;
  port: number;
  payload: Uint8Array;
}

function parseVlessHeader(chunk: Uint8Array): VlessHeader {
  if (chunk.length < 24) throw new Error("chunk too small for VLESS header");
  let pos = 0;
  // version (1 byte)
  pos += 1;
  const uuid = chunk.slice(pos, pos + 16); pos += 16;
  const addonLen = chunk[pos]; pos += 1;
  pos += addonLen;
  const command = chunk[pos]; pos += 1;
  const port = (chunk[pos] << 8) | chunk[pos + 1]; pos += 2;
  const addrType = chunk[pos]; pos += 1;

  let address = "";
  if (addrType === 1) {
    address = Array.from(chunk.slice(pos, pos + 4)).join(".");
    pos += 4;
  } else if (addrType === 2) {
    const domainLen = chunk[pos]; pos += 1;
    address = new TextDecoder().decode(chunk.slice(pos, pos + domainLen));
    pos += domainLen;
  } else if (addrType === 3) {
    const ab = chunk.slice(pos, pos + 16); pos += 16;
    const parts: string[] = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push((ab[i].toString(16).padStart(2, "0") + ab[i + 1].toString(16).padStart(2, "0")));
    }
    address = parts.join(":");
  } else {
    throw new Error(`unknown address type: ${addrType}`);
  }

  return { uuid, command, address, port, payload: chunk.slice(pos) };
}

// ───────── WebSocket VLESS Tunnel ─────────
async function handleVlessTunnel(ws: WebSocket, uuid: string): Promise<void> {
  const connId = tokenHex(8);
  connections.set(connId, { uuid, connectedAt: new Date().toISOString(), bytes: 0 });
  console.log(`✅ WS connected [${connId}] uuid=${uuid}  active=${connections.size}`);

  let tcpConn: Deno.TcpConn | null = null;

  try {
    if (!checkQuota(uuid, 0)) {
      ws.close(1008, "quota exceeded or link disabled");
      return;
    }

    // First message with VLESS header
    const firstMsg = await new Promise<MessageEvent>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("timeout")), 15000);
      ws.addEventListener("message", (e) => { clearTimeout(timer); resolve(e); }, { once: true });
      ws.addEventListener("close", () => { clearTimeout(timer); reject(new Error("closed")); }, { once: true });
    });

    let firstChunk: Uint8Array;
    if (firstMsg.data instanceof ArrayBuffer) {
      firstChunk = new Uint8Array(firstMsg.data);
    } else if (firstMsg.data instanceof Uint8Array) {
      firstChunk = firstMsg.data;
    } else {
      firstChunk = new TextEncoder().encode(firstMsg.data);
    }

    trackTraffic(firstChunk.length);
    addUsage(uuid, firstChunk.length);
    const conn = connections.get(connId);
    if (conn) conn.bytes += firstChunk.length;

    const { address, port, payload } = parseVlessHeader(firstChunk);
    console.log(`➡️  [${connId}] CONNECT ${address}:${port} link=${uuid.slice(0, 8)}`);

    tcpConn = await Deno.connect({ hostname: address, port });

    // VLESS response: version 0, addon len 0
    ws.send(new Uint8Array([0, 0]));

    if (payload.length > 0) {
      await tcpConn.write(payload);
    }

    // Bi-directional relay
    const wsToTcp = async () => {
      try {
        for await (const msg of wsMessages(ws)) {
          let data: Uint8Array;
          if (msg instanceof ArrayBuffer) data = new Uint8Array(msg);
          else if (msg instanceof Uint8Array) data = msg;
          else data = new TextEncoder().encode(msg);
          await tcpConn!.write(data);
          trackTraffic(data.length);
          addUsage(uuid, data.length);
          const c = connections.get(connId);
          if (c) c.bytes += data.length;
        }
      } catch (_) { /* closed */ }
    };

    const tcpToWs = async () => {
      const buf = new Uint8Array(65536);
      try {
        while (true) {
          const n = await tcpConn!.read(buf);
          if (n === null) break;
          const chunk = buf.slice(0, n);
          ws.send(chunk);
          trackTraffic(chunk.length);
          addUsage(uuid, chunk.length);
          const c = connections.get(connId);
          if (c) c.bytes += chunk.length;
        }
      } catch (_) { /* closed */ }
    };

    await Promise.race([wsToTcp(), tcpToWs()]);

  } catch (err) {
    stats.totalErrors++;
    errorLogs.push({ error: String(err), time: new Date().toISOString() });
    if (errorLogs.length > 50) errorLogs.shift();
    console.error(`WS error [${connId}]: ${err}`);
  } finally {
    tcpConn?.close();
    connections.delete(connId);
    try { ws.close(); } catch (_) { /* ok */ }
    console.log(`🔌 WS closed [${connId}]  active=${connections.size}`);
  }
}

async function* wsMessages(ws: WebSocket): AsyncGenerator<string | ArrayBuffer> {
  const queue: Array<string | ArrayBuffer> = [];
  let resolve: (() => void) | null = null;
  let done = false;

  ws.addEventListener("message", (e) => {
    queue.push(e.data);
    resolve?.();
    resolve = null;
  });
  ws.addEventListener("close", () => { done = true; resolve?.(); resolve = null; });
  ws.addEventListener("error", () => { done = true; resolve?.(); resolve = null; });

  while (true) {
    while (queue.length > 0) yield queue.shift()!;
    if (done) return;
    await new Promise<void>((r) => { resolve = r; });
  }
}

// ───────── HOP Headers ─────────
const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailers", "transfer-encoding", "upgrade",
  "content-encoding", "content-length",
]);

// ───────── HTML Pages ─────────
const LOGIN_HTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ورود · RVG Gateway</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --blue-50:#E6F1FB;--blue-100:#B5D4F4;--blue-200:#85B7EB;
  --blue-300:#5BA3E8;--blue-400:#378ADD;--blue-500:#2570C2;
  --blue-600:#185FA5;--blue-700:#11518F;--blue-800:#0C447C;--blue-900:#042C53;
  --red-bg:#FCEBEB;--red-text:#A32D2D;
  --border:#CFE3F7;--bg:#EEF5FE;--text-1:#042C53;
}
html,body{height:100%}
body{
  font-family:'Vazirmatn',sans-serif;
  background:linear-gradient(135deg,var(--blue-900) 0%,#06335e 60%,var(--blue-700) 100%);
  min-height:100vh;display:flex;align-items:center;justify-content:center;
  padding:20px;color:var(--text-1);
}
.login-card{
  background:#fff;border-radius:18px;padding:34px 30px;
  width:100%;max-width:380px;box-shadow:0 16px 50px rgba(4,44,83,0.35);
}
.login-logo{display:flex;align-items:center;gap:12px;margin-bottom:22px}
.login-logo img{width:46px;height:46px;border-radius:12px;object-fit:cover;border:1px solid var(--border)}
.login-logo-name{font-size:16px;font-weight:700;color:var(--blue-900)}
.login-logo-sub{font-size:11px;color:var(--blue-400);margin-top:2px}
.login-title{font-size:18px;font-weight:700;margin-bottom:6px;color:var(--blue-900)}
.login-sub{font-size:12.5px;color:var(--blue-400);margin-bottom:22px}
.form-group{margin-bottom:16px;display:flex;flex-direction:column;gap:7px}
.form-label{font-size:12px;font-weight:600;color:var(--blue-700)}
.form-input{
  padding:12px 14px;border-radius:10px;border:1px solid var(--border);
  font-family:inherit;font-size:14px;outline:none;background:var(--bg);
  transition:.15s;color:var(--text-1);
}
.form-input:focus{border-color:var(--blue-400);background:#fff}
.btn-login{
  width:100%;padding:13px;border-radius:10px;border:none;cursor:pointer;
  background:var(--blue-600);color:#fff;font-family:inherit;font-size:14px;
  font-weight:600;display:flex;align-items:center;justify-content:center;gap:8px;
  transition:.15s;box-shadow:0 4px 14px rgba(24,95,165,0.3);
}
.btn-login:hover{background:var(--blue-700)}
.btn-login:disabled{opacity:.6;cursor:not-allowed}
.error-box{
  background:var(--red-bg);color:var(--red-text);font-size:12.5px;
  padding:10px 13px;border-radius:9px;margin-bottom:14px;display:none;
  align-items:center;gap:8px;
}
.error-box.show{display:flex}
.login-footer{margin-top:22px;text-align:center;font-size:11.5px;color:var(--blue-400)}
.login-footer a{color:var(--blue-500);text-decoration:none;font-weight:600}
</style>
</head>
<body>
  <div class="login-card">
    <div class="login-logo">
      <img src="https://yt3.googleusercontent.com/vA6bYj1V386YmibpWRNFJtsRRqwfY_U9wnb7gmW90eRVXyNB7gAfjj1XPs5UX0cdKdQprrI=s160-c-k-c0x00ffffff-no-rj" alt="codebox">
      <div>
        <div class="login-logo-name">codebox</div>
        <div class="login-logo-sub">RVG Gateway · v6.0 · Deno</div>
      </div>
    </div>
    <div class="login-title">ورود به پنل مدیریت</div>
    <div class="login-sub">برای دسترسی به داشبورد، رمز عبور را وارد کنید</div>
    <div class="error-box" id="err-box"><i class="ti ti-alert-circle"></i> <span id="err-text"></span></div>
    <form id="login-form">
      <div class="form-group">
        <label class="form-label">رمز عبور</label>
        <input class="form-input" type="password" id="password" placeholder="••••••••" autofocus required>
      </div>
      <a>رمز پیش فرض : 123456</a>
      <button class="btn-login" type="submit" id="login-btn"><i class="ti ti-login-2"></i> ورود</button>
    </form>
    <div class="login-footer">
      کانال تلگرام <a href="https://t.me/CodeBoxo" target="_blank" rel="noopener">@CodeBoxo</a>
    </div>
  </div>
<script>
const form=document.getElementById('login-form');
const errBox=document.getElementById('err-box');
const errText=document.getElementById('err-text');
const btn=document.getElementById('login-btn');
form.addEventListener('submit', async (e)=>{
  e.preventDefault();
  errBox.classList.remove('show');
  btn.disabled=true;
  btn.innerHTML='<i class="ti ti-loader-2"></i> در حال ورود...';
  const password=document.getElementById('password').value;
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password})});
    if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.detail||'خطا در ورود');}
    location.href='/dashboard';
  }catch(err){
    errText.textContent=err.message;
    errBox.classList.add('show');
    btn.disabled=false;
    btn.innerHTML='<i class="ti ti-login-2"></i> ورود';
  }
});
</script>
</body>
</html>`;

// ───────── Request Handler ─────────
async function handler(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  await ensureDefaultLink();

  // ── WebSocket VLESS Tunnel ──
  if (path.startsWith("/ws/")) {
    const uuid = path.slice(4);
    if (req.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const { socket, response } = Deno.upgradeWebSocket(req);
      socket.binaryType = "arraybuffer";
      socket.addEventListener("open", () => {
        handleVlessTunnel(socket, uuid);
      });
      return response;
    }
    return new Response("WebSocket required", { status: 426 });
  }

  // ── Root ──
  if (path === "/" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    if (isValidSession(token)) {
      return Response.redirect(new URL("/dashboard", req.url), 302);
    }
    return Response.redirect(new URL("/login", req.url), 302);
  }

  // ── Health ──
  if (path === "/health" && method === "GET") {
    return Response.json({ status: "ok", uptime: uptime() });
  }

  // ── Login Page ──
  if (path === "/login" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    if (isValidSession(token)) return Response.redirect(new URL("/dashboard", req.url), 302);
    return new Response(LOGIN_HTML, { headers: { "content-type": "text/html; charset=utf-8" } });
  }

  // ── Dashboard ──
  if (path === "/dashboard" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.redirect(new URL("/login", req.url), 302);
    // Import dashboard HTML at runtime (served from same directory)
    const dashHtml = await loadDashboardHtml();
    return new Response(dashHtml, { headers: { "content-type": "text/html; charset=utf-8" } });
  }

  if (path === "/test-ws" && method === "GET") {
    return new Response(`<script>location.href='/dashboard';</script>`, {
      headers: { "content-type": "text/html" },
    });
  }

  // ── API: Login ──
  if (path === "/api/login" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    const pw = String(body.password ?? "");
    const hash = await hashPassword(pw);
    if (hash !== adminPasswordHash) {
      return Response.json({ detail: "رمز عبور اشتباه است" }, { status: 401 });
    }
    const token = createSession();
    const resp = Response.json({ ok: true });
    const headers = new Headers(resp.headers);
    headers.append("set-cookie",
      `${SESSION_COOKIE}=${encodeURIComponent(token)}; Max-Age=${SESSION_TTL / 1000}; Path=/; HttpOnly; SameSite=Lax`);
    return new Response(resp.body, { status: 200, headers });
  }

  // ── API: Logout ──
  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(req, SESSION_COOKIE);
    destroySession(token);
    const headers = new Headers({ "content-type": "application/json" });
    headers.append("set-cookie", `${SESSION_COOKIE}=; Max-Age=0; Path=/`);
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
  }

  // ── API: Me ──
  if (path === "/api/me" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    return Response.json({ authenticated: isValidSession(token) });
  }

  // ── API: Change Password ──
  if (path === "/api/change-password" && method === "POST") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    const body = await req.json().catch(() => ({}));
    const current = String(body.current_password ?? "");
    const newPw = String(body.new_password ?? "");
    if (await hashPassword(current) !== adminPasswordHash) {
      return Response.json({ detail: "رمز فعلی اشتباه است" }, { status: 400 });
    }
    if (newPw.length < 4) {
      return Response.json({ detail: "رمز جدید باید حداقل ۴ کاراکتر باشد" }, { status: 400 });
    }
    adminPasswordHash = await hashPassword(newPw);
    // Invalidate all sessions except current
    for (const [t] of sessions) { if (t !== token) sessions.delete(t); }
    return Response.json({ ok: true });
  }

  // ── API: Stats ──
  if (path === "/stats" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    return Response.json({
      active_connections: connections.size,
      total_traffic_mb: Math.round(stats.totalBytes / (1024 * 1024) * 100) / 100,
      total_requests: stats.totalRequests,
      total_errors: stats.totalErrors,
      uptime: uptime(),
      timestamp: new Date().toISOString(),
      hourly: hourlyTraffic,
      recent_errors: errorLogs.slice(-10),
      links_count: links.size,
    });
  }

  // ── API: Create Link ──
  if (path === "/api/links" && method === "POST") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    const body = await req.json().catch(() => ({}));
    const label = String(body.label ?? "لینک جدید").slice(0, 60);
    const limitValue = parseFloat(body.limit_value ?? 0) || 0;
    const limitUnit = String(body.limit_unit ?? "GB");
    const limitBytes = limitValue <= 0 ? 0 : parseSizeToBytes(limitValue, limitUnit);
    const uid = generateUUID();
    links.set(uid, { label, limitBytes, usedBytes: 0, createdAt: new Date().toISOString(), active: true });
    const host = getHost();
    return Response.json({
      uuid: uid, label, limit_bytes: limitBytes, used_bytes: 0, active: true,
      created_at: links.get(uid)!.createdAt,
      vless_link: generateVlessLink(uid, host, `RVG-${label}`),
    });
  }

  // ── API: List Links ──
  if (path === "/api/links" && method === "GET") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    const host = getHost();
    const result = [];
    for (const [uid, data] of links) {
      result.push({
        uuid: uid, label: data.label, limit_bytes: data.limitBytes,
        used_bytes: data.usedBytes, active: data.active, created_at: data.createdAt,
        vless_link: generateVlessLink(uid, host, `RVG-${data.label}`),
      });
    }
    result.sort((a, b) => b.created_at.localeCompare(a.created_at));
    return Response.json({ links: result });
  }

  // ── API: Toggle/Update Link ──
  if (path.startsWith("/api/links/") && method === "PATCH") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    const uid = path.slice("/api/links/".length);
    if (!links.has(uid)) return Response.json({ detail: "link not found" }, { status: 404 });
    const body = await req.json().catch(() => ({}));
    const link = links.get(uid)!;
    if ("active" in body) link.active = Boolean(body.active);
    if ("limit_value" in body) {
      const lv = parseFloat(body.limit_value ?? 0) || 0;
      const lu = String(body.limit_unit ?? "GB");
      link.limitBytes = lv <= 0 ? 0 : parseSizeToBytes(lv, lu);
    }
    if (body.reset_usage) link.usedBytes = 0;
    if ("label" in body) link.label = String(body.label).slice(0, 60);
    return Response.json({ ok: true });
  }

  // ── API: Delete Link ──
  if (path.startsWith("/api/links/") && method === "DELETE") {
    const token = getCookie(req, SESSION_COOKIE);
    if (!isValidSession(token)) return Response.json({ detail: "unauthorized" }, { status: 401 });
    const uid = path.slice("/api/links/".length);
    links.delete(uid);
    return Response.json({ ok: true });
  }

  // ── HTTP Proxy ──
  if (path.startsWith("/proxy/")) {
    let targetUrl = path.slice("/proxy/".length) + (url.search ?? "");
    if (!targetUrl.startsWith("http")) targetUrl = "https://" + targetUrl;
    try {
      const body = method !== "GET" && method !== "HEAD" ? await req.arrayBuffer() : undefined;
      const headers = new Headers();
      for (const [k, v] of req.headers) {
        if (!HOP_HEADERS.has(k.toLowerCase()) && k.toLowerCase() !== "host") {
          headers.set(k, v);
        }
      }
      const resp = await fetch(targetUrl, { method, headers, body });
      const respHeaders = new Headers();
      for (const [k, v] of resp.headers) {
        if (!HOP_HEADERS.has(k.toLowerCase())) respHeaders.set(k, v);
      }
      const respBody = await resp.arrayBuffer();
      trackTraffic(respBody.byteLength);
      return new Response(respBody, { status: resp.status, headers: respHeaders });
    } catch (err) {
      stats.totalErrors++;
      errorLogs.push({ error: String(err), url: targetUrl, time: new Date().toISOString() });
      if (errorLogs.length > 50) errorLogs.shift();
      return Response.json({ detail: `Proxy error: ${err}` }, { status: 502 });
    }
  }

  return Response.json({ detail: "not found" }, { status: 404 });
}

// ───────── Dashboard HTML (loaded from file) ─────────
let _dashHtml: string | null = null;
async function loadDashboardHtml(): Promise<string> {
  if (_dashHtml) return _dashHtml;
  try {
    _dashHtml = await Deno.readTextFile(new URL("./dashboard.html", import.meta.url));
  } catch {
    _dashHtml = "<h1>dashboard.html not found</h1><p>Please place dashboard.html next to main.ts</p>";
  }
  return _dashHtml;
}

// ───────── Start Server ─────────
const port = parseInt(Deno.env.get("PORT") ?? "8000");
console.log(`🚀 RVG Gateway (Deno) started on :${port}`);
Deno.serve({ port }, handler);
