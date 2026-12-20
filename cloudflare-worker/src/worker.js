// KeepConnect Pro (KpC Pro) — Cloudflare Worker Backend (v1.0.14)
const enc = new TextEncoder();
const dec = new TextDecoder();

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store, no-cache, must-revalidate",
  "x-content-type-options": "nosniff"
};

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64Url(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_");
}

function decodeBase64Utf8(input) {
  try {
    let clean = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    const mod = clean.length % 4;
    if (mod === 2) clean += "==";
    else if (mod === 3) clean += "=";
    const bin = atob(clean);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return dec.decode(bytes);
  } catch {
    return null;
  }
}

async function encryptVipPayload(plainText, salt) {
  const trimmed = (plainText || "").trim();
  if (!trimmed) return "";
  const keyHash = await crypto.subtle.digest("SHA-256", enc.encode(salt));
  const aesKey = await crypto.subtle.importKey("raw", keyHash, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    aesKey,
    enc.encode(trimmed)
  );
  const ct = new Uint8Array(ctBuf);
  const combined = new Uint8Array(12 + ct.length);
  combined.set(iv, 0);
  combined.set(ct, 12);
  return "vipenc://" + bytesToBase64Url(combined);
}

function unwrapConfigLines(rawBody) {
  let text = (rawBody || "").trim();
  if (!text) return [];
  if (!text.includes("://") && !text.startsWith("{") && !text.includes("[Interface]")) {
    const decoded = decodeBase64Utf8(text);
    if (decoded && (decoded.includes("://") || decoded.includes("[Interface]"))) {
      text = decoded.trim();
    }
  }
  return text
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l.length > 0 && !l.startsWith("#") && !l.startsWith("//"));
}

function matchesProto(line, proto) {
  const p = (proto || "all").trim().toLowerCase();
  if (!p || p === "all") return true;
  const low = line.trim().toLowerCase();
  switch (p) {
    case "vless":
      return low.startsWith("vless://");
    case "stormdns":
      return /^(stormdns|storm|sdns|cottendns|whitedns|soar):\/\//.test(low);
    case "amneziawg":
      return /^(amneziawg|awg|wireguard|wg|vpn):\/\//.test(low);
    case "slipstream":
      return low.startsWith("slipstream://");
    case "hysteria2":
      return /^(hysteria2|hy2|hysteria):\/\//.test(low);
    default:
      return low.startsWith(p + "://");
  }
}

function generateLicenseCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  let p1 = "", p2 = "";
  for (let i = 0; i < 4; i++) p1 += chars[rnd[i] % chars.length];
  for (let i = 4; i < 8; i++) p2 += chars[rnd[i] % chars.length];
  return `KPC-${p1}-${p2}`;
}

function isAdminAuthorized(request, env) {
  const secret = (env.ADMIN_SECRET || "").trim();
  if (!secret) return false;
  const hdr = (request.headers.get("x-admin-secret") || "").trim();
  const auth = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  return timingSafeEqualStr(hdr, secret) || timingSafeEqualStr(auth, secret);
}

async function fetchUpstreamSub(url) {
  const resp = await fetch(url, {
    method: "GET",
    headers: { "User-Agent": "v2rayNG/1.8.23", "Accept": "*/*" },
    cf: { cacheTtl: 0, cacheEverything: false }
  });
  if (!resp.ok) {
    throw new Error(`Upstream HTTP ${resp.status}`);
  }
  const userinfo = resp.headers.get("subscription-userinfo") || "";
  const body = await resp.text();
  return { lines: unwrapConfigLines(body), userinfo };
}

async function handleClientFetch(request, env) {
  const salt = (env.VIP_MASTER_SALT || "").trim();
  if (!salt) return jsonResp({ ok: false, error: "Server misconfigured (salt)" }, 500);
  if (!env.KPC_KV) return jsonResp({ ok: false, error: "Server misconfigured (KV)" }, 500);

  const url = new URL(request.url);
  const proto = (url.searchParams.get("proto") || "all").trim().toLowerCase();
  const code = (request.headers.get("x-kpc-code") || "").trim().toUpperCase();
  const devId = (request.headers.get("x-kpc-dev") || "").trim().toLowerCase();
  const tsStr = (request.headers.get("x-kpc-ts") || "").trim();
  const sig = (request.headers.get("x-kpc-sig") || "").trim().toLowerCase();

  if (!code || !devId || !tsStr || !sig) {
    return jsonResp({ ok: false, error: "Missing auth headers" }, 400);
  }
  if (!/^[a-f0-9]{16,64}$/.test(devId)) {
    return jsonResp({ ok: false, error: "Invalid device id" }, 400);
  }

  const tsNum = Number(tsStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > 600) {
    return jsonResp({ ok: false, error: "Clock skew / expired request" }, 401);
  }

  const expectedSig = await hmacSha256Hex(salt, `${code}|${devId}|${tsStr}|${proto}`);
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return jsonResp({ ok: false, error: "Invalid signature" }, 403);
  }

  const licKey = `lic:${code}`;
  const lic = await env.KPC_KV.get(licKey, "json");
  if (!lic) {
    return jsonResp({ ok: false, error: "Invalid license code" }, 404);
  }
  if (lic.enabled === false) {
    return jsonResp({ ok: false, error: "License is disabled" }, 403);
  }
  if (lic.expiresAt && Number(lic.expiresAt) > 0 && nowSec > Number(lic.expiresAt)) {
    return jsonResp({ ok: false, error: "License expired" }, 403);
  }

  // Device Binding enforcement
  const maxDevices = Math.max(1, Number(lic.maxDevices) || 2);
  const devices = Array.isArray(lic.devices) ? lic.devices : [];
  const existingIdx = devices.findIndex(d => d && d.id === devId);
  let kvDirty = false;

  if (existingIdx >= 0) {
    if (nowSec - (devices[existingIdx].lastSeen || 0) > 300) {
      devices[existingIdx].lastSeen = nowSec;
      kvDirty = true;
    }
  } else {
    if (devices.length >= maxDevices) {
      return jsonResp({
        ok: false,
        error: `Device limit reached (${devices.length}/${maxDevices})`
      }, 403);
    }
    devices.push({ id: devId, firstSeen: nowSec, lastSeen: nowSec });
    kvDirty = true;
  }

  if (kvDirty) {
    lic.devices = devices;
    await env.KPC_KV.put(licKey, JSON.stringify(lic));
  }

  // Gather configs from 3x-ui subscription + license extras + global extras
  let allLines = [];
  let userinfo = "";

  const subUrl = (lic.subUrl || "").trim() ||
    ((lic.subId || "").trim() && env.XUI_SUB_BASE
      ? env.XUI_SUB_BASE.replace(/\/+$/, "") + "/" + encodeURIComponent(lic.subId.trim())
      : "");

  if (subUrl) {
    try {
      const subRes = await fetchUpstreamSub(subUrl);
      allLines.push(...subRes.lines);
      userinfo = subRes.userinfo;
    } catch (e) {
      if (!Array.isArray(lic.extraConfigs) || lic.extraConfigs.length === 0) {
        return jsonResp({ ok: false, error: "Upstream panel unavailable" }, 502);
      }
    }
  }

  if (Array.isArray(lic.extraConfigs)) {
    for (const item of lic.extraConfigs) {
      allLines.push(...unwrapConfigLines(item));
    }
  }

  if (lic.useGlobalExtras !== false) {
    const globalRaw = await env.KPC_KV.get("global:extra_configs");
    if (globalRaw) {
      allLines.push(...unwrapConfigLines(globalRaw));
    }
  }

  // Deduplicate & filter by requested protocol
  const uniqueLines = [...new Set(allLines)].filter(l => matchesProto(l, proto));
  if (uniqueLines.length === 0) {
    return jsonResp({ ok: false, error: `No configs available for '${proto}'` }, 404);
  }

  if (!userinfo && lic.expiresAt && Number(lic.expiresAt) > 0) {
    userinfo = `expire=${Number(lic.expiresAt)}`;
  }

  const encryptedPayload = await encryptVipPayload(uniqueLines.join("\n"), salt);
  return jsonResp({
    ok: true,
    payload: encryptedPayload,
    userinfo,
    devicesUsed: devices.length,
    maxDevices
  }, 200);
}

async function handleAdminApi(request, env, path) {
  if (!isAdminAuthorized(request, env)) {
    return jsonResp({ ok: false, error: "Unauthorized" }, 401);
  }
  const method = request.method.toUpperCase();

  // List all licenses
  if (path === "/admin/api/licenses" && method === "GET") {
    const list = await env.KPC_KV.list({ prefix: "lic:", limit: 1000 });
    const items = [];
    for (const k of list.keys) {
      const val = await env.KPC_KV.get(k.name, "json");
      if (val) items.push(val);
    }
    items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    return jsonResp({ ok: true, licenses: items });
  }

  // Create or Update license
  if (path === "/admin/api/license" && method === "POST") {
    const body = await request.json();
    const code = (body.code || "").trim().toUpperCase() || generateLicenseCode();
    const licKey = `lic:${code}`;
    const existing = (await env.KPC_KV.get(licKey, "json")) || {};
    const extraRaw = Array.isArray(body.extraConfigs)
      ? body.extraConfigs
      : unwrapConfigLines(String(body.extraConfigsText || ""));

    const licObj = {
      code,
      enabled: body.enabled !== false,
      subId: (body.subId ?? existing.subId ?? "").trim(),
      subUrl: (body.subUrl ?? existing.subUrl ?? "").trim(),
      maxDevices: Math.max(1, Number(body.maxDevices ?? existing.maxDevices ?? 2)),
      expiresAt: Number(body.expiresAt ?? existing.expiresAt ?? 0),
      useGlobalExtras: body.useGlobalExtras !== false,
      extraConfigs: extraRaw,
      note: (body.note ?? existing.note ?? "").trim(),
      devices: Array.isArray(existing.devices) ? existing.devices : [],
      createdAt: existing.createdAt || Math.floor(Date.now() / 1000)
    };
    await env.KPC_KV.put(licKey, JSON.stringify(licObj));
    return jsonResp({ ok: true, license: licObj });
  }

  // Reset bound devices
  if (path === "/admin/api/license/reset-devices" && method === "POST") {
    const body = await request.json();
    const code = (body.code || "").trim().toUpperCase();
    const licKey = `lic:${code}`;
    const lic = await env.KPC_KV.get(licKey, "json");
    if (!lic) return jsonResp({ ok: false, error: "Not found" }, 404);
    lic.devices = [];
    await env.KPC_KV.put(licKey, JSON.stringify(lic));
    return jsonResp({ ok: true, license: lic });
  }

  // Delete license
  if (path === "/admin/api/license" && method === "DELETE") {
    const url = new URL(request.url);
    const code = (url.searchParams.get("code") || "").trim().toUpperCase();
    if (!code) return jsonResp({ ok: false, error: "Missing code" }, 400);
    await env.KPC_KV.delete(`lic:${code}`);
    return jsonResp({ ok: true });
  }

  // Global extra configs (StormDNS / AWG / Slipstream / HY2 shared across licenses)
  if (path === "/admin/api/global-extras" && method === "GET") {
    const text = (await env.KPC_KV.get("global:extra_configs")) || "";
    return jsonResp({ ok: true, text });
  }
  if (path === "/admin/api/global-extras" && method === "POST") {
    const body = await request.json();
    await env.KPC_KV.put("global:extra_configs", String(body.text || "").trim());
    return jsonResp({ ok: true });
  }

  // Offline vipenc:// generator
  if (path === "/admin/api/encrypt" && method === "POST") {
    const body = await request.json();
    const salt = (env.VIP_MASTER_SALT || "").trim();
    const encrypted = await encryptVipPayload(String(body.plain || ""), salt);
    return jsonResp({ ok: true, vipenc: encrypted });
  }

  return jsonResp({ ok: false, error: "Not found" }, 404);
}

const ADMIN_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>KeepConfig Vault Admin</title>
<style>
  body{margin:0;background:#010B13;color:#E2E8F0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;padding:18px}
  .wrap{max-width:960px;margin:0 auto;display:grid;gap:14px}
  .card{background:#051421;border:1px solid #163044;border-radius:10px;padding:14px}
  h2,h3{margin:0 0 10px;color:#2DD4BF}
  input,textarea,button{background:#010B13;color:#E2E8F0;border:1px solid #1E3A52;border-radius:7px;padding:8px 10px;font-family:inherit;font-size:12px}
  input,textarea{width:100%;box-sizing:border-box}
  button{background:#1B4D3E;border-color:#2DD4BF;color:#F8F8FF;font-weight:700;cursor:pointer}
  button.sec{background:#0B2030;border-color:#24435C}
  button.red{background:#3A1215;border-color:#F87171;color:#FCA5A5}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .row>*{flex:1;min-width:140px}
  table{width:100%;border-collapse:collapse;font-size:11.5px}
  th,td{border-bottom:1px solid #132A3C;padding:7px 6px;text-align:left;vertical-align:top}
  th{color:#2DD4BF}
  .badge{display:inline-block;padding:2px 6px;border-radius:5px;font-size:10px;font-weight:700}
  .ok{background:#06372C;color:#4ADE80}.off{background:#3A1215;color:#FCA5A5}
  .muted{color:#7C8DA6;font-size:11px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h2>KeepConfig Vault Admin</h2>
    <div class="row">
      <input id="admSecret" type="password" placeholder="Enter ADMIN_SECRET..."/>
      <button style="flex:0 0 auto" onclick="saveSecret()">Login / Load</button>
    </div>
    <div id="status" class="muted" style="margin-top:6px"></div>
  </div>

  <div class="card">
    <h3>Create / Update License</h3>
    <div class="row" style="margin-bottom:8px">
      <input id="fCode" placeholder="Code (blank = auto KPC-XXXX-XXXX)"/>
      <input id="fSubId" placeholder="3x-ui subId (e.g. a1b2c3d4)"/>
      <input id="fMaxDev" type="number" value="2" min="1" placeholder="Max Devices"/>
      <input id="fDays" type="number" value="0" min="0" placeholder="Expire Days (0=panel/none)"/>
    </div>
    <div class="row" style="margin-bottom:8px">
      <input id="fSubUrl" placeholder="Optional Full Sub URL (overrides XUI_SUB_BASE + subId)"/>
      <input id="fNote" placeholder="Note / Customer name"/>
    </div>
    <textarea id="fExtra" rows="3" placeholder="Optional per-license extra configs (stormdns://, awg://, slipstream://, hy2:// — one per line)"></textarea>
    <div class="row" style="margin-top:8px">
      <label style="flex:0 0 auto"><input type="checkbox" id="fEnabled" checked style="width:auto"/> Enabled</label>
      <label style="flex:0 0 auto"><input type="checkbox" id="fUseGlobal" checked style="width:auto"/> Include Global Extras</label>
      <button style="flex:0 0 auto" onclick="saveLicense()">Save License</button>
      <button class="sec" style="flex:0 0 auto" onclick="clearForm()">Clear</button>
    </div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:8px">
      <h3 style="margin:0">Licenses</h3>
      <button class="sec" style="flex:0 0 auto" onclick="loadAll()">Refresh</button>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Code</th><th>3x-ui Sub</th><th>Devices</th><th>Status</th><th>Note</th><th>Actions</th></tr></thead>
        <tbody id="licBody"></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h3>Global Extra Configs (StormDNS / AmneziaWG / Slipstream / HY2)</h3>
    <textarea id="globalExtras" rows="4" placeholder="Paste shared config URIs (one per line)..."></textarea>
    <div style="margin-top:8px"><button onclick="saveGlobalExtras()">Save Global Extras</button></div>
  </div>

  <div class="card">
    <h3>Offline Emergency vipenc:// Encryptor</h3>
    <textarea id="encIn" rows="3" placeholder="Paste raw URI(s) to encrypt into vipenc://..."></textarea>
    <div style="margin:8px 0"><button onclick="doEncrypt()">Generate vipenc://</button></div>
    <textarea id="encOut" rows="3" readonly placeholder="vipenc:// output..."></textarea>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
$("admSecret").value = sessionStorage.getItem("kpc_adm") || "";

function hdrs() {
  return { "content-type": "application/json", "x-admin-secret": $("admSecret").value.trim() };
}
function setSt(msg) { $("status").textContent = msg; }
function saveSecret() {
  sessionStorage.setItem("kpc_adm", $("admSecret").value.trim());
  loadAll();
}

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { ...hdrs(), ...(opts.headers || {}) } });
  const j = await r.json();
  if (!r.ok || !j.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}

async function loadAll() {
  try {
    setSt("Loading...");
    const [lRes, gRes] = await Promise.all([api("/admin/api/licenses"), api("/admin/api/global-extras")]);
    $("globalExtras").value = gRes.text || "";
    const tb = $("licBody");
    tb.innerHTML = "";
    for (const lic of (lRes.licenses || [])) {
      const tr = document.createElement("tr");
      const devLen = (lic.devices || []).length;
      tr.innerHTML =
        "<td><b>" + lic.code + "</b></td>" +
        "<td>" + (lic.subId || (lic.subUrl ? "custom-url" : "-")) + "</td>" +
        "<td>" + devLen + "/" + (lic.maxDevices || 2) + "</td>" +
        "<td><span class='badge " + (lic.enabled ? "ok" : "off") + "'>" + (lic.enabled ? "ACTIVE" : "OFF") + "</span></td>" +
        "<td>" + (lic.note || "") + "</td>" +
        "<td style='white-space:nowrap'>" +
          "<button class='sec' onclick='copyTxt(\"" + lic.code + "\")'>Copy</button> " +
          "<button class='sec' onclick='fillForm(" + JSON.stringify(lic).replace(/'/g, "&#39;") + ")'>Edit</button> " +
          "<button class='sec' onclick='resetDev(\"" + lic.code + "\")'>Reset Dev</button> " +
          "<button class='red' onclick='delLic(\"" + lic.code + "\")'>Del</button>" +
        "</td>";
      tb.appendChild(tr);
    }
    setSt("Loaded " + (lRes.licenses || []).length + " license(s).");
  } catch (e) {
    setSt("Error: " + e.message);
  }
}

function copyTxt(t) { navigator.clipboard.writeText(t); setSt("Copied " + t); }
function clearForm() {
  $("fCode").value = ""; $("fSubId").value = ""; $("fSubUrl").value = "";
  $("fMaxDev").value = "2"; $("fDays").value = "0"; $("fNote").value = "";
  $("fExtra").value = ""; $("fEnabled").checked = true; $("fUseGlobal").checked = true;
}
function fillForm(lic) {
  $("fCode").value = lic.code || "";
  $("fSubId").value = lic.subId || "";
  $("fSubUrl").value = lic.subUrl || "";
  $("fMaxDev").value = lic.maxDevices || 2;
  $("fDays").value = 0;
  $("fNote").value = lic.note || "";
  $("fExtra").value = (lic.extraConfigs || []).join("\n");
  $("fEnabled").checked = lic.enabled !== false;
  $("fUseGlobal").checked = lic.useGlobalExtras !== false;
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function saveLicense() {
  try {
    const days = Number($("fDays").value || 0);
    const expiresAt = days > 0 ? Math.floor(Date.now() / 1000) + days * 86400 : 0;
    const res = await api("/admin/api/license", {
      method: "POST",
      body: JSON.stringify({
        code: $("fCode").value.trim(),
        subId: $("fSubId").value.trim(),
        subUrl: $("fSubUrl").value.trim(),
        maxDevices: Number($("fMaxDev").value || 2),
        expiresAt,
        note: $("fNote").value.trim(),
        extraConfigsText: $("fExtra").value,
        enabled: $("fEnabled").checked,
        useGlobalExtras: $("fUseGlobal").checked
      })
    });
    setSt("Saved license: " + res.license.code);
    clearForm();
    loadAll();
  } catch (e) { setSt("Error: " + e.message); }
}

async function resetDev(code) {
  try {
    await api("/admin/api/license/reset-devices", { method: "POST", body: JSON.stringify({ code }) });
    setSt("Devices reset for " + code);
    loadAll();
  } catch (e) { setSt("Error: " + e.message); }
}

async function delLic(code) {
  if (!confirm("Delete " + code + "?")) return;
  try {
    await api("/admin/api/license?code=" + encodeURIComponent(code), { method: "DELETE" });
    setSt("Deleted " + code);
    loadAll();
  } catch (e) { setSt("Error: " + e.message); }
}

async function saveGlobalExtras() {
  try {
    await api("/admin/api/global-extras", { method: "POST", body: JSON.stringify({ text: $("globalExtras").value }) });
    setSt("Global extras saved.");
  } catch (e) { setSt("Error: " + e.message); }
}

async function doEncrypt() {
  try {
    const res = await api("/admin/api/encrypt", { method: "POST", body: JSON.stringify({ plain: $("encIn").value }) });
    $("encOut").value = res.vipenc || "";
    setSt("Encrypted vipenc:// ready.");
  } catch (e) { setSt("Error: " + e.message); }
}

if ($("admSecret").value) loadAll();
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    // Client endpoint (used by VipConfigVault.kt)
    if (path === "/v1/fetch" && request.method === "GET") {
      return handleClientFetch(request, env);
    }

    // Admin Web Panel
    if (path === "/admin" && request.method === "GET") {
      return new Response(ADMIN_HTML, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }

    // Admin REST API
    if (path.startsWith("/admin/api/")) {
      return handleAdminApi(request, env, path);
    }

    // Neutral root disguise
    return new Response("OK", { status: 200, headers: { "content-type": "text/plain" } });
  }
};