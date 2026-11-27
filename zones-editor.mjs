#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENV_PATH = process.env.TCL_ENV_PATH || path.join(__dirname, ".env");
const ZONES_PATH = process.env.TCL_ZONES_PATH || path.join(__dirname, "zones.json");
const PORT = Number(process.env.ZONES_PORT || 8765);
const HOST = "127.0.0.1";

const LOGIN_URL = "https://pa.account.tcl.com/account/login?clientId=54148614";
const CLOUD_URL_GET = "https://prod-center.aws.tcljd.com/v3/global/cloud_url_get";
const APP_ID = "wx6e1af3fa84fbe523";
const FETCH_TIMEOUT_MS = 15_000;
const MAX_BODY_BYTES = 64 * 1024;

const md5 = (s) => crypto.createHash("md5").update(s, "utf8").digest("hex");
const randomNonce = (n = 16) =>
  Array.from({ length: n }, () => "abcdefghijklmnopqrstuvwxyz0123456789"[crypto.randomInt(36)]).join("");

function loadEnvFile() {
  if (!fs.existsSync(ENV_PATH)) return {};
  const out = {};
  for (const line of fs.readFileSync(ENV_PATH, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const m = trimmed.match(/^([A-Z0-9_]+)\s*=\s*(.*)$/);
    if (!m) continue;
    let val = m[2].trim();
    if (val.startsWith('"') && val.endsWith('"')) {
      try { val = JSON.parse(val); } catch { val = val.slice(1, -1); }
    } else if (val.startsWith("'") && val.endsWith("'")) {
      val = val.slice(1, -1);
    }
    out[m[1]] = String(val);
  }
  return out;
}

function assertAllowedHttpsUrl(rawUrl, allowedSuffix) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" || !parsed.hostname.toLowerCase().endsWith(allowedSuffix)) {
    throw new Error(`Unexpected URL host: ${parsed.hostname}`);
  }
  return parsed.origin;
}

function signedTclHeaders(saasToken) {
  const timestamp = String(Date.now());
  const nonce = randomNonce(16);
  return {
    platform: "android",
    appversion: "5.4.1",
    thomeversion: "4.8.1",
    accesstoken: saasToken,
    "accept-language": "en",
    timestamp,
    nonce,
    sign: md5(timestamp + nonce + saasToken),
    "user-agent": "Android",
    "content-type": "application/json; charset=UTF-8",
  };
}

function lz4DecompressBlock(src, maxLen) {
  const dst = Buffer.alloc(maxLen);
  let i = 0;
  let o = 0;
  while (i < src.length) {
    const token = src[i++];
    let litLen = token >> 4;
    if (litLen === 15) {
      let b;
      do { b = src[i++]; litLen += b; } while (b === 255 && i < src.length);
    }
    src.copy(dst, o, i, i + litLen);
    i += litLen;
    o += litLen;
    if (i >= src.length) break;
    const offset = src[i] | (src[i + 1] << 8);
    i += 2;
    if (offset === 0) break;
    let matchLen = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      let b;
      do { b = src[i++]; matchLen += b; } while (b === 255 && i < src.length);
    }
    let mPos = o - offset;
    for (let k = 0; k < matchLen && o < maxLen; k++) {
      dst[o++] = dst[mPos++];
    }
  }
  return dst.subarray(0, o);
}

async function fetchSweevaMap() {
  const fileEnv = loadEnvFile();
  const email = (process.env.TCL_USER ?? fileEnv.TCL_USER ?? "").trim();
  const rawPass = process.env.TCL_PASS ?? fileEnv.TCL_PASS ?? "";
  const passMd5 = (process.env.TCL_PASS_MD5 ?? fileEnv.TCL_PASS_MD5 ?? (rawPass ? md5(rawPass) : "")).trim().toLowerCase();
  const deviceId = (process.env.TCL_DEVICE_ID ?? fileEnv.TCL_DEVICE_ID ?? "").trim();

  if (!email || !passMd5 || !deviceId) {
    throw new Error(`Missing TCL credentials or TCL_DEVICE_ID in ${ENV_PATH}. Run 'npm start' once first.`);
  }

  const authRes = await fetch(LOGIN_URL, {
    method: "POST",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    headers: {
      th_platform: "android",
      th_version: "4.8.1",
      th_appbulid: "830",
      "user-agent": "Android",
      "content-type": "application/json; charset=UTF-8",
    },
    body: JSON.stringify({
      equipment: 2,
      password: passMd5,
      osType: 1,
      username: email,
      clientVersion: "4.8.1",
      osVersion: "6.0",
      deviceModel: "AndroidAndroid SDK built for x86",
      captchaRule: 2,
      channel: "app",
    }),
  });
  const auth = await authRes.json();
  if (!authRes.ok || auth.status !== 1 || !auth.token) {
    throw new Error(`TCL login failed (HTTP ${authRes.status})`);
  }

  const cloud = (
    await (
      await fetch(CLOUD_URL_GET, {
        method: "POST",
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        headers: { "user-agent": "Android", "content-type": "application/json; charset=UTF-8" },
        body: JSON.stringify({ ssoId: auth.user.username, ssoToken: auth.token }),
      })
    ).json()
  ).data;
  const cloudUrl = assertAllowedHttpsUrl(cloud.cloud_url, ".tcljd.com");

  const td = (
    await (
      await fetch(`${cloudUrl}/v3/auth/refresh_tokens`, {
        method: "POST",
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        headers: { "user-agent": "Android", "content-type": "application/json; charset=UTF-8" },
        body: JSON.stringify({ userId: auth.user.username, ssoToken: auth.token, appId: APP_ID }),
      })
    ).json()
  ).data;
  const saasToken = td.saas_token || td.saasToken;

  const mapRes = await fetch(`${cloudUrl}/v3/thing/current-map/get?device_id=${encodeURIComponent(deviceId)}`, {
    method: "GET",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    headers: signedTclHeaders(saasToken),
  });
  const mapJson = await mapRes.json();
  const md = mapJson?.data?.mapData;
  if (!mapRes.ok || !md?.map || !md?.width || !md?.height) {
    throw new Error(`Failed to fetch floor map (HTTP ${mapRes.status}). Make sure your Sweeva has a saved map.`);
  }

  const raw = Buffer.from(md.map, "base64");
  const expected = md.width * md.height;
  const grid = lz4DecompressBlock(raw, expected + 1024).subarray(0, expected);

  return {
    mapId: md.mapId,
    width: md.width,
    height: md.height,
    resolution: md.resolution,
    x_min: md.x_min,
    y_min: md.y_min,
    chargeHandlePos: md.chargeHandlePos || null,
    forbidZones: (md.area || []).filter((a) => a.active === "forbid").map((a) => ({ id: a.id, vertexs: a.vertexs })),
    gridBase64: grid.toString("base64"),
  };
}

function loadZones() {
  if (!fs.existsSync(ZONES_PATH)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(ZONES_PATH, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function validateZones(raw) {
  if (!Array.isArray(raw)) throw new Error("Zones payload must be an array");
  if (raw.length > 32) throw new Error("Maximum 32 custom zones allowed");
  const out = [];
  const usedNames = new Set();
  for (let i = 0; i < raw.length; i++) {
    const z = raw[i];
    const name = String(z?.name ?? "").trim().slice(0, 64);
    if (!name) throw new Error(`Zone #${i + 1} needs a name`);
    if (usedNames.has(name.toLowerCase())) throw new Error(`Duplicate zone name: "${name}"`);
    usedNames.add(name.toLowerCase());

    const areaType = z?.areaType === null || z?.areaType === undefined || z?.areaType === ""
      ? null
      : Number(z.areaType);
    if (areaType !== null && (!Number.isInteger(areaType) || areaType < 0 || areaType > 255)) {
      throw new Error(`Invalid areaType for "${name}"`);
    }

    if (!Array.isArray(z?.vertexs) || z.vertexs.length !== 4) {
      throw new Error(`Zone "${name}" must have 4 corner vertices`);
    }
    const vertexs = z.vertexs.map((pt) => {
      if (!Array.isArray(pt) || pt.length !== 2) throw new Error(`Invalid vertex in "${name}"`);
      const x = Math.round(Number(pt[0]));
      const y = Math.round(Number(pt[1]));
      if (!Number.isFinite(x) || !Number.isFinite(y)) throw new Error(`Non-numeric coordinate in "${name}"`);
      return [x, y];
    });
    out.push({ id: i + 1, name, areaType, vertexs });
  }
  return out;
}

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>TCL Sweeva — Apple Home Zone Editor</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; background: #11151c; color: #e6edf3; display: flex; height: 100vh; overflow: hidden; }
  #sidebar { width: 340px; background: #161b22; border-right: 1px solid #30363d; display: flex; flex-direction: column; padding: 16px; gap: 12px; overflow-y: auto; }
  h1 { font-size: 17px; margin: 0; }
  .sub { font-size: 12px; color: #8b949e; line-height: 1.4; }
  .btn-row { display: flex; gap: 8px; }
  button { cursor: pointer; border: 1px solid #30363d; border-radius: 8px; padding: 8px 12px; font-size: 13px; font-weight: 600; background: #21262d; color: #e6edf3; }
  button:hover { background: #30363d; }
  button.primary { background: #238636; border-color: #2ea043; color: #fff; flex: 1; }
  button.primary:hover { background: #2ea043; }
  button.danger { background: transparent; border-color: #f8514955; color: #f85149; padding: 4px 8px; font-size: 12px; }
  button.danger:hover { background: #f8514922; }
  #status { font-size: 12px; min-height: 18px; color: #58a6ff; }
  #status.ok { color: #3fb950; }
  #status.err { color: #f85149; }
  #zonesList { display: flex; flex-direction: column; gap: 8px; flex: 1; }
  .zone-card { background: #0d1117; border: 1px solid #30363d; border-radius: 10px; padding: 10px; display: flex; flex-direction: column; gap: 6px; }
  .zone-top { display: flex; align-items: center; gap: 8px; }
  .swatch { width: 12px; height: 12px; border-radius: 3px; flex-shrink: 0; }
  input[type=text], select { background: #161b22; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 6px 8px; font-size: 13px; width: 100%; }
  .legend { display: flex; gap: 12px; font-size: 11px; color: #8b949e; flex-wrap: wrap; border-top: 1px solid #30363d; padding-top: 10px; }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 4px; vertical-align: middle; }
  #main { flex: 1; display: flex; align-items: center; justify-content: center; position: relative; overflow: auto; padding: 20px; }
  canvas { border-radius: 12px; border: 1px solid #30363d; cursor: crosshair; box-shadow: 0 12px 36px rgba(0,0,0,0.45); max-width: 100%; max-height: 100%; }
</style>
</head>
<body>
<div id="sidebar">
  <h1>Sweeva Zone Editor</h1>
  <div class="sub">Click &amp; drag on your floor map to draw custom rooms/areas for <b>Apple Home</b>. Existing red No-Go zones are always preserved automatically.</div>
  <div class="btn-row">
    <button class="primary" id="saveBtn">Save Zones to Apple Home</button>
    <button id="reloadBtn" title="Refresh floor map from TCL cloud">Reload</button>
  </div>
  <div id="status">Loading floor map...</div>
  <div id="zonesList"></div>
  <div class="legend">
    <span><span class="dot" style="background:#3fb950"></span>Charging Dock</span>
    <span><span class="dot" style="background:#f85149"></span>No-Go Zone (read-only)</span>
    <span><span class="dot" style="background:#58a6ff"></span>Custom Apple Home Room</span>
  </div>
</div>
<div id="main">
  <canvas id="mapCanvas"></canvas>
</div>
<script>
const AREA_TYPES = [
  ["", "Custom (No Icon Tag)"],
  [52, "Living Room"],
  [47, "Kitchen"],
  [7, "Bedroom"],
  [69, "Primary Bedroom"],
  [39, "Guest Bedroom"],
  [46, "Kids Bedroom"],
  [43, "Hallway"],
  [21, "Dining"],
  [58, "Office"],
  [88, "Study"],
  [6, "Bathroom"],
  [95, "Toilet"],
  [28, "Entryway"],
  [49, "Laundry Room"],
  [4, "Balcony"],
  [86, "Storage Room"],
  [16, "Corridor"],
];
const COLORS = ["#388bfd","#a371f7","#d29922","#3fb950","#f778ba","#56d4dd","#db6d28","#79c0ff"];
const SCALE = 2;

let mapData = null;
let bgImage = null;
let zones = [];
let dragging = null;

const canvas = document.getElementById("mapCanvas");
const ctx = canvas.getContext("2d");
const statusEl = document.getElementById("status");
const zonesListEl = document.getElementById("zonesList");

function setStatus(msg, cls = "") {
  statusEl.textContent = msg;
  statusEl.className = cls;
}

function mmToCanvas(xmm, ymm) {
  const { height: H, resolution: res, x_min, y_min } = mapData;
  return [
    ((xmm / 1000) - x_min) / res * SCALE,
    (H - 1 - ((ymm / 1000) - y_min) / res) * SCALE,
  ];
}

function canvasToMm(cx, cy) {
  const { height: H, resolution: res, x_min, y_min } = mapData;
  const px = cx / SCALE;
  const py = H - 1 - (cy / SCALE);
  return [
    Math.round((x_min + px * res) * 1000),
    Math.round((y_min + py * res) * 1000),
  ];
}

function buildBackground() {
  const { width: W, height: H } = mapData;
  canvas.width = W * SCALE;
  canvas.height = H * SCALE;
  const raw = Uint8Array.from(atob(mapData.gridBase64), c => c.charCodeAt(0));
  const img = ctx.createImageData(canvas.width, canvas.height);
  const d = img.data;
  for (let py = 0; py < H; py++) {
    for (let px = 0; px < W; px++) {
      const v = raw[py * W + px];
      let r = 24, g = 29, b = 37;
      if (v === 255) { r = 216; g = 230; b = 247; }
      else if (v === 0) { r = 13; g = 17; b = 23; }
      const oy = (H - 1 - py) * SCALE;
      const ox = px * SCALE;
      for (let dy = 0; dy < SCALE; dy++) {
        for (let dx = 0; dx < SCALE; dx++) {
          const idx = ((oy + dy) * canvas.width + (ox + dx)) * 4;
          d[idx] = r; d[idx + 1] = g; d[idx + 2] = b; d[idx + 3] = 255;
        }
      }
    }
  }
  bgImage = img;
}

function drawRect(vertexs, stroke, fill, label) {
  const pts = vertexs.map(([x, y]) => mmToCanvas(x, y));
  const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]);
  const x = Math.min(...xs), y = Math.min(...ys);
  const w = Math.max(...xs) - x, h = Math.max(...ys) - y;
  ctx.fillStyle = fill;
  ctx.fillRect(x, y, w, h);
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 2;
  ctx.strokeRect(x, y, w, h);
  if (label) {
    ctx.font = "bold 12px -apple-system, sans-serif";
    const tw = ctx.measureText(label).width;
    ctx.fillStyle = "rgba(13,17,23,0.82)";
    ctx.fillRect(x + 4, y + 4, tw + 10, 18);
    ctx.fillStyle = "#fff";
    ctx.fillText(label, x + 9, y + 17);
  }
}

function render() {
  if (!bgImage) return;
  ctx.putImageData(bgImage, 0, 0);

  // Draw No-Go zones (read-only red)
  for (const fz of (mapData.forbidZones || [])) {
    drawRect(fz.vertexs, "#f85149", "rgba(248,81,73,0.28)", "No-Go");
  }

  // Draw custom zones
  zones.forEach((z, idx) => {
    const col = COLORS[idx % COLORS.length];
    drawRect(z.vertexs, col, col + "38", z.name || ("Zone " + (idx + 1)));
  });

  // Draw live drag box
  if (dragging) {
    const x = Math.min(dragging.x1, dragging.x2);
    const y = Math.min(dragging.y1, dragging.y2);
    const w = Math.abs(dragging.x2 - dragging.x1);
    const h = Math.abs(dragging.y2 - dragging.y1);
    ctx.fillStyle = "rgba(88,166,255,0.25)";
    ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = "#58a6ff";
    ctx.setLineDash([5, 4]);
    ctx.lineWidth = 2;
    ctx.strokeRect(x, y, w, h);
    ctx.setLineDash([]);
  }

  // Draw dock
  if (mapData.chargeHandlePos) {
    const [dx, dy] = mmToCanvas(mapData.chargeHandlePos[0], mapData.chargeHandlePos[1]);
    ctx.fillStyle = "#2ea043";
    ctx.strokeStyle = "#fff";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(dx, dy, 6, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }
}

function renderList() {
  zonesListEl.innerHTML = "";
  if (zones.length === 0) {
    const empty = document.createElement("div");
    empty.className = "sub";
    empty.textContent = "No zones yet — drag a rectangle on the map to add your first room!";
    zonesListEl.appendChild(empty);
    return;
  }
  zones.forEach((z, idx) => {
    const card = document.createElement("div");
    card.className = "zone-card";

    const top = document.createElement("div");
    top.className = "zone-top";
    const sw = document.createElement("span");
    sw.className = "swatch";
    sw.style.background = COLORS[idx % COLORS.length];

    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.value = z.name;
    nameInput.placeholder = "Room / Zone name";
    nameInput.addEventListener("input", () => {
      z.name = nameInput.value;
      render();
    });

    const delBtn = document.createElement("button");
    delBtn.className = "danger";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => {
      zones.splice(idx, 1);
      renderList();
      render();
    });

    top.append(sw, nameInput, delBtn);

    const sel = document.createElement("select");
    for (const [val, label] of AREA_TYPES) {
      const opt = document.createElement("option");
      opt.value = String(val);
      opt.textContent = label;
      if ((z.areaType ?? "") === val || String(z.areaType ?? "") === String(val)) opt.selected = true;
      sel.appendChild(opt);
    }
    sel.addEventListener("change", () => {
      z.areaType = sel.value === "" ? null : Number(sel.value);
    });

    card.append(top, sel);
    zonesListEl.appendChild(card);
  });
}

function getCanvasPoint(e) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: (e.clientX - rect.left) * (canvas.width / rect.width),
    y: (e.clientY - rect.top) * (canvas.height / rect.height),
  };
}

canvas.addEventListener("mousedown", (e) => {
  if (!mapData) return;
  const pt = getCanvasPoint(e);
  dragging = { x1: pt.x, y1: pt.y, x2: pt.x, y2: pt.y };
});
window.addEventListener("mousemove", (e) => {
  if (!dragging) return;
  const pt = getCanvasPoint(e);
  dragging.x2 = Math.max(0, Math.min(canvas.width, pt.x));
  dragging.y2 = Math.max(0, Math.min(canvas.height, pt.y));
  render();
});
window.addEventListener("mouseup", () => {
  if (!dragging) return;
  const d = dragging;
  dragging = null;
  if (Math.abs(d.x2 - d.x1) < 12 || Math.abs(d.y2 - d.y1) < 12) {
    render();
    return;
  }
  const [x1, yTop] = canvasToMm(Math.min(d.x1, d.x2), Math.min(d.y1, d.y2));
  const [x2, yBot] = canvasToMm(Math.max(d.x1, d.x2), Math.max(d.y1, d.y2));
  zones.push({
    id: zones.length + 1,
    name: "Room " + (zones.length + 1),
    areaType: null,
    vertexs: [[x1, yTop], [x2, yTop], [x2, yBot], [x1, yBot]],
  });
  renderList();
  render();
  setStatus("Added zone — name it and click Save Zones.", "");
});

async function loadAll() {
  setStatus("Fetching live Sweeva floor map from TCL cloud...");
  try {
    const [mRes, zRes] = await Promise.all([fetch("/api/map"), fetch("/api/zones")]);
    if (!mRes.ok) throw new Error(await mRes.text());
    mapData = await mRes.json();
    zones = await zRes.json();
    buildBackground();
    renderList();
    render();
    setStatus("Map loaded! Drag boxes on the floor plan to define rooms.", "ok");
  } catch (err) {
    setStatus("Error: " + err.message, "err");
  }
}

document.getElementById("reloadBtn").addEventListener("click", loadAll);
document.getElementById("saveBtn").addEventListener("click", async () => {
  setStatus("Saving zones...");
  try {
    const res = await fetch("/api/zones", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(zones),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Save failed");
    zones = data.zones;
    renderList();
    render();
    setStatus("Saved " + zones.length + " zone(s)! Matter server will reload them automatically.", "ok");
  } catch (err) {
    setStatus("Save error: " + err.message, "err");
  }
});

loadAll();
</script>
</body>
</html>`;

function isLocalOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return u.hostname === "127.0.0.1" || u.hostname === "localhost";
  } catch {
    return false;
  }
}

let cachedMap = null;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(HTML);
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/map") {
    try {
      cachedMap = await fetchSweevaMap();
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(cachedMap));
    } catch (err) {
      res.writeHead(500, { "content-type": "text/plain" });
      res.end(err.message);
    }
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/zones") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(loadZones()));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/zones") {
    if (!isLocalOrigin(req)) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Forbidden cross-origin request" }));
      return;
    }
    let body = "";
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        return;
      }
      body += chunk.toString("utf8");
    });
    req.on("end", () => {
      try {
        const zones = validateZones(JSON.parse(body));
        fs.writeFileSync(ZONES_PATH, JSON.stringify(zones, null, 2) + "\n", { mode: 0o600 });
        if (process.platform !== "win32") fs.chmodSync(ZONES_PATH, 0o600);
        console.log(`[Zones] Saved ${zones.length} custom zone(s) to ${ZONES_PATH}`);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, zones }));
      } catch (err) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  res.writeHead(404);
  res.end("Not found");
});

server.listen(PORT, HOST, () => {
  console.log(`\nTCL Sweeva Visual Zone Editor running locally at:\n  http://${HOST}:${PORT}\n`);
  console.log("Draw boxes over your floor map, name your rooms, click 'Save Zones', then press Ctrl+C when done.");
});
