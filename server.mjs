#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { fileURLToPath } from "node:url";

import { Endpoint, Environment, ServerNode, VendorId } from "@matter/main";
import {
  RoboticVacuumCleanerDevice,
  RoboticVacuumCleanerRequirements,
} from "@matter/main/devices/robotic-vacuum-cleaner";
import { IdentifyServer } from "@matter/main/behaviors/identify";
import { RvcRunModeServer } from "@matter/main/behaviors/rvc-run-mode";
import { RvcCleanModeServer } from "@matter/main/behaviors/rvc-clean-mode";
import { ServiceAreaServer } from "@matter/main/behaviors/service-area";
import { PowerSourceServer } from "@matter/main/behaviors/power-source";
import { Identify } from "@matter/main/clusters/identify";
import { ModeBase } from "@matter/main/clusters/mode-base";
import { RvcRunMode } from "@matter/main/clusters/rvc-run-mode";
import { RvcCleanMode } from "@matter/main/clusters/rvc-clean-mode";
import { RvcOperationalState } from "@matter/main/clusters/rvc-operational-state";
import { PowerSource } from "@matter/main/clusters/power-source";
import qrcode from "qrcode-terminal";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENV_PATH = process.env.TCL_ENV_PATH || path.join(__dirname, ".env");
const ZONES_PATH = process.env.TCL_ZONES_PATH || path.join(__dirname, "zones.json");
const STORAGE_DIR = process.env.MATTER_STORAGE_DIR || path.join(__dirname, "matter-storage");

const LOGIN_URL = "https://pa.account.tcl.com/account/login?clientId=54148614";
const CLOUD_URL_GET = "https://prod-center.aws.tcljd.com/v3/global/cloud_url_get";
const APP_ID = "wx6e1af3fa84fbe523";
const FETCH_TIMEOUT_MS = 15_000;

const INVALID_MATTER_PASSCODES = new Set([
  0,
  11111111,
  22222222,
  33333333,
  44444444,
  55555555,
  66666666,
  77777777,
  88888888,
  99999999,
  12345678,
  87654321,
]);

const AWS_REGION_RE = /^[a-z]{2}-[a-z0-9-]+-\d+$/;
const SAFE_ID_RE = /^[A-Za-z0-9_-]{3,64}$/;
const MD5_HEX_RE = /^[a-f0-9]{32}$/i;

const md5 = (str) => crypto.createHash("md5").update(str, "utf8").digest("hex");
const sha256 = (str) => crypto.createHash("sha256").update(str, "utf8").digest("hex");
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data, "utf8").digest();

function decodeJwtPayload(token) {
  if (typeof token !== "string" || token.split(".").length < 2) {
    throw new Error("Invalid Cognito JWT format");
  }
  const part = token.split(".")[1];
  const pad = part.length % 4 === 0 ? "" : "=".repeat(4 - (part.length % 4));
  return JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64").toString("utf8"));
}

function randDigits(len) {
  let out = "";
  for (let i = 0; i < len; i++) out += String(crypto.randomInt(10));
  return out;
}

function randomNonce(len = 16) {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  for (let i = 0; i < len; i++) out += chars[crypto.randomInt(chars.length)];
  return out;
}

function generateMatterPasscode() {
  while (true) {
    const candidate = crypto.randomInt(1, 99_999_999);
    if (!INVALID_MATTER_PASSCODES.has(candidate)) {
      return candidate;
    }
  }
}

function isValidMatterPasscode(n) {
  return Number.isInteger(n) && n >= 1 && n <= 99_999_998 && !INVALID_MATTER_PASSCODES.has(n);
}

function isValidMatterDiscriminator(n) {
  return Number.isInteger(n) && n >= 0 && n <= 4095;
}

function assertAllowedHttpsUrl(rawUrl, allowedDomainSuffix, label) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL returned by TCL cloud`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`Refusing non-HTTPS ${label} URL`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!host.endsWith(allowedDomainSuffix) || host === allowedDomainSuffix.slice(1)) {
    throw new Error(`Unexpected ${label} host "${host}" (expected *${allowedDomainSuffix})`);
  }
  return parsed.origin;
}

function extractAllowedIotHost(mqttEndpoint, region) {
  if (typeof mqttEndpoint !== "string" || !mqttEndpoint.trim()) {
    throw new Error("Missing mqtt_endpoint in TCL token response");
  }
  let parsed;
  try {
    parsed = new URL(mqttEndpoint.includes("://") ? mqttEndpoint : `https://${mqttEndpoint}`);
  } catch {
    throw new Error("Invalid mqtt_endpoint URL returned by TCL cloud");
  }
  const host = parsed.hostname.toLowerCase();
  const expectedSuffix = `.iot.${region}.amazonaws.com`;
  if (!host.endsWith(expectedSuffix) && !host.endsWith(".amazonaws.com")) {
    throw new Error(`Unexpected IoT host "${host}"`);
  }
  return host;
}

function signedTclHeaders(saasToken) {
  const timestamp = String(Date.now());
  const nonce = randomNonce(16);
  const sign = md5(timestamp + nonce + saasToken);
  return {
    platform: "android",
    appversion: "5.4.1",
    thomeversion: "4.8.1",
    accesstoken: saasToken,
    "accept-language": "en",
    timestamp,
    nonce,
    sign,
    "user-agent": "Android",
    "content-type": "application/json; charset=UTF-8",
  };
}

function signAwsV4({ method, host, canonicalUri, canonicalQuery = "", region, service, body = "", creds }) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256(body);

  const canonicalHeaders =
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n` +
    `x-amz-security-token:${creds.SessionToken}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");

  const kDate = hmac("AWS4" + creds.SecretKey, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  const kSigning = hmac(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  return {
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    "x-amz-security-token": creds.SessionToken,
    Authorization: `AWS4-HMAC-SHA256 Credential=${creds.AccessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

async function fetchWithTimeout(url, options = {}) {
  return fetch(url, {
    ...options,
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
}

function loadCustomZones() {
  if (!fs.existsSync(ZONES_PATH)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(ZONES_PATH, "utf8"));
    if (!Array.isArray(raw)) return [];
    const out = [];
    const seenIds = new Set();
    const seenKeys = new Set();
    for (const z of raw) {
      const id = Number(z?.id);
      let name = String(z?.name ?? "").trim().slice(0, 64);
      const areaType = typeof z?.areaType === "number" && Number.isInteger(z.areaType) ? z.areaType : null;
      if (!Number.isInteger(id) || id < 1 || seenIds.has(id) || !name) continue;
      const rects = Array.isArray(z?.rects) && z.rects.length > 0
        ? z.rects.filter((r) => Array.isArray(r) && r.length === 4)
        : Array.isArray(z?.vertexs) && z.vertexs.length === 4
          ? [z.vertexs]
          : [];
      if (rects.length === 0) continue;
      let key = `${name.toLowerCase()}|${areaType}`;
      let suffix = 2;
      while (seenKeys.has(key)) {
        name = `${name.slice(0, 58)} (${suffix++})`;
        key = `${name.toLowerCase()}|${areaType}`;
      }
      seenIds.add(id);
      seenKeys.add(key);
      out.push({ id, name, areaType, rects });
    }
    return out;
  } catch (err) {
    console.warn("[Zones] Could not parse zones.json:", err.message);
    return [];
  }
}

function toMatterAreas(zones) {
  return zones.map((z) => ({
    areaId: z.id,
    mapId: null,
    areaInfo: {
      locationInfo: {
        locationName: z.name,
        floorNumber: null,
        areaType: z.areaType,
      },
      landmarkInfo: null,
    },
  }));
}

function loadEnvFile() {
  if (!fs.existsSync(ENV_PATH)) return {};

  if (process.platform !== "win32") {
    const mode = fs.statSync(ENV_PATH).mode & 0o777;
    if ((mode & 0o077) !== 0) {
      console.warn(
        `[Security] Warning: ${ENV_PATH} has overly open permissions (${mode.toString(8)}). Run: chmod 600 ${ENV_PATH}`
      );
    }
  }

  const out = {};
  for (const line of fs.readFileSync(ENV_PATH, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const m = trimmed.match(/^([A-Z0-9_]+)\s*=\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    let val = m[2].trim();
    if (val.startsWith('"') && val.endsWith('"')) {
      try {
        val = JSON.parse(val);
      } catch {
        val = val.slice(1, -1);
      }
    } else if (val.startsWith("'") && val.endsWith("'")) {
      val = val.slice(1, -1);
    }
    out[key] = String(val);
  }
  return out;
}

function saveEnvFile(values) {
  const lines = [
    "# Generated by tcl-sweeva-matter (owner read/write only: chmod 600)",
    "# Do NOT commit this file to git.",
    `TCL_USER=${JSON.stringify(values.email)}`,
    `TCL_PASS_MD5=${JSON.stringify(values.passMd5)}`,
    `TCL_DEVICE_ID=${JSON.stringify(values.deviceId)}`,
    `TCL_PRODUCT_KEY=${JSON.stringify(values.productKey)}`,
    `TCL_DEVICE_NAME=${JSON.stringify(values.deviceName)}`,
    `TCL_MAP_ID=${values.mapId}`,
    `MATTER_PASSCODE=${values.passcode}`,
    `MATTER_DISCRIMINATOR=${values.discriminator}`,
    `MATTER_PORT=${values.matterPort}`,
    `POLL_INTERVAL_SEC=${values.pollIntervalSec}`,
  ];
  if (values.matterInterface) {
    lines.push(`MATTER_INTERFACE=${JSON.stringify(values.matterInterface)}`);
  }
  lines.push("");

  fs.writeFileSync(ENV_PATH, lines.join("\n"), { mode: 0o600 });
  if (process.platform !== "win32") {
    fs.chmodSync(ENV_PATH, 0o600);
  }
}

async function promptHidden(promptText) {
  if (!input.isTTY || typeof input.setRawMode !== "function") {
    const rl = readline.createInterface({ input, output });
    const answer = await rl.question(promptText);
    rl.close();
    return answer;
  }

  return new Promise((resolve, reject) => {
    output.write(promptText);
    let value = "";
    const wasRaw = input.isRaw;
    input.setRawMode(true);
    input.resume();
    input.setEncoding("utf8");

    const cleanup = () => {
      input.removeListener("data", onData);
      input.setRawMode(Boolean(wasRaw));
      input.pause();
    };

    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          output.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          output.write("\n");
          reject(new Error("Setup cancelled by user"));
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) {
            value = value.slice(0, -1);
            output.write("\b \b");
          }
          continue;
        }
        if (ch >= " ") {
          value += ch;
          output.write("*");
        }
      }
    };

    input.on("data", onData);
  });
}

class TclSweevaClient {
  constructor(cfg) {
    this.cfg = cfg;
    this.session = null;
  }

  async getSession(forceRefresh = false) {
    const nowSec = Math.floor(Date.now() / 1000);
    if (!forceRefresh && this.session && this.session.creds.Expiration - 300 > nowSec) {
      return this.session;
    }

    const authRes = await fetchWithTimeout(LOGIN_URL, {
      method: "POST",
      headers: {
        th_platform: "android",
        th_version: "4.8.1",
        th_appbulid: "830",
        "user-agent": "Android",
        "content-type": "application/json; charset=UTF-8",
      },
      body: JSON.stringify({
        equipment: 2,
        password: this.cfg.passMd5,
        osType: 1,
        username: this.cfg.email,
        clientVersion: "4.8.1",
        osVersion: "6.0",
        deviceModel: "AndroidAndroid SDK built for x86",
        captchaRule: 2,
        channel: "app",
      }),
    });
    const authJson = await authRes.json();
    if (!authRes.ok || authJson.status !== 1 || !authJson.token || !authJson.user?.username) {
      throw new Error(
        `TCL login failed (HTTP ${authRes.status}, status=${authJson.status ?? "unknown"}): ${authJson.msg || "check credentials"}`
      );
    }
    const ssoToken = authJson.token;
    const ssoId = authJson.user.username;

    const cloudRes = await fetchWithTimeout(CLOUD_URL_GET, {
      method: "POST",
      headers: { "user-agent": "Android", "content-type": "application/json; charset=UTF-8" },
      body: JSON.stringify({ ssoId, ssoToken }),
    });
    const cloudJson = await cloudRes.json();
    const cloud = cloudJson.data;
    if (!cloudRes.ok || !cloud?.cloud_region || !cloud?.cloud_url || !cloud?.device_url) {
      throw new Error(`Failed to resolve regional TCL cloud URLs (HTTP ${cloudRes.status})`);
    }

    const region = String(cloud.cloud_region).trim();
    if (!AWS_REGION_RE.test(region)) {
      throw new Error(`Invalid AWS region returned by TCL cloud: "${region}"`);
    }
    const cloudUrl = assertAllowedHttpsUrl(cloud.cloud_url, ".tcljd.com", "cloud_url");
    const deviceUrl = assertAllowedHttpsUrl(cloud.device_url, ".tcljd.com", "device_url");

    const tokRes = await fetchWithTimeout(`${cloudUrl}/v3/auth/refresh_tokens`, {
      method: "POST",
      headers: { "user-agent": "Android", "content-type": "application/json; charset=UTF-8" },
      body: JSON.stringify({ userId: ssoId, ssoToken, appId: APP_ID }),
    });
    const tokJson = await tokRes.json();
    const td = tokJson.data;
    const saasToken = td?.saas_token || td?.saasToken;
    const cognitoToken = td?.cognito_token || td?.cognitoToken;
    const mqttEndpoint = td?.mqtt_endpoint || td?.mqttEndpoint;
    if (!tokRes.ok || !saasToken || !cognitoToken || !mqttEndpoint) {
      throw new Error(`Failed to fetch TCL session tokens (HTTP ${tokRes.status})`);
    }
    const host = extractAllowedIotHost(mqttEndpoint, region);

    const awsRes = await fetchWithTimeout(`https://cognito-identity.${region}.amazonaws.com/`, {
      method: "POST",
      headers: {
        "User-Agent": "aws-sdk-android/2.22.6 Linux/6.1.23-android14 Dalvik/2.1.0/0 en_US",
        "X-Amz-Target": "AWSCognitoIdentityService.GetCredentialsForIdentity",
        "content-type": "application/x-amz-json-1.1",
      },
      body: JSON.stringify({
        IdentityId: decodeJwtPayload(cognitoToken).sub,
        Logins: { "cognito-identity.amazonaws.com": cognitoToken },
      }),
    });
    const awsJson = await awsRes.json();
    const creds = awsJson.Credentials;
    if (!awsRes.ok || !creds?.AccessKeyId || !creds?.SecretKey || !creds?.SessionToken) {
      throw new Error(`Failed to exchange AWS Cognito credentials (HTTP ${awsRes.status})`);
    }

    this.session = { region, host, cloudUrl, deviceUrl, saasToken, creds };
    return this.session;
  }

  async discoverVacuums() {
    const { deviceUrl, saasToken } = await this.getSession();
    const res = await fetchWithTimeout(`${deviceUrl}/v3/user/get_things`, {
      method: "POST",
      headers: signedTclHeaders(saasToken),
      body: "{}",
    });
    const json = await res.json();
    if (!res.ok || !Array.isArray(json.data)) {
      throw new Error(`Failed to fetch TCL device list (HTTP ${res.status})`);
    }
    const all = json.data.map((dev) => ({
      deviceId: dev.deviceId || dev.device_id || "",
      productKey: dev.productKey || dev.product_key || "",
      deviceName: dev.nickName || dev.nick_name || dev.deviceName || dev.device_name || "TCL Sweeva",
      category: dev.category || "",
      isOnline: String(dev.isOnline ?? dev.is_online ?? ""),
    }));
    const vacuums = all.filter((d) => d.category === "RV" && d.deviceId && d.productKey);
    return vacuums.length > 0 ? vacuums : all.filter((d) => d.deviceId && d.productKey);
  }

  async discoverMapId(deviceId) {
    try {
      const { cloudUrl, saasToken } = await this.getSession();
      const res = await fetchWithTimeout(
        `${cloudUrl}/v3/thing/current-map/get?device_id=${encodeURIComponent(deviceId)}`,
        {
          method: "GET",
          headers: signedTclHeaders(saasToken),
        }
      );
      if (!res.ok) return 0;
      const json = await res.json();
      const mapId = Number(json?.data?.mapData?.mapId);
      return Number.isSafeInteger(mapId) && mapId > 0 ? mapId : 0;
    } catch {
      return 0;
    }
  }

  locateRestoreTimer = null;
  locateSavedVolume = null;
  lastLocateAt = 0;

  async invokeService(serviceId, inputParams, { retried = false, includeMapId = true } = {}) {
    if (process.env.MATTER_DRY_RUN) {
      console.log(`[DRY RUN] invokeService(${serviceId})`, inputParams);
      return;
    }
    const { region, host, creds } = await this.getSession(retried);
    const nowMs = Date.now();
    const params = {
      ...inputParams,
      msgId: `${nowMs}_${randDigits(3)}`,
    };
    if (includeMapId && this.cfg.mapId > 0) {
      params.mapId = this.cfg.mapId;
    }
    const body = JSON.stringify({
      payload: {
        serviceId,
        inputParams: params,
      },
      msgId: `100001-${randDigits(19)}`,
      timestamp: nowMs,
      clientToken: `mobile_${nowMs}${randDigits(10)}`,
      version: "1.0",
    });

    const topic = `sys/${this.cfg.productKey}/${this.cfg.deviceId}/thing/service/invoke`;
    const reqPath = `/topics/${encodeURIComponent(topic)}`;
    const canonicalUri = `/topics/${encodeURIComponent(encodeURIComponent(topic))}`;
    const canonicalQuery = "qos=0";

    const res = await fetchWithTimeout(`https://${host}${reqPath}?${canonicalQuery}`, {
      method: "POST",
      headers: {
        ...signAwsV4({ method: "POST", host, canonicalUri, canonicalQuery, region, service: "iotdata", body, creds }),
        "content-type": "application/json",
      },
      body,
    });
    if (res.status === 403 && !retried) {
      this.session = null;
      return this.invokeService(serviceId, inputParams, { retried: true, includeMapId });
    }
    if (!res.ok) {
      throw new Error(`Sweeva invoke(${serviceId}) failed with HTTP ${res.status}`);
    }
    console.log(`[TCL] ${serviceId} -> HTTP 200 OK`);
  }

  async updateShadowDesired(desired, retried = false) {
    if (process.env.MATTER_DRY_RUN) {
      console.log("[DRY RUN] updateShadowDesired", desired);
      return;
    }
    const { region, host, creds } = await this.getSession(retried);
    const nowMs = Date.now();
    const body = JSON.stringify({
      state: { desired },
      clientToken: `mobile_${nowMs}${randDigits(6)}`,
    });

    const topic = `$aws/things/${this.cfg.deviceId}/shadow/update`;
    const reqPath = `/topics/${encodeURIComponent(topic)}`;
    const canonicalUri = `/topics/${encodeURIComponent(encodeURIComponent(topic))}`;
    const canonicalQuery = "qos=0";

    const res = await fetchWithTimeout(`https://${host}${reqPath}?${canonicalQuery}`, {
      method: "POST",
      headers: {
        ...signAwsV4({ method: "POST", host, canonicalUri, canonicalQuery, region, service: "iotdata", body, creds }),
        "content-type": "application/json",
      },
      body,
    });
    if (res.status === 403 && !retried) {
      this.session = null;
      return this.updateShadowDesired(desired, true);
    }
    if (!res.ok) {
      throw new Error(`Sweeva shadow update failed with HTTP ${res.status}`);
    }
    console.log("[TCL] shadow desired updated:", JSON.stringify(desired));
  }

  async getShadow(retried = false) {
    if (process.env.MATTER_DRY_RUN) return null;
    const { region, host, creds } = await this.getSession(retried);
    const canonicalUri = `/things/${encodeURIComponent(this.cfg.deviceId)}/shadow`;
    const res = await fetchWithTimeout(`https://${host}${canonicalUri}`, {
      method: "GET",
      headers: signAwsV4({ method: "GET", host, canonicalUri, region, service: "iotdata", creds }),
    });
    if (res.status === 403 && !retried) {
      this.session = null;
      return this.getShadow(true);
    }
    if (!res.ok) {
      throw new Error(`Sweeva getShadow failed with HTTP ${res.status}`);
    }
    return res.json();
  }

  startCleaning(cleanTimes = 1) {
    return this.invokeService("houseClean", { cleanTimes, cleanMode: 0 });
  }

  pauseCleaning() {
    return this.invokeService("cleanSwitch", { value: 0 });
  }

  resumeCleaning() {
    return this.invokeService("cleanSwitch", { value: 1 });
  }

  returnToDock() {
    return this.invokeService("chargeSwitch", { value: 1 });
  }

  async getCurrentMap(retried = false) {
    if (process.env.MATTER_DRY_RUN) return null;
    const { cloudUrl, saasToken } = await this.getSession(retried);
    const res = await fetchWithTimeout(
      `${cloudUrl}/v3/thing/current-map/get?device_id=${encodeURIComponent(this.cfg.deviceId)}`,
      {
        method: "GET",
        headers: signedTclHeaders(saasToken),
      }
    );
    if ((res.status === 401 || res.status === 403) && !retried) {
      this.session = null;
      return this.getCurrentMap(true);
    }
    if (!res.ok) {
      throw new Error(`Sweeva getCurrentMap failed with HTTP ${res.status}`);
    }
    return (await res.json())?.data?.mapData || null;
  }

  async cleanZones(zones, cleanTimes = 1) {
    if (!zones || zones.length === 0) {
      return this.startCleaning(cleanTimes);
    }
    if (process.env.MATTER_DRY_RUN) {
      console.log("[DRY RUN] cleanZones:", zones.map((z) => z.name));
      return;
    }
    // Always fetch live map first so ALL existing no-go ("forbid") zones are preserved untouched!
    const mapData = await this.getCurrentMap();
    const activeMapId = Number(mapData?.mapId) || this.cfg.mapId;
    const forbidZones = (mapData?.area || [])
      .filter((a) => a.active === "forbid")
      .map((a) => ({
        id: a.id,
        active: "forbid",
        mode: a.mode || "default",
        vertexs: a.vertexs,
        name: a.name || "default",
        tag: a.tag || "default",
      }));

    const maxForbidId = forbidZones.reduce((mx, a) => Math.max(mx, Number(a.id) || 0), 200);
    const normalZones = [];
    let nextId = maxForbidId + 1;
    for (const z of zones) {
      const rects = Array.isArray(z.rects) && z.rects.length > 0 ? z.rects : z.vertexs ? [z.vertexs] : [];
      for (const vertexs of rects) {
        normalZones.push({
          id: nextId++,
          active: "normal",
          mode: "default",
          vertexs,
          name: "default",
          tag: "default",
        });
      }
    }

    console.log(
      `[TCL] Sending designRegion (${normalZones.length} clean zone(s), preserving ${forbidZones.length} no-go zone(s))...`
    );
    await this.invokeService(
      "designRegion",
      {
        areaInfo: {
          autoAreaValue: [],
          value: [...normalZones, ...forbidZones],
          mapId: activeMapId,
        },
      },
      { includeMapId: false }
    );
    await new Promise((r) => setTimeout(r, 500));
    await this.invokeService("regionClean", {
      regionArray: normalZones.map((z) => z.id),
      cleanMode: 1,
      cleanTimes,
    });
  }

  setFanMode(fanMode) {
    if (!Number.isInteger(fanMode) || fanMode < 0 || fanMode > 3) {
      throw new Error(`Invalid fanMode: ${fanMode}`);
    }
    return this.updateShadowDesired({ fanMode });
  }

  async findRobot({ locateVolume = 80, restoreDelayMs = 6000 } = {}) {
    if (process.env.MATTER_DRY_RUN) {
      console.log("[DRY RUN] findRobot (with auto-unmute)");
      return;
    }
    const now = Date.now();
    if (now - this.lastLocateAt < 2500) {
      if (this.locateSavedVolume !== null) {
        this._scheduleVolumeRestore(restoreDelayMs);
      }
      return;
    }
    this.lastLocateAt = now;

    if (this.locateSavedVolume === null) {
      try {
        const shadow = await this.getShadow();
        const reported = shadow?.state?.reported;
        const origVol = typeof reported?.volumeValue === "number" ? reported.volumeValue : 50;
        const origSwitch = typeof reported?.volumeSwitch === "number" ? reported.volumeSwitch : 0;
        if (origVol < 30 || origSwitch === 1) {
          this.locateSavedVolume = { volumeValue: origVol, volumeSwitch: origSwitch };
          console.log(`[TCL] Temporarily unmuting (${origVol} -> ${locateVolume}) for Find Robot...`);
          await this.updateShadowDesired({ volumeValue: locateVolume, volumeSwitch: 0 });
          await new Promise((r) => setTimeout(r, 1200));
        }
      } catch (err) {
        console.warn("[TCL] Could not check/unmute volume before findRobot:", err.message);
      }
    }

    await this.invokeService("findRobot", { find: 1 }, { includeMapId: false });

    if (this.locateSavedVolume !== null) {
      this._scheduleVolumeRestore(restoreDelayMs);
    }
  }

  _scheduleVolumeRestore(delayMs) {
    if (this.locateRestoreTimer) clearTimeout(this.locateRestoreTimer);
    this.locateRestoreTimer = setTimeout(async () => {
      this.locateRestoreTimer = null;
      await this.restoreVolumeIfNeeded();
    }, delayMs);
  }

  async restoreVolumeIfNeeded() {
    if (this.locateRestoreTimer) {
      clearTimeout(this.locateRestoreTimer);
      this.locateRestoreTimer = null;
    }
    if (this.locateSavedVolume === null) return;
    const saved = this.locateSavedVolume;
    this.locateSavedVolume = null;
    try {
      console.log(`[TCL] Restoring original volume (volumeValue=${saved.volumeValue}, volumeSwitch=${saved.volumeSwitch})`);
      await this.updateShadowDesired(saved);
    } catch (err) {
      console.warn("[TCL] Volume restore warning:", err.message);
    }
  }
}

async function resolveConfig() {
  const fileEnv = loadEnvFile();
  const isDryRun = Boolean(process.env.MATTER_DRY_RUN);

  let email = (process.env.TCL_USER ?? fileEnv.TCL_USER ?? "").trim();
  const rawPass = process.env.TCL_PASS ?? fileEnv.TCL_PASS ?? "";
  let passMd5 = (process.env.TCL_PASS_MD5 ?? fileEnv.TCL_PASS_MD5 ?? "").trim().toLowerCase();
  if (!passMd5 && rawPass) {
    passMd5 = md5(rawPass);
  }

  let deviceId = (process.env.TCL_DEVICE_ID ?? fileEnv.TCL_DEVICE_ID ?? "").trim();
  let productKey = (process.env.TCL_PRODUCT_KEY ?? fileEnv.TCL_PRODUCT_KEY ?? "").trim();
  let deviceName = (process.env.TCL_DEVICE_NAME ?? fileEnv.TCL_DEVICE_NAME ?? "").trim();
  let mapId = Number(process.env.TCL_MAP_ID ?? fileEnv.TCL_MAP_ID ?? 0);
  if (!Number.isSafeInteger(mapId) || mapId < 0) mapId = 0;

  let passcode = Number(process.env.MATTER_PASSCODE ?? fileEnv.MATTER_PASSCODE ?? 0);
  let discriminator = Number(process.env.MATTER_DISCRIMINATOR ?? fileEnv.MATTER_DISCRIMINATOR ?? -1);
  const matterPort = Number(process.env.MATTER_PORT ?? fileEnv.MATTER_PORT ?? 5541);
  const pollIntervalSec = Math.max(10, Number(process.env.POLL_INTERVAL_SEC ?? fileEnv.POLL_INTERVAL_SEC ?? 30) || 30);
  const matterInterface = (process.env.MATTER_INTERFACE ?? fileEnv.MATTER_INTERFACE ?? "").trim();

  if (!Number.isInteger(matterPort) || matterPort < 1024 || matterPort > 65535) {
    throw new Error(`MATTER_PORT must be an integer between 1024 and 65535 (got ${matterPort})`);
  }

  if (isDryRun) {
    return {
      email: "dry-run@example.invalid",
      passMd5: "00000000000000000000000000000000",
      deviceId: deviceId || "DRYRUN00001",
      productKey: productKey || "DryRunProductKey",
      deviceName: deviceName || "TCL Sweeva",
      mapId,
      passcode: isValidMatterPasscode(passcode) ? passcode : generateMatterPasscode(),
      discriminator: isValidMatterDiscriminator(discriminator) ? discriminator : crypto.randomInt(0, 4096),
      matterPort,
      pollIntervalSec,
      matterInterface,
    };
  }

  let dirty = false;

  if (!email || !passMd5) {
    if (!input.isTTY) {
      throw new Error(
        `Missing TCL_USER / TCL_PASS_MD5 (or TCL_PASS). Run 'npm start' interactively once or create ${ENV_PATH}.`
      );
    }
    console.log("First-time setup — your password is hashed locally (MD5) and never stored in plaintext.\n");
    const rl = readline.createInterface({ input, output });
    if (!email) {
      email = (await rl.question("TCL Home email / username: ")).trim();
    }
    rl.close();
    if (!passMd5) {
      const pw = await promptHidden("TCL Home password: ");
      if (!pw) throw new Error("Password cannot be empty.");
      passMd5 = md5(pw);
    }
    dirty = true;
  }

  if (!MD5_HEX_RE.test(passMd5)) {
    throw new Error("TCL_PASS_MD5 must be a 32-character hexadecimal MD5 hash.");
  }

  if (!isValidMatterPasscode(passcode)) {
    passcode = generateMatterPasscode();
    dirty = true;
  }
  if (!isValidMatterDiscriminator(discriminator)) {
    discriminator = crypto.randomInt(0, 4096);
    dirty = true;
  }

  // Auto-discover Sweeva device & mapId if not already configured
  const bootstrapClient = new TclSweevaClient({ email, passMd5, deviceId, productKey, mapId });
  if (!deviceId || !productKey) {
    console.log("Discovering TCL Sweeva vacuum(s) on your account...");
    const vacuums = await bootstrapClient.discoverVacuums();
    if (vacuums.length === 0) {
      throw new Error("No TCL devices found on this account.");
    }

    let selected = vacuums[0];
    if (vacuums.length > 1) {
      if (!input.isTTY) {
        const summary = vacuums.map((v) => `${v.deviceName} (id=${v.deviceId})`).join(", ");
        throw new Error(`Multiple devices found (${summary}). Set TCL_DEVICE_ID and TCL_PRODUCT_KEY in ${ENV_PATH}.`);
      }
      console.log("\nFound multiple TCL devices:");
      vacuums.forEach((v, idx) => {
        console.log(`  [${idx + 1}] ${v.deviceName} (category=${v.category || "?"}, id=${v.deviceId})`);
      });
      const rl = readline.createInterface({ input, output });
      const choice = Number((await rl.question(`Select device [1-${vacuums.length}]: `)).trim());
      rl.close();
      if (!Number.isInteger(choice) || choice < 1 || choice > vacuums.length) {
        throw new Error("Invalid device selection.");
      }
      selected = vacuums[choice - 1];
    }

    deviceId = selected.deviceId;
    productKey = selected.productKey;
    deviceName = deviceName || selected.deviceName;
    console.log(`Selected vacuum: ${deviceName} (${deviceId})`);
    dirty = true;
  }

  if (!SAFE_ID_RE.test(deviceId) || !SAFE_ID_RE.test(productKey)) {
    throw new Error("Invalid TCL_DEVICE_ID or TCL_PRODUCT_KEY format.");
  }

  if (!mapId) {
    const discoveredMapId = await bootstrapClient.discoverMapId(deviceId);
    if (discoveredMapId > 0) {
      mapId = discoveredMapId;
      console.log(`Discovered active floor mapId: ${mapId}`);
      dirty = true;
    }
  }

  deviceName = (deviceName || "TCL Sweeva").slice(0, 32);

  if (dirty && (!fs.existsSync(ENV_PATH) || input.isTTY)) {
    saveEnvFile({
      email,
      passMd5,
      deviceId,
      productKey,
      deviceName,
      mapId,
      passcode,
      discriminator,
      matterPort,
      pollIntervalSec,
      matterInterface,
    });
    console.log(`Saved configuration to ${ENV_PATH} (chmod 600, hashed password only).`);
  }

  return {
    email,
    passMd5,
    deviceId,
    productKey,
    deviceName,
    mapId,
    passcode,
    discriminator,
    matterPort,
    pollIntervalSec,
    matterInterface,
  };
}

async function main() {
  const cfg = await resolveConfig();
  const tcl = new TclSweevaClient(cfg);

  // Persist Matter commissioning fabric state cleanly in owner-only ./matter-storage
  fs.mkdirSync(STORAGE_DIR, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    fs.chmodSync(STORAGE_DIR, 0o700);
  }

  const env = Environment.default;
  env.vars.set("storage.path", STORAGE_DIR);
  if (cfg.matterInterface) {
    env.vars.set("mdns.networkInterface", cfg.matterInterface);
    console.log(`[Matter] Pinning mDNS to network interface: ${cfg.matterInterface}`);
  }

  const FAN_MODE_LABELS = ["Quiet", "Standard", "Strong", "Max"];
  let customZones = loadCustomZones();
  let zonesById = new Map(customZones.map((z) => [z.id, z]));
  if (customZones.length > 0) {
    console.log(`[Zones] Loaded ${customZones.length} custom room/area zone(s): ${customZones.map((z) => z.name).join(", ")}`);
  }
  let vacuumEndpoint = null;

  class SweevaServiceAreaServer extends ServiceAreaServer {}

  class SweevaCleanModeServer extends RvcCleanModeServer.with(RvcCleanMode.Feature.DirectModeChange) {
    async changeToMode({ newMode }) {
      const result = super.changeToMode({ newMode });
      if (result.status !== ModeBase.ModeChangeStatus.Success) {
        return result;
      }
      try {
        console.log(`[Matter] Suction -> ${FAN_MODE_LABELS[newMode] ?? newMode} (fanMode=${newMode})`);
        await tcl.setFanMode(newMode);
      } catch (err) {
        console.error("[Matter] setFanMode error:", err.message);
      }
      return result;
    }
  }

  class SweevaRunModeServer extends RvcRunModeServer {
    async changeToMode({ newMode }) {
      const result = super.changeToMode({ newMode });
      if (result.status !== ModeBase.ModeChangeStatus.Success) {
        return result;
      }
      try {
        if (newMode === 1) {
          const selectedIds = this.agent.get(SweevaServiceAreaServer).state.selectedAreas ?? [];
          const selectedZones = selectedIds.map((id) => zonesById.get(id)).filter(Boolean);
          if (selectedZones.length > 0) {
            console.log(`[Matter] Command -> Clean Zone(s): ${selectedZones.map((z) => z.name).join(", ")}`);
            await tcl.cleanZones(selectedZones, 1);
          } else {
            console.log("[Matter] Command -> Start Whole-House Cleaning");
            await tcl.startCleaning(1);
          }
          this.agent.get(SweevaOperationalStateServer).state.operationalState =
            RvcOperationalState.OperationalState.Running;
        } else if (newMode === 0) {
          console.log("[Matter] Command -> Return to Dock");
          await tcl.returnToDock();
          this.agent.get(SweevaOperationalStateServer).state.operationalState =
            RvcOperationalState.OperationalState.SeekingCharger;
        }
      } catch (err) {
        console.error("[Matter] changeToMode error:", err.message);
      }
      return result;
    }
  }

  class SweevaOperationalStateServer extends RoboticVacuumCleanerRequirements.RvcOperationalStateServer {
    async goHome() {
      console.log("[Matter] Command -> Send to Dock (goHome)");
      try {
        await tcl.returnToDock();
        this.state.operationalState = RvcOperationalState.OperationalState.SeekingCharger;
        this.agent.get(SweevaRunModeServer).state.currentMode = 0;
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.NoError } };
      } catch (err) {
        console.error("[Matter] goHome error:", err.message);
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.UnableToCompleteOperation } };
      }
    }

    async pause() {
      console.log("[Matter] Command -> Pause (cleanSwitch=0)");
      try {
        await tcl.pauseCleaning();
        this.state.operationalState = RvcOperationalState.OperationalState.Paused;
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.NoError } };
      } catch (err) {
        console.error("[Matter] pause error:", err.message);
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.UnableToCompleteOperation } };
      }
    }

    async resume() {
      const wasPaused = this.state.operationalState === RvcOperationalState.OperationalState.Paused;
      console.log(`[Matter] Command -> Resume (${wasPaused ? "cleanSwitch=1" : "start"})`);
      try {
        if (wasPaused) {
          await tcl.resumeCleaning();
        } else {
          const selectedIds = this.agent.get(SweevaServiceAreaServer).state.selectedAreas ?? [];
          const selectedZones = selectedIds.map((id) => zonesById.get(id)).filter(Boolean);
          if (selectedZones.length > 0) {
            await tcl.cleanZones(selectedZones, 1);
          } else {
            await tcl.startCleaning(1);
          }
          this.agent.get(SweevaRunModeServer).state.currentMode = 1;
        }
        this.state.operationalState = RvcOperationalState.OperationalState.Running;
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.NoError } };
      } catch (err) {
        console.error("[Matter] resume error:", err.message);
        return { commandResponseState: { errorStateId: RvcOperationalState.ErrorState.UnableToStartOrResume } };
      }
    }
  }

  class SweevaIdentifyServer extends IdentifyServer {
    identify({ identifyTime }) {
      super.identify({ identifyTime });
      if (identifyTime > 0) {
        console.log(`[Matter] Command -> Play Sound to Locate (identifyTime=${identifyTime}s)`);
        tcl.findRobot().catch((err) => console.error("[Matter] findRobot error:", err.message));
      }
    }
  }

  const BatteryPowerSourceServer = PowerSourceServer.with(
    PowerSource.Feature.Battery,
    PowerSource.Feature.Rechargeable
  );

  const SweevaVacuumDevice = RoboticVacuumCleanerDevice.with(
    SweevaIdentifyServer,
    SweevaRunModeServer,
    SweevaCleanModeServer,
    SweevaOperationalStateServer,
    SweevaServiceAreaServer,
    BatteryPowerSourceServer
  );

  const nodeId = `tcl-sweeva-${cfg.deviceId.toLowerCase().replace(/[^a-z0-9]/g, "")}`;
  const productLabel = cfg.deviceName.replace(/^tcl\s+/i, "").trim() || "Sweeva";

  const node = await ServerNode.create({
    id: nodeId,
    network: {
      port: cfg.matterPort,
    },
    commissioning: {
      passcode: cfg.passcode,
      discriminator: cfg.discriminator,
    },
    productDescription: {
      name: cfg.deviceName,
      deviceType: RoboticVacuumCleanerDevice.deviceType,
    },
    basicInformation: {
      vendorName: "TCL",
      vendorId: VendorId(0xfff1),
      nodeLabel: cfg.deviceName,
      productName: productLabel,
      productLabel,
      productId: 0x6500,
      hardwareVersion: 1,
      softwareVersion: 1,
      serialNumber: cfg.deviceId.slice(0, 32),
      uniqueId: `tcl-sweeva-${cfg.deviceId}`.slice(0, 32),
    },
  });

  vacuumEndpoint = new Endpoint(SweevaVacuumDevice, {
    id: "vacuum",
    identify: {
      identifyType: Identify.IdentifyType.AudibleBeep,
    },
    serviceArea: {
      supportedAreas: toMatterAreas(customZones),
      selectedAreas: [],
      currentArea: null,
    },
    rvcRunMode: {
      supportedModes: [
        { label: "Idle", mode: 0, modeTags: [{ value: RvcRunMode.ModeTag.Idle }] },
        { label: "Cleaning", mode: 1, modeTags: [{ value: RvcRunMode.ModeTag.Cleaning }] },
      ],
      currentMode: 0,
    },
    rvcCleanMode: {
      supportedModes: [
        {
          label: "Quiet",
          mode: 0,
          modeTags: [{ value: RvcCleanMode.ModeTag.Vacuum }, { value: RvcCleanMode.ModeTag.Quiet }],
        },
        {
          label: "Standard",
          mode: 1,
          modeTags: [{ value: RvcCleanMode.ModeTag.Vacuum }, { value: RvcCleanMode.ModeTag.Auto }],
        },
        {
          label: "Strong",
          mode: 2,
          modeTags: [{ value: RvcCleanMode.ModeTag.Vacuum }, { value: RvcCleanMode.ModeTag.DeepClean }],
        },
        {
          label: "Max",
          mode: 3,
          modeTags: [{ value: RvcCleanMode.ModeTag.Vacuum }, { value: RvcCleanMode.ModeTag.Max }],
        },
      ],
      currentMode: 1,
    },
    rvcOperationalState: {
      phaseList: null,
      currentPhase: null,
      operationalStateList: [
        { operationalStateId: RvcOperationalState.OperationalState.Stopped },
        { operationalStateId: RvcOperationalState.OperationalState.Running },
        { operationalStateId: RvcOperationalState.OperationalState.Paused },
        { operationalStateId: RvcOperationalState.OperationalState.Error },
        { operationalStateId: RvcOperationalState.OperationalState.SeekingCharger },
        { operationalStateId: RvcOperationalState.OperationalState.Charging },
        { operationalStateId: RvcOperationalState.OperationalState.Docked },
      ],
      operationalState: RvcOperationalState.OperationalState.Docked,
      operationalError: { errorStateId: RvcOperationalState.ErrorState.NoError },
    },
    powerSource: {
      status: PowerSource.PowerSourceStatus.Active,
      order: 0,
      description: "Battery",
      batPresent: true,
      batReplacementNeeded: false,
      batPercentRemaining: 200,
      batChargeLevel: PowerSource.BatChargeLevel.Ok,
      batChargeState: PowerSource.BatChargeState.IsAtFullCharge,
      batReplaceability: PowerSource.BatReplaceability.NotReplaceable,
    },
  });

  await node.add(vacuumEndpoint);

  let syncInFlight = false;
  const syncFromShadow = async () => {
    if (syncInFlight) return;
    syncInFlight = true;
    try {
      const shadow = await tcl.getShadow();
      const reported = shadow?.state?.reported;
      if (!reported) return;

      const battery = typeof reported.battery === "number" ? reported.battery : 100;
      const status = reported.currentStatus;

      let runMode = 0;
      let opState = RvcOperationalState.OperationalState.Docked;
      let chargeState = PowerSource.BatChargeState.IsNotCharging;

      if (status === 1) {
        runMode = 1;
        opState = RvcOperationalState.OperationalState.Running;
      } else if (status === 2) {
        runMode = 1;
        opState = RvcOperationalState.OperationalState.Paused;
      } else if (status === 6) {
        runMode = 0;
        opState = RvcOperationalState.OperationalState.SeekingCharger;
      } else if (status === 7) {
        runMode = 0;
        opState = RvcOperationalState.OperationalState.Paused;
      } else {
        // 3 = Docked / Charging
        runMode = 0;
        if (battery >= 99) {
          opState = RvcOperationalState.OperationalState.Docked;
          chargeState = PowerSource.BatChargeState.IsAtFullCharge;
        } else {
          opState = RvcOperationalState.OperationalState.Charging;
          chargeState = PowerSource.BatChargeState.IsCharging;
        }
      }

      const batChargeLevel =
        battery <= 10
          ? PowerSource.BatChargeLevel.Critical
          : battery <= 20
            ? PowerSource.BatChargeLevel.Warning
            : PowerSource.BatChargeLevel.Ok;

      const fanMode =
        typeof reported.fanMode === "number" && reported.fanMode >= 0 && reported.fanMode <= 3
          ? reported.fanMode
          : undefined;

      const patch = {
        rvcRunMode: { currentMode: runMode },
        rvcOperationalState: { operationalState: opState },
        powerSource: {
          batPercentRemaining: Math.min(200, Math.max(0, Math.round(battery * 2))),
          batChargeLevel,
          batChargeState: chargeState,
        },
      };
      if (fanMode !== undefined) {
        patch.rvcCleanMode = { currentMode: fanMode };
      }

      await vacuumEndpoint.set(patch);
    } catch (err) {
      console.warn("[TCL] Shadow sync warning:", err.message);
    } finally {
      syncInFlight = false;
    }
  };

  await node.start();

  const { qrPairingCode, manualPairingCode } = node.state.commissioning.pairingCodes;
  console.log("\n========================================================");
  console.log(`  ${cfg.deviceName} — Native Matter Robot Vacuum Ready!`);
  console.log("========================================================");
  if (!node.lifecycle.isCommissioned) {
    console.log("\nScan this QR code in Apple Home (+ -> Add Accessory):\n");
    qrcode.generate(qrPairingCode, { small: true });
    console.log(`Manual Pairing Code: ${manualPairingCode}`);
    console.log(`QR Payload:          ${qrPairingCode}\n`);
  } else {
    console.log("Already paired with Matter controller! Running live sync...\n");
  }

  if (process.env.MATTER_DRY_RUN) {
    await node.close();
    console.log("[DRY RUN] Verified Matter RVC node startup & shutdown cleanly!");
    process.exit(0);
  }

  await syncFromShadow();
  const pollTimer = setInterval(syncFromShadow, cfg.pollIntervalSec * 1000);

  // Hot-reload custom zones whenever zones.json is updated by zones-editor.mjs
  let reloadTimer = null;
  let watcher = null;
  const zonesDir = path.dirname(ZONES_PATH);
  const zonesBase = path.basename(ZONES_PATH);
  try {
    watcher = fs.watch(zonesDir, (_ev, fname) => {
      if (fname && fname !== zonesBase) return;
      if (reloadTimer) clearTimeout(reloadTimer);
      reloadTimer = setTimeout(async () => {
        try {
          customZones = loadCustomZones();
          zonesById = new Map(customZones.map((z) => [z.id, z]));
          await vacuumEndpoint.set({
            serviceArea: {
              selectedAreas: [],
              currentArea: null,
              supportedAreas: toMatterAreas(customZones),
            },
          });
          console.log(`[Zones] Hot-reloaded ${customZones.length} zone(s) into Matter ServiceArea!`);
        } catch (err) {
          console.warn("[Zones] Hot-reload warning:", err.message);
        }
      }, 300);
    });
  } catch {}

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pollTimer);
    if (reloadTimer) clearTimeout(reloadTimer);
    if (watcher) watcher.close();
    console.log("\nShutting down Matter server...");
    try {
      await tcl.restoreVolumeIfNeeded();
      await node.close();
    } finally {
      process.exit(0);
    }
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error("Fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
