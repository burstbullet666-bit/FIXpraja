import fs from "fs";
import path from "path";
import os from "os";
import http from "http";
import https from "https";
import { AgentError, classifyNetworkError } from "./diagnostics.mjs";

const CREDS_FILE = path.join(os.homedir(), ".protmanigments.json");
const TRANSIENT_HTTP_STATUS = new Set([502, 503, 504]);
const RETRY_DELAYS_MS = [1000, 2500];

export function loadSavedCreds() {
  if (!fs.existsSync(CREDS_FILE)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(CREDS_FILE, "utf8"));
    if (raw && typeof raw.url === "string" && typeof raw.token === "string") {
      return {
        url: raw.url.trim(),
        token: raw.token.trim(),
        gate: typeof raw.gate === "string" ? raw.gate.trim() : "",
        name: typeof raw.name === "string" ? raw.name.trim() : "",
        nodeId: typeof raw.nodeId === "string" ? raw.nodeId.trim() : "",
        publicKeyPem: typeof raw.publicKeyPem === "string" ? raw.publicKeyPem : "",
      };
    }
  } catch {}
  return null;
}

export function saveCreds({ url, token, gate = "", name = "", nodeId = "", publicKeyPem = "" }) {
  const data = {
    url: url.trim(),
    token: token.trim(),
    gate: gate.trim(),
    name: name.trim(),
    nodeId: nodeId.trim(),
    publicKeyPem: String(publicKeyPem || ""),
    updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(CREDS_FILE, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  return CREDS_FILE;
}

function toHttpFromWs(wsUrl) {
  if (wsUrl.startsWith("wss://")) return "https://" + wsUrl.slice(6);
  if (wsUrl.startsWith("ws://")) return "http://" + wsUrl.slice(5);
  return wsUrl;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function postJson(urlStr, headers, bodyObj, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = JSON.stringify(bodyObj);
    const lib = u.protocol === "http:" ? http : https;

    const req = lib.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === "http:" ? 80 : 443),
        path: u.pathname + u.search,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "Content-Length": Buffer.byteLength(body),
          ...headers,
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode || 0, text });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("PAIRING_TIMEOUT"));
    });
    req.on("error", (err) => reject(classifyNetworkError(err, u.hostname)));
    req.write(body);
    req.end();
  });
}

export async function exchangePairingPin({ relayUrl, pin, gate = "", name = "" }) {
  const base = toHttpFromWs(relayUrl).replace(/\/ws\/?$/, "").replace(/\/+$/, "");
  const pairEndpoint = `${base}/pair`;

  const headers = {};
  if (gate) headers["X-HB-Gate"] = gate;

  const payload = {
    pin: String(pin).trim(),
    nodeId: String(name || os.hostname()).trim(),
    platform: process.platform,
    arch: process.arch,
  };

  let res = null;
  let lastErr = null;

  // Retry ONLY on transient network/upstream errors; NEVER retry 4xx/PIN failures
  for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
    try {
      res = await postJson(pairEndpoint, headers, payload);
      if (TRANSIENT_HTTP_STATUS.has(res.status) && attempt < RETRY_DELAYS_MS.length) {
        await sleep(RETRY_DELAYS_MS[attempt]);
        continue;
      }
      lastErr = null;
      break;
    } catch (err) {
      lastErr = classifyNetworkError(err);
      if (lastErr.retryable && attempt < RETRY_DELAYS_MS.length) {
        await sleep(RETRY_DELAYS_MS[attempt]);
        continue;
      }
      throw lastErr;
    }
  }

  if (lastErr) throw lastErr;

  let json = {};
  try {
    json = res.text ? JSON.parse(res.text) : {};
  } catch {}

  if (TRANSIENT_HTTP_STATUS.has(res.status)) {
    throw new AgentError(
      "NETWORK",
      json.error || `HTTP_${res.status}`,
      `Pairing relay/barrier temporarily unavailable (HTTP ${res.status}). Check if Hex-Barrier is online.`,
      { retryable: true }
    );
  }

  if (res.status < 200 || res.status >= 300 || !json.sessionToken) {
    const code = json.error || `HTTP_${res.status}`;
    const detail = json.error || `HTTP ${res.status} (${res.text.slice(0, 120)})`;
    throw new AgentError("PAIRING", code, detail, { retryable: false });
  }

  return {
    url: relayUrl,
    token: json.sessionToken,
    nodeId: json.nodeId || name || os.hostname(),
    publicKeyPem: json.publicKeyPem || "",
    gate,
  };
}
