import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";

const TRANSIENT_NET_CODES = new Set([
  "EAI_AGAIN",
  "ETIMEDOUT",
  "ECONNRESET",
  "ECONNREFUSED",
  "EPIPE",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "PAIRING_TIMEOUT",
]);

const DNS_CODES = new Set(["ENOTFOUND", "EAI_AGAIN", "EAI_NONAME", "EAI_NODATA", "EAI_FAIL"]);

export class AgentError extends Error {
  constructor(category, code, message, { retryable = false, cause = null } = {}) {
    super(message);
    this.name = "AgentError";
    this.category = category; // "NETWORK" | "PAIRING" | "RUNTIME"
    this.code = code || "UNKNOWN";
    this.retryable = Boolean(retryable);
    if (cause) this.cause = cause;
  }
}

export function classifyNetworkError(err, host = "") {
  if (err instanceof AgentError) return err;
  const code = String(err?.code || err?.message || "NET_ERROR");
  const msg = String(err?.message || "Network error");
  const target = host ? ` (${host})` : "";

  if (DNS_CODES.has(code)) {
    const retryable = code === "EAI_AGAIN";
    return new AgentError(
      "NETWORK",
      code,
      `DNS lookup failed${target}: ${code} — sandbox/environment may have no DNS or outbound internet access.`,
      { retryable, cause: err }
    );
  }

  if (
    code.startsWith("CERT_") ||
    code.startsWith("ERR_TLS_") ||
    code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    code === "SELF_SIGNED_CERT_IN_CHAIN"
  ) {
    return new AgentError(
      "NETWORK",
      code,
      `TLS certificate verification failed${target}: ${msg}`,
      { retryable: false, cause: err }
    );
  }

  if (code === "PAIRING_TIMEOUT" || code === "ETIMEDOUT") {
    return new AgentError(
      "NETWORK",
      code,
      `Connection timed out${target}: firewall, proxy, or outbound network block.`,
      { retryable: true, cause: err }
    );
  }

  if (TRANSIENT_NET_CODES.has(code)) {
    return new AgentError(
      "NETWORK",
      code,
      `Network transport error${target}: ${code} (${msg})`,
      { retryable: true, cause: err }
    );
  }

  return new AgentError("NETWORK", code, `Network error${target}: ${msg}`, {
    retryable: false,
    cause: err,
  });
}

export function formatClassifiedError(err) {
  if (err instanceof AgentError) {
    return `[${err.category}] (${err.code}) ${err.message}`;
  }
  return `[RUNTIME] ${err?.message || String(err)}`;
}

function redactProxyUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.username || u.password) {
      u.username = "***";
      u.password = "***";
    }
    return u.toString();
  } catch {
    return s.replace(/\/\/[^@/]+@/, "//***:***@");
  }
}

function toHttpBase(relayUrl) {
  let s = String(relayUrl || "").trim();
  if (s.startsWith("wss://")) s = "https://" + s.slice(6);
  else if (s.startsWith("ws://")) s = "http://" + s.slice(5);
  return s.replace(/\/ws\/?$/, "").replace(/\/+$/, "");
}

function probeHttpsHead(urlStr, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const lib = u.protocol === "http:" ? http : https;
    const t0 = Date.now();
    const req = lib.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === "http:" ? 80 : 443),
        path: u.pathname + u.search,
        method: "HEAD",
        timeout: timeoutMs,
      },
      (res) => {
        res.resume();
        const tlsProto =
          res.socket && typeof res.socket.getProtocol === "function"
            ? res.socket.getProtocol()
            : null;
        resolve({
          status: res.statusCode || 0,
          latencyMs: Date.now() - t0,
          tlsProto,
          server: res.headers["server"] || "",
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("PAIRING_TIMEOUT")));
    req.on("error", (err) => reject(classifyNetworkError(err, u.hostname)));
    req.end();
  });
}

export async function runDoctor({ relayUrl, pidFile, savedCreds }) {
  const httpBase = toHttpBase(relayUrl);
  let hostname = "";
  try {
    hostname = new URL(httpBase).hostname;
  } catch {}

  const checks = [];
  let overallOk = true;

  // 1. Runtime / Node compatibility
  const major = Number(String(process.versions.node || "0").split(".")[0]);
  const nodeOk = Number.isFinite(major) && major >= 14;
  if (!nodeOk) overallOk = false;
  checks.push({
    name: "Node.js Runtime",
    ok: nodeOk,
    category: "RUNTIME",
    detail: `${process.version} (${process.platform}/${process.arch}) — ${nodeOk ? "compatible" : "requires >=14.0.0"}`,
  });

  // 2. Dependency validation (ws)
  let wsOk = false;
  try {
    await import("ws");
    wsOk = true;
  } catch {}
  if (!wsOk) overallOk = false;
  checks.push({
    name: "Dependency (ws)",
    ok: wsOk,
    category: "RUNTIME",
    detail: wsOk ? "loaded" : "missing 'ws' package",
  });

  // 3. Proxy environment check (redacted)
  const proxyEntries = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "NO_PROXY"]
    .filter((k) => Boolean(process.env[k]))
    .map((k) => `${k}=${k === "NO_PROXY" ? process.env[k] : redactProxyUrl(process.env[k])}`);
  checks.push({
    name: "Proxy Env",
    ok: true,
    category: "NETWORK",
    detail: proxyEntries.length > 0 ? proxyEntries.join(", ") : "none (direct)",
  });

  // 4. DNS resolution check (no PIN consumed)
  let dnsOk = false;
  if (hostname) {
    const t0 = Date.now();
    try {
      const addrs = await dns.promises.lookup(hostname, { all: true });
      dnsOk = addrs.length > 0;
      const sample = addrs.slice(0, 2).map((a) => a.address).join(", ");
      checks.push({
        name: "DNS Resolution",
        ok: dnsOk,
        category: "NETWORK",
        detail: `${hostname} -> ${sample} (${Date.now() - t0}ms)`,
      });
    } catch (err) {
      overallOk = false;
      const classified = classifyNetworkError(err, hostname);
      checks.push({
        name: "DNS Resolution",
        ok: false,
        category: "NETWORK",
        detail: classified.message,
      });
    }
  } else {
    overallOk = false;
    checks.push({
      name: "DNS Resolution",
      ok: false,
      category: "RUNTIME",
      detail: `Invalid relay URL: ${relayUrl}`,
    });
  }

  // 5. Safe HTTPS/TLS reachability check via HEAD /p.tgz (NEVER touches /pair, does NOT burn PIN)
  if (dnsOk) {
    try {
      const probe = await probeHttpsHead(`${httpBase}/p.tgz`, 8000);
      const reachable = probe.status > 0 && probe.status < 500;
      if (!reachable) overallOk = false;
      const pinGateNote = probe.status === 404 ? "PIN-gate locked as expected" : `HTTP ${probe.status}`;
      checks.push({
        name: "HTTPS / TLS Probe",
        ok: reachable,
        category: "NETWORK",
        detail: `HTTP ${probe.status} (${pinGateNote}) | ${probe.tlsProto || "plain"} | ${probe.latencyMs}ms${probe.server ? ` | ${probe.server}` : ""}`,
      });
    } catch (err) {
      overallOk = false;
      checks.push({
        name: "HTTPS / TLS Probe",
        ok: false,
        category: "NETWORK",
        detail: err.message,
      });
    }
  } else {
    checks.push({
      name: "HTTPS / TLS Probe",
      ok: false,
      category: "NETWORK",
      detail: "skipped (DNS lookup failed)",
    });
  }

  // 6. Local session & daemon status (strictly no secrets printed)
  let daemonStatus = "stopped";
  try {
    if (pidFile && fs.existsSync(pidFile)) {
      const pid = Number(fs.readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, 0);
        daemonStatus = `running (PID ${pid})`;
      }
    }
  } catch {}

  const sessionSummary = savedCreds
    ? `saved (nodeId=${savedCreds.nodeId || savedCreds.name || os.hostname()}, ed25519Key=${savedCreds.publicKeyPem ? "present" : "missing"})`
    : "none (pairing required)";
  checks.push({
    name: "Local Session",
    ok: true,
    category: "PAIRING",
    detail: `${sessionSummary} | daemon: ${daemonStatus}`,
  });

  return { ok: overallOk, checks, relayHost: hostname };
}
