import http from "node:http";
import crypto from "node:crypto";
import { WebSocketServer } from "ws";
import { config, safeEqual } from "./config.mjs";
import { audit } from "./audit.mjs";
import { HexStrikeKillSwitch } from "./killswitch.mjs";
import { PairingManager, loadSavedCreds, saveCreds } from "./pairing.mjs";
import { BarrierSigner, NodeRegistry } from "./security.mjs";
import { createBarrierTui } from "./tui.mjs";

const startedAt = Date.now();
const nodes = new Map();       // nodeId -> { ws, profile, connectedAt, lastSeen, isAlive }
const pending = new Map();     // reqId -> { resolve, reject, timer, nodeId, action }
const jobs = new Map();        // jobId -> { jobId, nodeId, command, status, startedAt, finishedAt, exitCode, stdout, stderr }
const pairing = new PairingManager();
const signer = new BarrierSigner();
const registry = new NodeRegistry();

const ALLOWED_AGENT_TYPES = new Set([
  "register",
  "exec_result",
  "job_chunk",
  "job_done",
  "file_result",
  "self_update_ack",
  "self_destruct_ack",
]);

const SIGNED_OUTBOUND_TYPES = new Set([
  "exec",
  "job_start",
  "file_write",
  "file_read",
  "self_update",
  "self_destruct",
]);

function truncateText(text, maxBytes = config.maxOutputBytes) {
  if (typeof text !== "string") return "";
  const buf = Buffer.from(text, "utf8");
  if (buf.length <= maxBytes) return text;
  return buf.subarray(0, maxBytes).toString("utf8") + `\n...[TRUNCATED: ${buf.length} bytes total]`;
}

function appendBounded(current, chunk, maxBytes = config.maxOutputBytes) {
  const combined = current + chunk;
  const buf = Buffer.from(combined, "utf8");
  if (buf.length <= maxBytes) return combined;
  return "[...HEAD TRUNCATED...]\n" + buf.subarray(buf.length - maxBytes).toString("utf8");
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function readJsonBody(req, limitBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendToNode(nodeId, message) {
  const entry = nodes.get(nodeId);
  if (!entry || entry.ws.readyState !== 1) {
    throw new Error(`NODE_OFFLINE: ${nodeId}`);
  }
  const outbound = SIGNED_OUTBOUND_TYPES.has(message.type)
    ? signer.signCommand(message)
    : message;
  entry.ws.send(JSON.stringify(outbound));
}

function requestNode(nodeId, action, payload, timeoutMs) {
  const reqId = crypto.randomUUID();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(reqId);
      audit("request_timeout", { nodeId, action, reqId, timeoutMs });
      reject(new Error(`TIMEOUT after ${timeoutMs}ms`));
    }, timeoutMs);

    pending.set(reqId, { resolve, reject, timer, nodeId, action });
    try {
      sendToNode(nodeId, { type: action, reqId, ...payload });
    } catch (err) {
      clearTimeout(timer);
      pending.delete(reqId);
      reject(err);
    }
  });
}

function disconnectSingleNode(nodeId, reason = "Disconnected by host") {
  const entry = nodes.get(nodeId);
  if (entry) {
    try {
      entry.ws.close(1000, reason);
    } catch {}
    nodes.delete(nodeId);
  }
  for (const [reqId, p] of pending.entries()) {
    if (p.nodeId === nodeId) {
      clearTimeout(p.timer);
      p.reject(new Error(`DISCONNECTED: ${reason}`));
      pending.delete(reqId);
    }
  }
}

function revokeSingleNode(nodeId, reason = "Token revoked by operator") {
  const revoked = registry.revokeNode(nodeId);
  disconnectSingleNode(nodeId, reason);
  audit("node_token_revoked", { nodeId, revoked });
  return revoked;
}

function disconnectAllNodes(reason) {
  for (const [nodeId, entry] of nodes.entries()) {
    try {
      entry.ws.close(1012, reason);
    } catch {}
    nodes.delete(nodeId);
  }
  for (const [reqId, p] of pending.entries()) {
    clearTimeout(p.timer);
    p.reject(new Error(`DISCONNECTED: ${reason}`));
    pending.delete(reqId);
  }
}

const killswitch = new HexStrikeKillSwitch(
  config.hexstrikeHost,
  config.hexstrikePort,
  config.killswitchIntervalMs
);

const tui = createBarrierTui({
  nodes,
  pairing,
  killswitch,
  config,
  startedAt,
  keyFingerprint: signer.keyFingerprint,
  registryCountFn: () => registry.count(),
  issuePinFn: (ttlMs = 300000) => {
    const rawPin = String(crypto.randomInt(100000, 1000000));
    pairing.issue(rawPin, { ttlMs, singleUse: true });
    return rawPin;
  },
  issueDownloadPinFn: (ttlMs = 60000) => pairing.issueDownloadPin(ttlMs),
  requestNodeFn: requestNode,
  disconnectNodeFn: disconnectSingleNode,
  revokeNodeFn: revokeSingleNode,
  shutdownFn: (sig) => shutdown(sig),
});

pairing.setOnBurned((info) => {
  if (!process.stdout.isTTY) {
    console.warn(`[PAIRING] PIN burned after 3 failed attempts (${info.source} from ${info.ip})`);
  }
  tui.onPinBurned(info);
});

killswitch.on("change", (isOnline) => {
  audit("killswitch_state", { hexstrikeOnline: isOnline });
  if (!isOnline) {
    if (!process.stdout.isTTY) {
      console.warn("[KILLSWITCH] HexStrike offline -> disconnecting all VPS nodes");
    }
    disconnectAllNodes("HexStrike offline (fail-closed)");
  } else if (!process.stdout.isTTY) {
    console.log("[KILLSWITCH] HexStrike online -> accepting VPS connections");
  }
  tui.onKillswitchChange(isOnline);
});

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${config.host}:${config.port}`);

  if (req.method === "GET" && url.pathname === "/health") {
    return sendJson(res, 200, {
      ok: true,
      hexstrikeOnline: killswitch.online,
      connectedNodes: nodes.size,
      registeredNodes: registry.count(),
      keyFingerprint: signer.keyFingerprint,
      activeJobs: [...jobs.values()].filter((j) => j.status === "running").length,
      pairingActive: pairing.status().active,
      uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
    });
  }

  // Protected tarball download verification (via Cloudflare Worker with X-HB-Gate)
  if (req.method === "POST" && url.pathname === "/pair/verify-download") {
    if (!killswitch.online) {
      return sendJson(res, 404, { error: "NOT_FOUND" });
    }
    if (config.wafHeaderSecret) {
      const gate = String(req.headers["x-hb-gate"] || "");
      if (!safeEqual(gate, config.wafHeaderSecret)) {
        audit("download_rejected_gate", { ip: req.socket.remoteAddress });
        return sendJson(res, 403, { error: "FORBIDDEN" });
      }
    }
    try {
      const body = await readJsonBody(req, 4096);
      const clientIp = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown");
      const check = pairing.verifyDownload(String(body.pin || "").trim(), { ip: clientIp });
      if (!check.ok) {
        return sendJson(res, 404, {
          error: check.error,
          burned: Boolean(check.burned),
          remaining: check.remaining ?? 0,
        });
      }
      return sendJson(res, 200, { ok: true, kind: check.kind });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // PIN pairing exchange endpoint -> issues unique per-node token (SHA-256 stored) + Ed25519 Public Key
  if (req.method === "POST" && url.pathname === "/pair") {
    if (!killswitch.online) {
      return sendJson(res, 503, { error: "HEXSTRIKE_OFFLINE_FAIL_CLOSED" });
    }
    if (config.wafHeaderSecret) {
      const gate = String(req.headers["x-hb-gate"] || "");
      if (!safeEqual(gate, config.wafHeaderSecret)) {
        audit("pair_rejected_gate", { ip: req.socket.remoteAddress });
        return sendJson(res, 403, { error: "FORBIDDEN" });
      }
    }
    try {
      const body = await readJsonBody(req, 4096);
      const pin = String(body.pin || "").trim();
      if (!/^\d{6}$/.test(pin)) {
        return sendJson(res, 400, { error: "PIN_MUST_BE_6_DIGITS" });
      }
      const clientIp = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown");
      const ex = pairing.exchange(pin, { ip: clientIp });
      if (!ex.ok) {
        return sendJson(res, 401, {
          error: ex.error,
          burned: Boolean(ex.burned),
          remaining: ex.remaining ?? 0,
        });
      }

      const issued = registry.issueNodeToken(body.nodeId || "", {
        platform: String(body.platform || "").slice(0, 32),
        arch: String(body.arch || "").slice(0, 32),
      });
      audit("node_token_issued", {
        nodeId: issued.nodeId,
        tokenHashPrefix: issued.tokenHashPrefix,
        ip: clientIp,
      });

      return sendJson(res, 200, {
        ok: true,
        sessionToken: issued.token,
        nodeId: issued.nodeId,
        publicKeyPem: signer.publicKeyPem,
        keyFingerprint: signer.keyFingerprint,
        expiresAt: ex.expiresAt,
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // All /api/* endpoints require X-Internal-Key (local HexStrike only)
  if (url.pathname.startsWith("/api/")) {
    const providedKey = String(req.headers["x-internal-key"] || "");
    if (!safeEqual(providedKey, config.internalKey)) {
      audit("api_unauthorized", { path: url.pathname });
      return sendJson(res, 401, { error: "UNAUTHORIZED" });
    }
    if (!killswitch.online) {
      return sendJson(res, 503, { error: "HEXSTRIKE_OFFLINE_FAIL_CLOSED" });
    }

    try {
      if (req.method === "GET" && url.pathname === "/api/nodes") {
        const list = [...nodes.entries()].map(([id, n]) => ({
          id,
          connectedAt: n.connectedAt,
          lastSeen: n.lastSeen,
          profile: n.profile,
        }));
        return sendJson(res, 200, {
          count: list.length,
          registeredCount: registry.count(),
          keyFingerprint: signer.keyFingerprint,
          nodes: list,
        });
      }

      if (req.method === "POST" && url.pathname === "/api/nodes/revoke") {
        const body = await readJsonBody(req, 4096);
        const target = String(body.node || "").trim();
        if (!target) return sendJson(res, 400, { error: "node is required" });
        const revoked = revokeSingleNode(target, "Revoked via API");
        return sendJson(res, 200, { ok: true, node: target, revoked });
      }

      if (req.method === "POST" && url.pathname === "/api/pairing/issue") {
        const body = await readJsonBody(req, 4096);
        const rawPin = body.pin ? String(body.pin).trim() : String(crypto.randomInt(100000, 1000000));
        if (!/^\d{6}$/.test(rawPin)) {
          return sendJson(res, 400, { error: "PIN_MUST_BE_6_DIGITS" });
        }
        const ttlMs = Math.min(Math.max(Number(body.ttlMs) || 300000, 15000), 900000);
        const singleUse = body.singleUse !== false;
        const info = pairing.issue(rawPin, { ttlMs, singleUse });
        return sendJson(res, 200, { ok: true, pin: rawPin, ...info });
      }

      if (req.method === "GET" && url.pathname === "/api/pairing/status") {
        return sendJson(res, 200, pairing.status());
      }

      if (req.method === "POST" && url.pathname === "/api/pairing/clear") {
        pairing.clear();
        return sendJson(res, 200, { ok: true, active: false });
      }

      if (req.method === "POST" && url.pathname === "/api/exec") {
        const body = await readJsonBody(req);
        const { node, command, cwd, timeoutMs } = body;
        if (!node || !command) return sendJson(res, 400, { error: "node and command are required" });
        const effTimeout = Math.min(Number(timeoutMs) || config.defaultCmdTimeoutMs, 120000);
        const t0 = Date.now();
        audit("exec_dispatch", { node, command, cwd: cwd || "" });
        const result = await requestNode(node, "exec", { command, cwd, timeoutMs: effTimeout }, effTimeout + 5000);
        const payload = {
          node,
          exitCode: result.exitCode,
          timedOut: Boolean(result.timedOut),
          durationMs: Date.now() - t0,
          stdout: truncateText(result.stdout || ""),
          stderr: truncateText(result.stderr || ""),
        };
        audit("exec_complete", { node, exitCode: payload.exitCode, durationMs: payload.durationMs });
        return sendJson(res, 200, payload);
      }

      if (req.method === "POST" && url.pathname === "/api/jobs") {
        const body = await readJsonBody(req);
        const { node, command, cwd, timeoutMs } = body;
        if (!node || !command) return sendJson(res, 400, { error: "node and command are required" });
        const jobId = crypto.randomUUID().slice(0, 12);
        const effTimeout = Math.min(Number(timeoutMs) || config.maxJobTimeoutMs, config.maxJobTimeoutMs);
        jobs.set(jobId, {
          jobId,
          nodeId: node,
          command,
          status: "running",
          startedAt: new Date().toISOString(),
          finishedAt: null,
          exitCode: null,
          stdout: "",
          stderr: "",
        });
        audit("job_start", { jobId, node, command });
        sendToNode(node, { type: "job_start", jobId, command, cwd, timeoutMs: effTimeout });
        return sendJson(res, 202, { jobId, node, status: "running" });
      }

      if (req.method === "GET" && url.pathname.startsWith("/api/jobs/")) {
        const jobId = url.pathname.slice("/api/jobs/".length);
        const job = jobs.get(jobId);
        if (!job) return sendJson(res, 404, { error: "JOB_NOT_FOUND" });
        return sendJson(res, 200, job);
      }

      if (req.method === "POST" && url.pathname === "/api/files/write") {
        const body = await readJsonBody(req);
        const { node, path: targetPath, contentBase64 } = body;
        if (!node || !targetPath || typeof contentBase64 !== "string") {
          return sendJson(res, 400, { error: "node, path, and contentBase64 are required" });
        }
        audit("file_write_dispatch", { node, path: targetPath, bytes: Math.floor((contentBase64.length * 3) / 4) });
        const result = await requestNode(node, "file_write", { path: targetPath, contentBase64 }, 30000);
        return sendJson(res, 200, result);
      }

      if (req.method === "POST" && url.pathname === "/api/files/read") {
        const body = await readJsonBody(req);
        const { node, path: targetPath, maxBytes } = body;
        if (!node || !targetPath) return sendJson(res, 400, { error: "node and path are required" });
        audit("file_read_dispatch", { node, path: targetPath });
        const result = await requestNode(
          node,
          "file_read",
          { path: targetPath, maxBytes: Math.min(Number(maxBytes) || config.maxOutputBytes, 131072) },
          30000
        );
        return sendJson(res, 200, result);
      }

      return sendJson(res, 404, { error: "NOT_FOUND" });
    } catch (err) {
      return sendJson(res, 502, { error: err.message });
    }
  }

  return sendJson(res, 404, { error: "NOT_FOUND" });
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });

server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url || "/", `http://${config.host}:${config.port}`);
  if (url.pathname !== "/ws") {
    socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
    socket.destroy();
    return;
  }

  if (!killswitch.online) {
    audit("ws_rejected_killswitch", { ip: req.socket.remoteAddress });
    socket.write("HTTP/1.1 503 Service Unavailable\r\n\r\n");
    socket.destroy();
    return;
  }

  if (config.wafHeaderSecret) {
    const gate = String(req.headers["x-hb-gate"] || "");
    if (!safeEqual(gate, config.wafHeaderSecret)) {
      audit("ws_rejected_gate", { ip: req.socket.remoteAddress });
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
  }

  const authHeader = String(req.headers["authorization"] || "");
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const verifiedNodeId = registry.verifyBearerToken(token);
  if (!verifiedNodeId) {
    audit("ws_rejected_token", { ip: req.socket.remoteAddress });
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    socket.destroy();
    return;
  }

  // Strict Node Binding: lock WebSocket session to the exact nodeId owned by this SHA-256 token
  req.boundNodeId = verifiedNodeId;

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit("connection", ws, req);
  });
});

wss.on("connection", (ws, req) => {
  const lockedNodeId = req.boundNodeId;
  let registered = false;

  ws.on("pong", () => {
    if (registered && nodes.has(lockedNodeId)) {
      const n = nodes.get(lockedNodeId);
      n.isAlive = true;
      n.lastSeen = new Date().toISOString();
    }
  });

  ws.on("message", (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString("utf8"));
    } catch {
      return;
    }

    if (!msg || !ALLOWED_AGENT_TYPES.has(msg.type)) {
      audit("ws_dropped_unknown_type", { nodeId: lockedNodeId, type: msg?.type || "unknown" });
      return;
    }

    if (msg.type === "register") {
      // Ignore any spoofed msg.nodeId; always enforce the SHA-256 bound nodeId
      const nodeId = lockedNodeId;
      if (nodes.has(nodeId)) {
        try { nodes.get(nodeId).ws.close(1000, "Replaced by new session"); } catch {}
      }
      registered = true;
      nodes.set(nodeId, {
        ws,
        profile: msg.profile || {},
        connectedAt: new Date().toISOString(),
        lastSeen: new Date().toISOString(),
        isAlive: true,
      });
      audit("node_registered", { nodeId, os: msg.profile?.platform, ip: req.socket.remoteAddress });
      ws.send(JSON.stringify({ type: "registered", nodeId, keyFingerprint: signer.keyFingerprint }));
      if (!process.stdout.isTTY) {
        console.log(`[NODE+] ${nodeId} (${msg.profile?.platform || "unknown"} / ${msg.profile?.shell || "unknown"})`);
      }
      tui.onNodeRegistered(nodeId, msg.profile || {});
      return;
    }

    if (!registered) return;
    if (nodes.has(lockedNodeId)) nodes.get(lockedNodeId).lastSeen = new Date().toISOString();

    if (
      msg.type === "exec_result" ||
      msg.type === "file_result" ||
      msg.type === "self_update_ack" ||
      msg.type === "self_destruct_ack"
    ) {
      const p = pending.get(msg.reqId);
      if (p) {
        clearTimeout(p.timer);
        pending.delete(msg.reqId);
        p.resolve(msg);
      }
      return;
    }

    if (msg.type === "job_chunk") {
      const job = jobs.get(msg.jobId);
      if (job) {
        if (msg.stream === "stderr") job.stderr = appendBounded(job.stderr, msg.data || "");
        else job.stdout = appendBounded(job.stdout, msg.data || "");
      }
      return;
    }

    if (msg.type === "job_done") {
      const job = jobs.get(msg.jobId);
      if (job) {
        job.status = msg.timedOut ? "timed_out" : msg.exitCode === 0 ? "completed" : "failed";
        job.exitCode = msg.exitCode;
        job.finishedAt = new Date().toISOString();
        audit("job_done", { jobId: msg.jobId, nodeId: lockedNodeId, status: job.status, exitCode: job.exitCode });
      }
    }
  });

  ws.on("close", () => {
    if (registered && nodes.get(lockedNodeId)?.ws === ws) {
      nodes.delete(lockedNodeId);
      audit("node_disconnected", { nodeId: lockedNodeId });
      if (!process.stdout.isTTY) {
        console.log(`[NODE-] ${lockedNodeId} disconnected`);
      }
      tui.onNodeDisconnected(lockedNodeId);
    }
  });
});

// WebSocket heartbeat (keeps Cloudflare tunnel alive < 100s idle limit)
const hbTimer = setInterval(() => {
  for (const [nodeId, entry] of nodes.entries()) {
    if (!entry.isAlive) {
      entry.ws.terminate();
      nodes.delete(nodeId);
      audit("node_heartbeat_timeout", { nodeId });
      tui.onNodeDisconnected(nodeId);
      continue;
    }
    entry.isAlive = false;
    try { entry.ws.ping(); } catch {}
  }
}, config.heartbeatIntervalMs);
hbTimer.unref();

async function bootstrap() {
  const hsOnline = await killswitch.start();
  server.listen(config.port, config.host, () => {
    audit("barrier_started", {
      host: config.host,
      port: config.port,
      hexstrikeOnline: hsOnline,
      keyFingerprint: signer.keyFingerprint,
      registeredNodes: registry.count(),
    });
    if (process.stdout.isTTY) {
      tui.start();
    } else {
      console.log("============================================================");
      console.log(` Hex-Barrier listening on ${config.host}:${config.port} (local-only)`);
      console.log(` HexStrike KillSwitch (${config.hexstrikeHost}:${config.hexstrikePort}): ${hsOnline ? "ONLINE" : "OFFLINE (FAIL-CLOSED)"}`);
      console.log(` Security: Per-Node SHA-256 (${registry.count()} nodes) | Ed25519 Key: ${signer.keyFingerprint}`);
      console.log(` Audit Log: ${config.auditLogPath}`);
      console.log("============================================================");
    }
  });
}

function shutdown(signal) {
  try { tui.cleanup(); } catch {}
  console.log(`\n\x1b[33m[SHUTDOWN] Received ${signal}, closing barrier & tunnel cleanly...\x1b[0m`);
  audit("barrier_shutdown", { signal });
  killswitch.stop();
  clearInterval(hbTimer);
  disconnectAllNodes("Barrier shutting down");
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

bootstrap();
export { loadSavedCreds, saveCreds };
