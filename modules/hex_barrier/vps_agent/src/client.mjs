import WebSocket from "ws";
import { collectProfile } from "./profile.mjs";
import { runCommand, startJob, writeFileBase64, readFileSafe } from "./executor.mjs";
import { performSelfDestruct, performSelfUpdate } from "./lifecycle.mjs";
import { CommandVerifier } from "./verify.mjs";

const SIGNED_COMMAND_TYPES = new Set([
  "exec",
  "job_start",
  "file_write",
  "file_read",
  "self_update",
  "self_destruct",
]);

export function startAgent({ url, token, gate, name, publicKeyPem, standby = true }) {
  const profile = collectProfile();
  const nodeId = name || profile.hostname;
  const verifier = new CommandVerifier(publicKeyPem);
  let retryDelayMs = 3000;
  let shuttingDown = false;
  let activeWs = null;

  function sendSignedRejection(ws, msg, reason) {
    console.error(`[protmanigments][SECURITY] Rejected unsigned/invalid ${msg.type}: ${reason}`);
    if (ws.readyState !== WebSocket.OPEN) return;
    if (msg.type === "exec" && msg.reqId) {
      ws.send(JSON.stringify({ type: "exec_result", reqId: msg.reqId, exitCode: -1, stdout: "", stderr: `SECURITY_REJECTED: ${reason}`, timedOut: false }));
    } else if ((msg.type === "file_write" || msg.type === "file_read") && msg.reqId) {
      ws.send(JSON.stringify({ type: "file_result", reqId: msg.reqId, ok: false, error: `SECURITY_REJECTED: ${reason}` }));
    } else if (msg.type === "job_start" && msg.jobId) {
      ws.send(JSON.stringify({ type: "job_chunk", jobId: msg.jobId, stream: "stderr", data: `SECURITY_REJECTED: ${reason}\n` }));
      ws.send(JSON.stringify({ type: "job_done", jobId: msg.jobId, exitCode: -1, timedOut: false }));
    } else if (msg.type === "self_update" && msg.reqId) {
      ws.send(JSON.stringify({ type: "self_update_ack", reqId: msg.reqId, ok: false, error: `SECURITY_REJECTED: ${reason}` }));
    } else if (msg.type === "self_destruct" && msg.reqId) {
      ws.send(JSON.stringify({ type: "self_destruct_ack", reqId: msg.reqId, ok: false, error: `SECURITY_REJECTED: ${reason}` }));
    }
  }

  function connect() {
    if (shuttingDown) return;
    const headers = { Authorization: `Bearer ${token}` };
    if (gate) headers["X-HB-Gate"] = gate;

    const ws = new WebSocket(url, { headers, handshakeTimeout: 10000 });
    activeWs = ws;

    ws.on("open", () => {
      retryDelayMs = 3000;
      console.log(`[protmanigments] Connected as "${nodeId}" (${profile.platform}/${profile.shell}, Ed25519 verified)`);
      ws.send(JSON.stringify({ type: "register", nodeId, profile }));
    });

    ws.on("message", async (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString("utf8"));
      } catch {
        return;
      }

      if (msg.type === "registered") {
        console.log(`[protmanigments] Registered with barrier as "${msg.nodeId}"`);
        return;
      }

      // Enforce Ed25519 + timestamp + anti-replay nonce on all command messages
      if (SIGNED_COMMAND_TYPES.has(msg.type)) {
        const check = verifier.verify(msg);
        if (!check.ok) {
          sendSignedRejection(ws, msg, check.reason);
          return;
        }
      }

      if (msg.type === "exec") {
        const res = await runCommand(msg.command, { cwd: msg.cwd, timeoutMs: msg.timeoutMs });
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "exec_result", reqId: msg.reqId, ...res }));
        }
        return;
      }

      if (msg.type === "job_start") {
        startJob(msg.command, {
          cwd: msg.cwd,
          timeoutMs: msg.timeoutMs,
          onChunk: (stream, data) => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: "job_chunk", jobId: msg.jobId, stream, data }));
            }
          },
          onDone: (exitCode, timedOut) => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: "job_done", jobId: msg.jobId, exitCode, timedOut }));
            }
          },
        });
        return;
      }

      if (msg.type === "file_write") {
        try {
          const out = writeFileBase64(msg.path, msg.contentBase64);
          ws.send(JSON.stringify({ type: "file_result", reqId: msg.reqId, ...out }));
        } catch (err) {
          ws.send(JSON.stringify({ type: "file_result", reqId: msg.reqId, ok: false, error: err.message }));
        }
        return;
      }

      if (msg.type === "file_read") {
        try {
          const out = readFileSafe(msg.path, msg.maxBytes);
          ws.send(JSON.stringify({ type: "file_result", reqId: msg.reqId, ...out }));
        } catch (err) {
          ws.send(JSON.stringify({ type: "file_result", reqId: msg.reqId, ok: false, error: err.message }));
        }
        return;
      }

      if (msg.type === "self_update") {
        console.log("[protmanigments] Received verified self_update command from barrier...");
        try {
          const fallbackUrl = ["https:", "", "p.society.my.id", "p.tgz"].join("/");
          const out = await performSelfUpdate(msg.url || fallbackUrl);
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "self_update_ack", reqId: msg.reqId, ...out }));
          }
          setTimeout(() => {
            shuttingDown = true;
            try { ws.close(1000, "Self-updating"); } catch {}
            process.exit(0);
          }, 800);
        } catch (err) {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "self_update_ack", reqId: msg.reqId, ok: false, error: err.message }));
          }
        }
        return;
      }

      if (msg.type === "self_destruct") {
        console.log("[protmanigments] Received verified self_destruct command! Purging session and cache...");
        shuttingDown = true;
        const out = performSelfDestruct();
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "self_destruct_ack", reqId: msg.reqId, ...out }));
        }
        setTimeout(() => {
          try { ws.close(1000, "Self-destructed"); } catch {}
          process.exit(0);
        }, 400);
      }
    });

    ws.on("close", (code, reasonBuf) => {
      const reason = reasonBuf ? reasonBuf.toString("utf8") : "";
      console.log(`[protmanigments] Disconnected (code=${code}${reason ? `, reason=${reason}` : ""})`);
      if (shuttingDown) return;
      if (!standby) {
        console.log("[protmanigments] Ephemeral mode: exiting cleanly.");
        process.exit(0);
      }
      console.log(`[protmanigments] Standby mode: reconnecting in ${Math.round(retryDelayMs / 1000)}s...`);
      setTimeout(connect, retryDelayMs);
      retryDelayMs = Math.min(retryDelayMs * 2, 30000);
    });

    ws.on("error", (err) => {
      console.error(`[protmanigments] Connection error: ${err.message}`);
      if (String(err.message || "").includes("403")) {
        console.error("[protmanigments] Token rejected/revoked (403). Re-pair with: --pair");
      }
    });
  }

  function stop() {
    shuttingDown = true;
    if (activeWs) {
      try { activeWs.close(1000, "Agent shutdown"); } catch {}
    }
    process.exit(0);
  }

  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  connect();
}
