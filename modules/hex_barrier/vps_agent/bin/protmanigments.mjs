#!/usr/bin/env node
import fs from "fs";
import readline from "readline";
import { fileURLToPath } from "url";
import { spawn, spawnSync } from "child_process";
import { startAgent } from "../src/client.mjs";
import { loadSavedCreds, saveCreds, exchangePairingPin } from "../src/pairing-client.mjs";
import { PID_FILE, LOG_FILE, performSelfDestruct } from "../src/lifecycle.mjs";
import { AgentError, formatClassifiedError, runDoctor } from "../src/diagnostics.mjs";

const DEFAULT_RELAY_HOST = "p.society.my.id";
const DEFAULT_RELAY_URL = ["wss:", "", DEFAULT_RELAY_HOST, "ws"].join("/");
const DEFAULT_TGZ_HINT = ["https:", "", DEFAULT_RELAY_HOST, "p", "<PIN>.tgz"].join("/");
const DEFAULT_SH_HINT = ["https:", "", DEFAULT_RELAY_HOST, "i", "<PIN>"].join("/");
const MAX_PIN_TRIES = 3;

const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
};

function paint(color, text) {
  return process.stdout.isTTY ? `${color}${text}${C.reset}` : text;
}

function ask(rl, prompt) {
  return new Promise((resolve) => rl.question(prompt, (ans) => resolve(ans)));
}

function normalizeWsUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("wss://") || s.startsWith("ws://")) return s;
  if (s.startsWith("https://")) return "wss://" + s.slice(8);
  if (s.startsWith("http://")) return "ws://" + s.slice(7);
  return "wss://" + s;
}

function readPid() {
  if (!fs.existsSync(PID_FILE)) return null;
  const raw = fs.readFileSync(PID_FILE, "utf8").trim();
  const pid = Number(raw);
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

function isPidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function removePidIfSelf() {
  try {
    const pid = readPid();
    if (pid === process.pid && fs.existsSync(PID_FILE)) {
      fs.unlinkSync(PID_FILE);
    }
  } catch {}
}

function stopExistingDaemon(silent = false) {
  const oldUpdatePid = Number(process.env.PROTMN_UPDATING_FROM_PID || 0);
  const pid = readPid();
  const targets = new Set();
  if (pid && pid !== process.pid) targets.add(pid);
  if (oldUpdatePid && oldUpdatePid !== process.pid) targets.add(oldUpdatePid);

  let stopped = false;
  for (const tPid of targets) {
    if (!isPidAlive(tPid)) continue;
    try {
      if (process.platform === "win32") {
        spawnSync("taskkill", ["/PID", String(tPid), "/T", "/F"], { stdio: "ignore" });
      } else {
        process.kill(tPid, "SIGTERM");
      }
      stopped = true;
      if (!silent) {
        console.log(paint(C.yellow, `[protmanigments] Stopped background agent (PID: ${tPid}).`));
      }
    } catch {}
  }
  try { if (fs.existsSync(PID_FILE)) fs.unlinkSync(PID_FILE); } catch {}
  if (!stopped && !silent) {
    console.log(paint(C.dim, "[protmanigments] Background agent is not running."));
  }
  return stopped;
}

function parseArgs(argv) {
  const opts = {
    url: process.env.PROTMN_URL || process.env.HEXBR_URL || DEFAULT_RELAY_URL,
    token: process.env.PROTMN_TOKEN || process.env.HEXBR_TOKEN || "",
    gate: process.env.PROTMN_GATE || process.env.HEXBR_GATE || "",
    name: process.env.PROTMN_NAME || process.env.HEXBR_NAME || "",
    pin: process.env.PROTMN_PIN || "",
    foreground: process.env.PROTMN_FG === "1",
    verbose: process.env.PROTMN_VERBOSE === "1",
    pairOnly: false,
    doctor: false,
    status: false,
    stop: false,
    uninstall: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--fg" || a === "--foreground") opts.foreground = true;
    else if (a === "-v" || a === "--verbose") opts.verbose = true;
    else if (a === "-d" || a === "--daemon" || a === "-s" || a === "--standby") opts.foreground = false;
    else if (a === "--pair") opts.pairOnly = true;
    else if (a === "--doctor" || a === "--diag") opts.doctor = true;
    else if (a === "--status") opts.status = true;
    else if (a === "--stop") opts.stop = true;
    else if (a === "--uninstall" || a === "--purge") opts.uninstall = true;
    else if ((a === "-u" || a === "--url") && argv[i + 1]) opts.url = argv[++i];
    else if ((a === "-t" || a === "--token") && argv[i + 1]) opts.token = argv[++i];
    else if ((a === "-g" || a === "--gate") && argv[i + 1]) opts.gate = argv[++i];
    else if ((a === "-n" || a === "--name") && argv[i + 1]) opts.name = argv[++i];
    else if ((a === "-p" || a === "--pin") && argv[i + 1]) opts.pin = argv[++i];
  }
  return opts;
}

async function main() {
  if (process.env.PROTMN_CLEANUP_TGZ) {
    try {
      if (fs.existsSync(process.env.PROTMN_CLEANUP_TGZ)) {
        fs.unlinkSync(process.env.PROTMN_CLEANUP_TGZ);
      }
    } catch {}
  }

  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(`${paint(C.bold + C.cyan, "protmanigments")} - Hardened Hex-Barrier Agent (Per-Node SHA-256 + Ed25519)

${paint(C.bold, "Quickstart (auto-background + auto-reconnect):")}
  npx -y ${DEFAULT_TGZ_HINT}              Pair & run in background
  curl -fsSL ${DEFAULT_SH_HINT} | sh      Termux / npm 12+ / macOS / RPi 1-liner

${paint(C.bold, "Management & Diagnostics Flags:")}
  --doctor               Run safe network/DNS/TLS/runtime diagnostics (does NOT consume PIN)
  --status               Check background agent status & PID
  --stop                 Stop background agent
  --pair                 Force new 6-digit PIN pairing
  --uninstall            Stop agent & purge session + npx cache completely
  --fg                   Run in foreground instead of background daemon
  -v, --verbose          Show detailed startup logs
  -p, --pin <6-digits>   6-digit one-time pairing PIN from Barrier
  -u, --url <wss-url>    Custom Relay / Barrier WebSocket URL
  -n, --name <nodeId>    Custom node ID (defaults to hostname)
  -h, --help             Show this help`);
    process.exit(0);
  }

  const saved = loadSavedCreds();
  let url = normalizeWsUrl(opts.url || (saved && saved.url) || DEFAULT_RELAY_URL);

  if (opts.doctor) {
    const report = await runDoctor({ relayUrl: url, pidFile: PID_FILE, savedCreds: saved });
    console.log(paint(C.bold + C.cyan, `[protmanigments --doctor] Relay: ${report.relayHost || url}`));
    for (const item of report.checks) {
      const badge = item.ok ? paint(C.green, "PASS") : paint(C.red, "FAIL");
      console.log(`  [${badge}] [${item.category}] ${item.name}: ${item.detail}`);
    }
    console.log(
      report.ok
        ? paint(C.bold + C.green, "Result: READY (network, DNS, TLS, and runtime checks passed; no PIN consumed)")
        : paint(C.bold + C.red, "Result: BLOCKED (see [NETWORK] or [RUNTIME] failures above; no PIN consumed)")
    );
    process.exit(report.ok ? 0 : 1);
  }

  if (opts.status) {
    const pid = readPid();
    if (pid && isPidAlive(pid)) {
      console.log(paint(C.green, `[protmanigments] Status: RUNNING (PID: ${pid}) | Log: ${LOG_FILE}`));
      process.exit(0);
    }
    try { if (fs.existsSync(PID_FILE)) fs.unlinkSync(PID_FILE); } catch {}
    console.log(paint(C.yellow, "[protmanigments] Status: NOT RUNNING"));
    process.exit(1);
  }

  if (opts.stop) {
    stopExistingDaemon(false);
    process.exit(0);
  }

  if (opts.uninstall) {
    stopExistingDaemon(true);
    performSelfDestruct();
    console.log("done");
    process.exit(0);
  }

  const isDaemonChild = process.env.PROTMN_DAEMON_CHILD === "1";
  const useSavedCreds = isDaemonChild || (!opts.pin && !opts.pairOnly);
  let token = opts.token || (useSavedCreds && saved ? saved.token || "" : "");
  let gate = opts.gate || (saved && saved.gate) || "";
  let name = opts.name || (saved && (saved.nodeId || saved.name)) || "";
  let publicKeyPem = (useSavedCreds && saved && saved.publicKeyPem) || "";

  // Require pairing if no token OR missing Ed25519 public key (upgrades legacy sessions)
  const needPinFlow = !isDaemonChild && (opts.pairOnly || Boolean(opts.pin) || !token || !publicKeyPem);

  if (needPinFlow) {
    if (opts.pin) {
      const cleanPin = String(opts.pin || "").trim();
      if (!url || !/^\d{6}$/.test(cleanPin)) {
        performSelfDestruct();
        console.error("[PAIRING] (INVALID_PIN) PIN must be 6 digits.");
        process.exit(1);
      }
      try {
        const exchanged = await exchangePairingPin({ relayUrl: url, pin: cleanPin, gate, name });
        token = exchanged.token;
        name = exchanged.nodeId || name;
        publicKeyPem = exchanged.publicKeyPem;
        const savedPath = saveCreds({ url, token, gate, name, nodeId: name, publicKeyPem });
        if (opts.verbose) {
          console.log(paint(C.green, `[protmanigments] Paired & saved Ed25519 session -> ${savedPath}`));
        }
      } catch (err) {
        performSelfDestruct();
        console.error(formatClassifiedError(err));
        process.exit(1);
      }
    } else {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      let pairedOk = false;
      try {
        if (!url) {
          url = normalizeWsUrl(await ask(rl, "URL: "));
        }
        for (let attempt = 1; attempt <= MAX_PIN_TRIES; attempt++) {
          const ans = (await ask(rl, "PIN: ")).trim();
          if (!/^\d{6}$/.test(ans)) {
            console.error(`[PAIRING] invalid pin format (${MAX_PIN_TRIES - attempt} left)`);
            continue;
          }
          try {
            const exchanged = await exchangePairingPin({ relayUrl: url, pin: ans, gate, name });
            token = exchanged.token;
            name = exchanged.nodeId || name;
            publicKeyPem = exchanged.publicKeyPem;
            const savedPath = saveCreds({ url, token, gate, name, nodeId: name, publicKeyPem });
            if (opts.verbose) {
              console.log(paint(C.green, `[protmanigments] Paired & saved Ed25519 session -> ${savedPath}`));
            }
            pairedOk = true;
            break;
          } catch (err) {
            if (err instanceof AgentError && err.category === "NETWORK") {
              console.error(formatClassifiedError(err));
              break;
            }
            const left = MAX_PIN_TRIES - attempt;
            console.error(
              left > 0
                ? `${formatClassifiedError(err)} (${left} left)`
                : formatClassifiedError(err)
            );
          }
        }
      } finally {
        rl.close();
      }

      if (!pairedOk) {
        performSelfDestruct();
        process.exit(1);
      }
    }
  }

  // Spawn detached background daemon WITHOUT passing -t / -g in CLI args (prevents ps aux leak)
  if (!opts.foreground && !isDaemonChild) {
    stopExistingDaemon(true);
    const scriptPath = fileURLToPath(import.meta.url);
    const childArgs = [scriptPath, "--fg"];
    if (name) childArgs.push("-n", name);

    const logFd = fs.openSync(LOG_FILE, "a");
    const childEnv = { ...process.env, PROTMN_DAEMON_CHILD: "1" };
    delete childEnv.PROTMN_PIN;
    delete childEnv.PROTMN_TOKEN;
    delete childEnv.PROTMN_GATE;
    delete childEnv.HEXBR_TOKEN;
    delete childEnv.HEXBR_GATE;
    delete childEnv.PROTMN_FG;
    delete childEnv.PROTMN_CLEANUP_TGZ;
    const child = spawn(process.execPath, childArgs, {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      windowsHide: true,
      env: childEnv,
    });
    fs.writeFileSync(PID_FILE, String(child.pid) + "\n", { mode: 0o600 });
    child.unref();
    fs.closeSync(logFd);

    if (opts.verbose) {
      console.log(
        paint(C.bold + C.green, `[protmanigments] Active in background (PID: ${child.pid}, Ed25519 + auto-reconnect ON)`)
      );
    } else {
      console.log("done");
    }
    process.exit(0);
  }

  if (isDaemonChild) {
    process.on("exit", removePidIfSelf);
  }

  if (!token || !publicKeyPem) {
    console.error("[PAIRING] Missing session token or Ed25519 public key. Re-pair required.");
    process.exit(1);
  }

  startAgent({ url, token, gate, name, publicKeyPem, standby: true });
}

main().catch((err) => {
  console.error(formatClassifiedError(err));
  process.exit(1);
});
