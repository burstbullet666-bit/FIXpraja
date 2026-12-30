import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, "..", "..");

function loadEnvFile(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf("=");
    if (idx === -1) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (!(k in process.env) || process.env[k] === "") process.env[k] = v;
  }
}

export const FIXPRAJA_HOME = process.env.FIXPRAJA_HOME || path.resolve(__dirname, "..", "..", "..", "..");
loadEnvFile(path.join(FIXPRAJA_HOME, "config", "fixpraja.env"));
loadEnvFile(path.join(ROOT_DIR, ".env"));

function intEnv(name, fallback) {
  const v = Number.parseInt(process.env[name] || "", 10);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

export const config = {
  host: process.env.BARRIER_HOST || "127.0.0.1",
  port: intEnv("BARRIER_PORT", 8895),
  hexstrikeHost: process.env.HEXSTRIKE_HOST || "127.0.0.1",
  hexstrikePort: intEnv("HEXSTRIKE_MCP_PORT", intEnv("HEXSTRIKE_PORT", 8889)),
  killswitchIntervalMs: intEnv("KILLSWITCH_INTERVAL_MS", 5000),
  sessionToken: process.env.BARRIER_SESSION_TOKEN || crypto.randomBytes(32).toString("hex"),
  internalKey: process.env.BARRIER_INTERNAL_KEY || crypto.randomBytes(32).toString("hex"),
  wafHeaderSecret: process.env.BARRIER_WAF_HEADER_SECRET || "",
  maxOutputBytes: intEnv("MAX_OUTPUT_BYTES", 32768),
  defaultCmdTimeoutMs: intEnv("DEFAULT_CMD_TIMEOUT_MS", 30000),
  maxJobTimeoutMs: intEnv("MAX_JOB_TIMEOUT_MS", 600000),
  heartbeatIntervalMs: intEnv("HEARTBEAT_INTERVAL_MS", 20000),
  auditLogPath: path.join(FIXPRAJA_HOME, "logs", "barrier_audit.jsonl"),
};

export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
