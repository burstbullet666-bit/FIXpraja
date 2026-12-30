import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { FIXPRAJA_HOME, safeEqual } from "./config.mjs";

const DATA_DIR = path.join(FIXPRAJA_HOME, "data", "barrier");
const KEY_FILE = path.join(DATA_DIR, "barrier-ed25519.pem");
const REGISTRY_FILE = path.join(DATA_DIR, "nodes.json");

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input || ""), "utf8").digest("hex");
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalStringify(item))).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => k !== "sig" && value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(value[k])).join(",") + "}";
}

export function sanitizeNodeId(raw) {
  const clean = String(raw || "")
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .slice(0, 48);
  return clean || `node-${crypto.randomBytes(3).toString("hex")}`;
}

export class BarrierSigner {
  constructor() {
    ensureDataDir();
    if (fs.existsSync(KEY_FILE)) {
      const privPem = fs.readFileSync(KEY_FILE, "utf8");
      this.privateKey = crypto.createPrivateKey(privPem);
      this.publicKey = crypto.createPublicKey(this.privateKey);
    } else {
      const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
      this.privateKey = privateKey;
      this.publicKey = publicKey;
      const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
      fs.writeFileSync(KEY_FILE, privPem, { mode: 0o600 });
    }
    this.publicKeyPem = this.publicKey.export({ type: "spki", format: "pem" }).toString();
    this.keyFingerprint = sha256Hex(this.publicKeyPem).slice(0, 16);
  }

  signCommand(message) {
    const envelope = {
      ...message,
      ts: Date.now(),
      nonce: crypto.randomBytes(16).toString("hex"),
    };
    const payload = canonicalStringify(envelope);
    const sig = crypto.sign(null, Buffer.from(payload, "utf8"), this.privateKey).toString("base64");
    return { ...envelope, sig };
  }
}

export class NodeRegistry {
  constructor() {
    ensureDataDir();
    this.entries = new Map(); // nodeId -> { tokenHash, createdAt, lastSeen, platform, arch }
    this._load();
  }

  _load() {
    if (!fs.existsSync(REGISTRY_FILE)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(REGISTRY_FILE, "utf8"));
      if (raw && typeof raw === "object") {
        for (const [nodeId, info] of Object.entries(raw)) {
          if (info && typeof info.tokenHash === "string" && info.tokenHash.length === 64) {
            this.entries.set(nodeId, info);
          }
        }
      }
    } catch {}
  }

  _save() {
    ensureDataDir();
    const obj = {};
    for (const [k, v] of this.entries.entries()) {
      obj[k] = v;
    }
    fs.writeFileSync(REGISTRY_FILE, JSON.stringify(obj, null, 2) + "\n", { mode: 0o600 });
  }

  issueNodeToken(desiredNodeId, meta = {}) {
    const nodeId = sanitizeNodeId(desiredNodeId);
    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = sha256Hex(token);
    const now = new Date().toISOString();
    this.entries.set(nodeId, {
      tokenHash,
      createdAt: now,
      lastSeen: now,
      platform: meta.platform || "",
      arch: meta.arch || "",
    });
    this._save();
    return { nodeId, token, tokenHashPrefix: tokenHash.slice(0, 12) };
  }

  verifyBearerToken(rawToken) {
    if (!rawToken || typeof rawToken !== "string" || rawToken.length < 32) {
      return null;
    }
    const candidateHash = sha256Hex(rawToken);
    let matchedNodeId = null;
    for (const [nodeId, info] of this.entries.entries()) {
      if (safeEqual(candidateHash, info.tokenHash)) {
        matchedNodeId = nodeId;
      }
    }
    if (matchedNodeId) {
      const info = this.entries.get(matchedNodeId);
      info.lastSeen = new Date().toISOString();
    }
    return matchedNodeId;
  }

  revokeNode(nodeId) {
    if (!nodeId || !this.entries.has(nodeId)) return false;
    this.entries.delete(nodeId);
    this._save();
    return true;
  }

  revokeAll() {
    const count = this.entries.size;
    this.entries.clear();
    this._save();
    return count;
  }

  count() {
    return this.entries.size;
  }
}
