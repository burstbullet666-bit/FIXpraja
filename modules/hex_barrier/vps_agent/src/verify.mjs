import crypto from "crypto";

const MAX_CLOCK_SKEW_MS = 60_000; // 60s anti-replay window
const NONCE_TTL_MS = 120_000;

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

export class CommandVerifier {
  constructor(publicKeyPem) {
    if (!publicKeyPem || typeof publicKeyPem !== "string") {
      throw new Error("MISSING_BARRIER_PUBLIC_KEY");
    }
    this.publicKey = crypto.createPublicKey(publicKeyPem);
    this.seenNonces = new Map(); // nonce -> seenAt
  }

  _pruneNonces(now) {
    if (this.seenNonces.size < 64) return;
    for (const [nonce, ts] of this.seenNonces.entries()) {
      if (now - ts > NONCE_TTL_MS) {
        this.seenNonces.delete(nonce);
      }
    }
  }

  verify(msg) {
    if (!msg || typeof msg !== "object") {
      return { ok: false, reason: "INVALID_MESSAGE" };
    }
    if (typeof msg.sig !== "string" || !msg.sig) {
      return { ok: false, reason: "MISSING_SIGNATURE" };
    }
    if (typeof msg.ts !== "number" || !Number.isFinite(msg.ts)) {
      return { ok: false, reason: "MISSING_TIMESTAMP" };
    }
    if (typeof msg.nonce !== "string" || msg.nonce.length < 16) {
      return { ok: false, reason: "MISSING_NONCE" };
    }

    const now = Date.now();
    if (Math.abs(now - msg.ts) > MAX_CLOCK_SKEW_MS) {
      return { ok: false, reason: "TIMESTAMP_OUT_OF_WINDOW" };
    }

    this._pruneNonces(now);
    if (this.seenNonces.has(msg.nonce)) {
      return { ok: false, reason: "REPLAY_NONCE_DETECTED" };
    }

    try {
      const payload = canonicalStringify(msg);
      const valid = crypto.verify(
        null,
        Buffer.from(payload, "utf8"),
        this.publicKey,
        Buffer.from(msg.sig, "base64")
      );
      if (!valid) {
        return { ok: false, reason: "INVALID_ED25519_SIGNATURE" };
      }
      this.seenNonces.set(msg.nonce, now);
      return { ok: true };
    } catch {
      return { ok: false, reason: "SIGNATURE_VERIFY_ERROR" };
    }
  }
}
