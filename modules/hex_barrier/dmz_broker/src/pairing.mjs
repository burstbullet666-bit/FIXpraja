import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { config, safeEqual } from "./config.mjs";
import { audit } from "./audit.mjs";

const PAIRING_TTL_MS = 300_000; // 5 minutes default TTL
const MAX_FAILED_ATTEMPTS = 3;

export class PairingManager {
  constructor({ onBurned } = {}) {
    this.active = null; // { pinHash, expiresAt, singleUse, used, failedAttempts, downloads }
    this._timer = null;
    this._downloadPins = new Map(); // pin -> expiresAt (one-time self_update download PINs)
    this._onBurned = typeof onBurned === "function" ? onBurned : null;
  }

  setOnBurned(fn) {
    this._onBurned = typeof fn === "function" ? fn : null;
  }

  _hashPin(pin) {
    return `${config.internalKey}:${String(pin).trim()}`;
  }

  _purgeExpiredDownloadPins() {
    const now = Date.now();
    for (const [k, exp] of this._downloadPins.entries()) {
      if (now >= exp) this._downloadPins.delete(k);
    }
  }

  issue(pin, { ttlMs = PAIRING_TTL_MS, singleUse = true } = {}) {
    if (this._timer) {
      clearTimeout(this._timer);
      this._timer = null;
    }
    const expiresAt = Date.now() + ttlMs;
    this.active = {
      pinHash: this._hashPin(pin),
      expiresAt,
      singleUse,
      used: false,
      failedAttempts: 0,
      downloads: 0,
    };
    this._timer = setTimeout(() => {
      if (this.active && Date.now() >= this.active.expiresAt) {
        this.active = null;
        audit("pairing_pin_expired", {});
      }
    }, ttlMs + 50);
    this._timer.unref();
    audit("pairing_pin_issued", { expiresAt: new Date(expiresAt).toISOString(), singleUse });
    return { expiresAt, ttlMs, singleUse, maxAttempts: MAX_FAILED_ATTEMPTS };
  }

  issueDownloadPin(ttlMs = 60_000) {
    this._purgeExpiredDownloadPins();
    const pin = String(crypto.randomInt(100000, 1000000));
    const expiresAt = Date.now() + ttlMs;
    this._downloadPins.set(pin, expiresAt);
    audit("download_pin_issued", { expiresAt: new Date(expiresAt).toISOString() });
    return { pin, expiresAt };
  }

  status() {
    if (!this.active || Date.now() >= this.active.expiresAt) {
      this.active = null;
      return { active: false };
    }
    return {
      active: true,
      expiresAt: new Date(this.active.expiresAt).toISOString(),
      remainingMs: Math.max(0, this.active.expiresAt - Date.now()),
      singleUse: this.active.singleUse,
      used: this.active.used,
      failedAttempts: this.active.failedAttempts,
      maxAttempts: MAX_FAILED_ATTEMPTS,
    };
  }

  _recordFailure(source, meta = {}) {
    if (!this.active) return { burned: false, remaining: 0 };
    this.active.failedAttempts += 1;
    const remaining = Math.max(0, MAX_FAILED_ATTEMPTS - this.active.failedAttempts);
    audit("pairing_attempt_failed", {
      source,
      failedAttempts: this.active.failedAttempts,
      remaining,
      ...meta,
    });
    if (this.active.failedAttempts >= MAX_FAILED_ATTEMPTS) {
      this.clear();
      audit("pairing_pin_burned", { source, reason: "MAX_FAILED_ATTEMPTS", ...meta });
      if (this._onBurned) {
        try {
          this._onBurned({ source, ip: meta.ip || "unknown" });
        } catch {}
      }
      return { burned: true, remaining: 0 };
    }
    return { burned: false, remaining };
  }


  verifyDownload(pin, meta = {}) {
    const clean = String(pin || "").trim();
    if (!/^\d{6}$/.test(clean)) {
      return { ok: false, error: "INVALID_PIN" };
    }

    // 1. Check one-time internal self_update download PINs first
    this._purgeExpiredDownloadPins();
    if (this._downloadPins.has(clean)) {
      this._downloadPins.delete(clean);
      audit("download_pin_used", { ip: meta.ip || "unknown" });
      return { ok: true, kind: "update" };
    }

    // 2. Check active pairing PIN
    const st = this.status();
    if (!st.active) {
      audit("download_rejected_inactive", { ip: meta.ip || "unknown" });
      return { ok: false, error: "NO_ACTIVE_PIN" };
    }

    const candidate = this._hashPin(clean);
    if (!safeEqual(candidate, this.active.pinHash)) {
      const fail = this._recordFailure("download", meta);
      return {
        ok: false,
        error: fail.burned ? "PIN_BURNED_MAX_ATTEMPTS" : "INVALID_PIN",
        burned: fail.burned,
        remaining: fail.remaining,
      };
    }

    this.active.downloads += 1;
    audit("download_authorized", { ip: meta.ip || "unknown", downloads: this.active.downloads });
    return { ok: true, kind: "pairing" };
  }

  exchange(pin, meta = {}) {
    const st = this.status();
    if (!st.active) {
      audit("pairing_exchange_failed", { reason: "NO_ACTIVE_PIN", ...meta });
      return { ok: false, error: "PAIRING_PIN_EXPIRED_OR_INACTIVE" };
    }
    if (this.active.singleUse && this.active.used) {
      audit("pairing_exchange_failed", { reason: "ALREADY_USED", ...meta });
      return { ok: false, error: "PAIRING_PIN_ALREADY_USED" };
    }
    const candidate = this._hashPin(pin);
    if (!safeEqual(candidate, this.active.pinHash)) {
      const fail = this._recordFailure("pair", meta);
      return {
        ok: false,
        error: fail.burned ? "PIN_BURNED_MAX_ATTEMPTS" : "INVALID_PAIRING_PIN",
        burned: fail.burned,
        remaining: fail.remaining,
      };
    }
    if (this.active.singleUse) {
      this.active.used = true;
      this.active = null;
      if (this._timer) {
        clearTimeout(this._timer);
        this._timer = null;
      }
    }
    audit("pairing_exchange_success", { ...meta });
    return {
      ok: true,
      sessionToken: config.sessionToken,
      expiresAt: st.expiresAt,
    };
  }

  clear() {
    this.active = null;
    if (this._timer) {
      clearTimeout(this._timer);
      this._timer = null;
    }
  }
}

export function getCredsFilePath() {
  return path.join(os.homedir(), ".protmanigments.json");
}

export function loadSavedCreds() {
  const p = getCredsFilePath();
  if (!fs.existsSync(p)) return null;
  try {
    const raw = fs.readFileSync(p, "utf8");
    const data = JSON.parse(raw);
    if (data && typeof data.url === "string" && typeof data.token === "string") {
      return data;
    }
  } catch {}
  return null;
}

export function saveCreds(creds) {
  const p = getCredsFilePath();
  const payload =
    JSON.stringify(
      {
        url: creds.url,
        token: creds.token,
        gate: creds.gate || "",
        updatedAt: new Date().toISOString(),
      },
      null,
      2
    ) + "\n";
  fs.writeFileSync(p, payload, { mode: 0o600 });
  return p;
}
