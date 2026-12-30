import { CdpEngine, type AcquiredPage } from "./cdp-engine.js";
import { isDbAvailable } from "../db/pool.js";

export type EngineKind = "cdp" | "camoufox";

export class EnginePool {
  private cdp = new CdpEngine();

  public async acquirePage(
    _engine: EngineKind = "cdp",
    opts?: { newTab?: boolean; profileName?: string; domain?: string; readOnly?: boolean }
  ): Promise<AcquiredPage> {
    // Pure Chrome CDP (:9222) mode; any legacy 'camoufox' call transparently runs on Chrome CDP.
    return this.cdp.acquirePage(opts?.newTab ?? false, opts?.readOnly ?? false);
  }

  public getStatus() {
    return {
      mode: "cdp-only",
      cdp: {
        endpoint: this.cdp.getEndpoint(),
        connected: this.cdp.isConnected(),
      },
      postgres: {
        connected: isDbAvailable(),
        mode: isDbAvailable() ? "postgresql" : "in-memory-fallback",
      },
    };
  }

  public async closeAll(): Promise<void> {
    await Promise.allSettled([this.cdp.disconnect()]);
  }
}

export const enginePool = new EnginePool();
