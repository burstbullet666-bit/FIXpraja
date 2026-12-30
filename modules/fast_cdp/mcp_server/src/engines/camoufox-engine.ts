import { firefox, type Browser, type BrowserContext, type Page } from "playwright-core";
import { performance } from "node:perf_hooks";
import { logger } from "../logger.js";
import { getCookies, upsertSession } from "../db/repository.js";
import type { AcquiredPage } from "./cdp-engine.js";

export class CamoufoxEngine {
  private browser: Browser | null = null;
  private activeContext: BrowserContext | null = null;
  private activePage: Page | null = null;
  private activePageBusy = false;
  private connectingPromise: Promise<{ browser: Browser; attachMs: number }> | null = null;
  private wsEndpoint: string;

  constructor() {
    this.wsEndpoint =
      process.env.CAMOUFOX_WS || ["ws:", "", "[::1]:9333", "camoufox"].join("/");
  }

  public isConnected(): boolean {
    return this.browser !== null && this.browser.isConnected();
  }

  public getEndpoint(): string {
    return this.wsEndpoint;
  }

  private async connectWithBackoff(): Promise<{ browser: Browser; attachMs: number }> {
    const t0 = performance.now();
    if (this.browser && this.browser.isConnected()) {
      return { browser: this.browser, attachMs: Number((performance.now() - t0).toFixed(2)) };
    }
    if (this.connectingPromise) {
      return this.connectingPromise;
    }

    this.connectingPromise = (async () => {
      let lastErr: unknown = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const b = await firefox.connect(this.wsEndpoint, { timeout: 4000 });
          this.browser = b;
          const attachMs = Number((performance.now() - t0).toFixed(2));
          logger.info({ endpoint: this.wsEndpoint, attachMs }, "Camoufox WS attached");
          await upsertSession("default-camoufox", "camoufox", this.wsEndpoint, undefined, "active");
          return { browser: b, attachMs };
        } catch (err) {
          lastErr = err;
          if (attempt < 3) {
            await new Promise((r) => setTimeout(r, 250 * attempt));
          }
        }
      }
      throw new Error(
        `Gagal connect ke Camoufox WS (${this.wsEndpoint}). Pastikan scripts/start-camoufox-server.py sedang berjalan. Detail: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`
      );
    })().finally(() => {
      this.connectingPromise = null;
    });

    return this.connectingPromise;
  }

  private async createContext(browser: Browser, profileName?: string, domain?: string): Promise<BrowserContext> {
    let storageState: Record<string, unknown> | undefined;
    if (profileName && domain) {
      const saved = await getCookies(profileName, domain);
      if (saved) storageState = saved;
    }
    const proxyServer = process.env.BURP_PROXY || "http://localhost:8080";
    const disableProxy = process.env.BURP_PROXY_DISABLE === "true";
    const ctxOptions: Record<string, unknown> = {
      ignoreHTTPSErrors: true,
      ...(storageState ? { storageState } : {}),
      ...(!disableProxy ? { proxy: { server: proxyServer } } : {}),
    };
    return browser.newContext(ctxOptions as never);
  }

  public async acquirePage(
    newTab = false,
    profileName?: string,
    domain?: string,
    readOnly = false
  ): Promise<AcquiredPage> {
    const { browser, attachMs } = await this.connectWithBackoff();

    const mustIsolate = newTab || (!readOnly && this.activePageBusy);
    if (mustIsolate) {
      const ctx = await this.createContext(browser, profileName, domain);
      const page = await ctx.newPage();
      return {
        page,
        attachMs,
        ephemeral: true,
        release: async () => {
          if (!page.isClosed()) {
            await page.close().catch(() => {});
          }
          await ctx.close().catch(() => {});
        },
      };
    }

    if (!readOnly) {
      this.activePageBusy = true;
    }

    try {
      if (!this.activeContext) {
        this.activeContext = await this.createContext(browser, profileName, domain);
      }
      if (!this.activePage || this.activePage.isClosed()) {
        this.activePage = await this.activeContext.newPage();
      }
      return {
        page: this.activePage,
        attachMs,
        ephemeral: false,
        release: async () => {
          if (!readOnly) {
            this.activePageBusy = false;
          }
        },
      };
    } catch (err) {
      if (!readOnly) {
        this.activePageBusy = false;
      }
      throw err;
    }
  }

  public async disconnect(): Promise<void> {
    if (this.activeContext) {
      try {
        await this.activeContext.close();
      } catch {
        // ignore
      }
      this.activeContext = null;
      this.activePage = null;
      this.activePageBusy = false;
    }
    if (this.browser) {
      try {
        await this.browser.close();
      } catch {
        // ignore
      }
      this.browser = null;
    }
  }
}
