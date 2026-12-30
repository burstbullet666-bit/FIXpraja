import { chromium, type Browser, type Page } from "playwright-core";
import { performance } from "node:perf_hooks";
import { logger } from "../logger.js";
import { upsertSession } from "../db/repository.js";

export interface AcquiredPage {
  page: Page;
  attachMs: number;
  ephemeral: boolean;
  release: () => Promise<void>;
}

export class CdpEngine {
  private browser: Browser | null = null;
  private activePage: Page | null = null;
  private activePageBusy = false;
  private connectingPromise: Promise<{ browser: Browser; attachMs: number }> | null = null;
  private endpointUrl: string;

  constructor() {
    const host = process.env.CDP_HOST || "127.0.0.1";
    const port = process.env.CDP_PORT || "9222";
    this.endpointUrl = ["http:", "", `${host}:${port}`].join("/");
  }

  public isConnected(): boolean {
    return this.browser !== null && this.browser.isConnected();
  }

  public getEndpoint(): string {
    return this.endpointUrl;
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
          const b = await chromium.connectOverCDP(this.endpointUrl, { timeout: 3000 });
          this.browser = b;
          const attachMs = Number((performance.now() - t0).toFixed(2));
          logger.info({ endpoint: this.endpointUrl, attachMs }, "CDP Hot-Socket attached");
          await upsertSession("default-cdp", "cdp", this.endpointUrl, undefined, "active");
          return { browser: b, attachMs };
        } catch (err) {
          lastErr = err;
          if (attempt < 3) {
            await new Promise((r) => setTimeout(r, 200 * attempt));
          }
        }
      }
      throw new Error(
        `Gagal attach ke Chrome CDP (${this.endpointUrl}). Pastikan Chrome CDP sudah dijalankan via scripts/start-chrome-cdp.ps1. Detail: ${
          lastErr instanceof Error ? lastErr.message : String(lastErr)
        }`
      );
    })().finally(() => {
      this.connectingPromise = null;
    });

    return this.connectingPromise;
  }

  public async acquirePage(newTab = false, readOnly = false): Promise<AcquiredPage> {
    const { browser, attachMs } = await this.connectWithBackoff();
    let context = browser.contexts()[0];
    if (!context) {
      context = await browser.newContext();
    }

    // Parallel-safe: if another worker is actively executing on activePage,
    // automatically allocate an isolated ephemeral tab instead of colliding (ERR_ABORTED).
    const mustIsolate = newTab || (!readOnly && this.activePageBusy);
    if (mustIsolate) {
      const page = await context.newPage();
      return {
        page,
        attachMs,
        ephemeral: true,
        release: async () => {
          if (!page.isClosed()) {
            await page.close().catch(() => {});
          }
        },
      };
    }

    if (!readOnly) {
      this.activePageBusy = true;
    }

    try {
      if (!this.activePage || this.activePage.isClosed()) {
        const existing = context.pages().find((p) => !p.isClosed());
        this.activePage = existing ?? (await context.newPage());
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
    if (this.browser) {
      try {
        await this.browser.close();
      } catch {
        // ignore
      }
      this.browser = null;
      this.activePage = null;
      this.activePageBusy = false;
    }
  }
}
