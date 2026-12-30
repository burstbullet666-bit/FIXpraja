import type { Page } from "playwright-core";

export interface LayoutAuditResult {
  audit_ms: number;
  viewport: { width: number; height: number };
  checked_elements: number;
  undersized_touch_targets: Array<{ selector: string; width: number; height: number }>;
  horizontal_overflow_elements: Array<{ selector: string; right: number }>;
  clipped_elements: number;
}

// Pilar 4: Single In-Engine JS Closure auditing 50+ elements in < 1ms
export async function runLayoutAudit(page: Page, minTouchPx = 44): Promise<LayoutAuditResult> {
  return page.evaluate((minPx: number) => {
    const t0 = performance.now();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    const interactive = Array.from(
      document.querySelectorAll('a, button, input, select, textarea, [role="button"]')
    ).slice(0, 120);

    const undersized: Array<{ selector: string; width: number; height: number }> = [];
    const overflow: Array<{ selector: string; right: number }> = [];
    let clipped = 0;

    for (const el of interactive) {
      const h = el as HTMLElement;
      const r = h.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;

      const label =
        h.getAttribute("data-cdp-ref") ||
        (h.id ? `${h.tagName.toLowerCase()}#${h.id}` : h.tagName.toLowerCase());

      if (r.width < minPx || r.height < minPx) {
        undersized.push({
          selector: label,
          width: Math.round(r.width),
          height: Math.round(r.height),
        });
      }
      if (r.right > vw + 2) {
        overflow.push({ selector: label, right: Math.round(r.right) });
      }
      if (h.scrollWidth > h.clientWidth + 2) {
        clipped++;
      }
    }

    return {
      audit_ms: Number((performance.now() - t0).toFixed(3)),
      viewport: { width: vw, height: vh },
      checked_elements: interactive.length,
      undersized_touch_targets: undersized.slice(0, 20),
      horizontal_overflow_elements: overflow.slice(0, 20),
      clipped_elements: clipped,
    };
  }, minTouchPx);
}
