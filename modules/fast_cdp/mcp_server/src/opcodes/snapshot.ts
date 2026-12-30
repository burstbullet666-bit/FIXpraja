import type { Page } from "playwright-core";

export interface ElementRect {
  x: number;
  y: number;
  w: number;
  h: number;
  cx: number;
  cy: number;
}

export interface CompactRefItem {
  ref: string;
  tag: string;
  role: string;
  text: string;
  selectorHint: string;
  rect: ElementRect;
}

export interface SnapshotResult {
  url: string;
  title: string;
  count: number;
  items: CompactRefItem[];
  compactText: string;
}

export async function captureCompactSnapshot(
  page: Page,
  maxElements = 80
): Promise<SnapshotResult> {
  const data = await page.evaluate((limit: number) => {
    const query =
      'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
    const nodes = Array.from(document.querySelectorAll(query));
    const items: Array<{
      ref: string;
      tag: string;
      role: string;
      text: string;
      selectorHint: string;
      rect: { x: number; y: number; w: number; h: number; cx: number; cy: number };
    }> = [];

    let idx = 1;
    for (const el of nodes) {
      if (items.length >= limit) break;
      const htmlEl = el as HTMLElement;
      const rect = htmlEl.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;
      const style = window.getComputedStyle(htmlEl);
      if (style.visibility === "hidden" || style.display === "none") continue;

      const ref = `@e${idx++}`;
      htmlEl.setAttribute("data-cdp-ref", ref);

      const tag = htmlEl.tagName.toLowerCase();
      const role =
        htmlEl.getAttribute("role") ||
        (tag === "a" ? "link" : tag === "button" ? "button" : tag);
      const rawText =
        htmlEl.getAttribute("aria-label") ||
        (htmlEl as HTMLInputElement).placeholder ||
        htmlEl.innerText ||
        (htmlEl as HTMLInputElement).value ||
        htmlEl.getAttribute("title") ||
        "";
      const text = rawText.replace(/\s+/g, " ").trim().slice(0, 80);

      const id = htmlEl.id ? `#${htmlEl.id}` : "";
      const name = htmlEl.getAttribute("name") ? `[name="${htmlEl.getAttribute("name")}"]` : "";
      const selectorHint = `${tag}${id}${name}`;

      const x = Math.round(rect.left);
      const y = Math.round(rect.top);
      const w = Math.round(rect.width);
      const h = Math.round(rect.height);
      const cx = Math.round(rect.left + rect.width / 2);
      const cy = Math.round(rect.top + rect.height / 2);

      items.push({ ref, tag, role, text, selectorHint, rect: { x, y, w, h, cx, cy } });
    }

    return {
      url: window.location.href,
      title: document.title,
      count: items.length,
      items,
    };
  }, maxElements);

  const compactText = data.items
    .map(
      (it) =>
        `${it.ref} [${it.role}] ${it.selectorHint}${it.text ? ` "${it.text}"` : ""} @(${it.rect.cx},${it.rect.cy})`
    )
    .join("\n");

  return { ...data, compactText };
}
