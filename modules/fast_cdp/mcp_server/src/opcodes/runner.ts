import { z } from "zod";
import path from "node:path";
import fs from "node:fs/promises";
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import type { Page } from "playwright-core";
import { enginePool } from "../engines/pool.js";
import { captureCompactSnapshot } from "./snapshot.js";
import { runLayoutAudit } from "./layout-closure.js";
import { logTelemetry, type EngineType, type StepTiming } from "../db/repository.js";

export const OpcodeSchema = z.discriminatedUnion("op", [
  z.object({
    op: z.literal("navigate"),
    url: z.string().url(),
    wait_until: z.enum(["domcontentloaded", "load", "commit"]).optional().default("domcontentloaded"),
  }),
  z.object({
    op: z.literal("find"),
    selector: z.string().min(1),
    action: z.enum(["click", "fill", "press", "hover", "text"]),
    value: z.string().optional(),
  }),
  z.object({
    op: z.literal("wait_fn"),
    script: z.string().min(1),
    timeout_ms: z.number().int().positive().max(30000).optional(),
  }),
  z.object({
    op: z.literal("eval"),
    script: z.string().min(1),
    args: z.unknown().optional(),
  }),
  z.object({
    op: z.literal("layout_audit"),
    min_touch_px: z.number().int().positive().optional().default(44),
  }),
  z.object({
    op: z.literal("snapshot"),
    max_elements: z.number().int().positive().max(200).optional().default(80),
  }),
  z.object({
    op: z.literal("mouse_click"), x: z.number(), y: z.number() }), z.object({ op: z.literal("screenshot"),
    path: z.string().min(1),
    full_page: z.boolean().optional().default(false),
  }),
]);

export type Opcode = z.infer<typeof OpcodeSchema>;

export const BatchRequestSchema = z.object({
  engine: z.enum(["cdp", "camoufox"]).optional().default("cdp"),
  bail: z.boolean().optional().default(true),
  timeout_ms: z.number().int().positive().max(60000).optional().default(10000),
  new_tab: z.boolean().optional().default(false),
  playbook_name: z.string().optional(),
  opcodes: z.array(OpcodeSchema).min(1).max(100),
});

export type BatchRequest = z.infer<typeof BatchRequestSchema>;

function resolveSelector(selector: string): string {
  if (/^@e\d+$/.test(selector.trim())) {
    return `[data-cdp-ref="${selector.trim()}"]`;
  }
  return selector;
}

async function waitForCdpExpression(
  page: Page,
  fnScript: string,
  timeoutMs: number
): Promise<void> {
  // Uses CDP Runtime.evaluate directly (via page.evaluate string) to bypass
  // strict Trusted Types CSP on YouTube/Google where page.waitForFunction fails.
  const expr = `Boolean(((${fnScript}))())`;
  const deadline = performance.now() + timeoutMs;

  while (performance.now() < deadline) {
    try {
      const ok = await page.evaluate(expr);
      if (ok) return;
    } catch {
      // Page may be mid-navigation; retry until deadline
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`wait_fn timeout after ${timeoutMs}ms for predicate: ${fnScript.slice(0, 120)}`);
}

async function executeOpcode(
  page: Page,
  opcode: Opcode,
  defaultTimeout: number,
  screenshots: string[]
): Promise<unknown> {
  switch (opcode.op) {
    case "navigate": {
      await page.goto(opcode.url, {
        waitUntil: opcode.wait_until,
        timeout: defaultTimeout,
      });
      return { url: page.url(), title: await page.title() };
    }
    case "find": {
      const sel = resolveSelector(opcode.selector);
      const locator = page.locator(sel).first();
      await locator.waitFor({ state: "visible", timeout: defaultTimeout });
      if (opcode.action === "click") {
        await locator.click({ timeout: defaultTimeout });
        return { clicked: opcode.selector };
      }
      if (opcode.action === "fill") {
        await locator.fill(opcode.value ?? "", { timeout: defaultTimeout });
        return { filled: opcode.selector };
      }
      if (opcode.action === "press") {
        await locator.press(opcode.value ?? "Enter", { timeout: defaultTimeout });
        return { pressed: opcode.value ?? "Enter" };
      }
      if (opcode.action === "hover") {
        await locator.hover({ timeout: defaultTimeout });
        return { hovered: opcode.selector };
      }
      const text = await locator.innerText({ timeout: defaultTimeout });
      return { text };
    }
    case "wait_fn": {
      const timeout = opcode.timeout_ms ?? defaultTimeout;
      await waitForCdpExpression(page, opcode.script, timeout);
      return { matched: true };
    }
    case "eval": {
      const serializedArgs = opcode.args === undefined ? "" : JSON.stringify(opcode.args);
      const expr = `((fn) => (typeof fn === "function" ? fn(${serializedArgs}) : fn))(${opcode.script})`;
      return await page.evaluate(expr);
    }
    case "layout_audit": {
      return runLayoutAudit(page, opcode.min_touch_px);
    }
    case "snapshot": {
      return captureCompactSnapshot(page, opcode.max_elements);
    }
    case "mouse_click": { await page.mouse.click(opcode.x, opcode.y); return { clicked_xy: { x: opcode.x, y: opcode.y } }; } case "screenshot": {
      const resolved = path.resolve(process.cwd(), opcode.path);
      await fs.mkdir(path.dirname(resolved), { recursive: true });
      await page.screenshot({ path: resolved, fullPage: opcode.full_page });
      screenshots.push(resolved);
      return { path: resolved };
    }
  }
}

export async function runOpcodeBatch(input: BatchRequest) {
  const batchId = `batch_${crypto.randomBytes(6).toString("hex")}`;
  const tStart = performance.now();
  const engine: EngineType = input.engine;

  const { page, attachMs, release } = await enginePool.acquirePage(engine, {
    newTab: input.new_tab,
  });

  const stepTimings: StepTiming[] = [];
  const results: Array<{ index: number; op: string; output?: unknown; error?: string }> = [];
  const screenshotPaths: string[] = [];
  let completedSteps = 0;
  let overallSuccess = true;
  let overallError: string | null = null;

  try {
    for (let i = 0; i < input.opcodes.length; i++) {
      const op = input.opcodes[i];
      const stepT0 = performance.now();
      try {
        const output = await executeOpcode(page, op, input.timeout_ms, screenshotPaths);
        const dur = Number((performance.now() - stepT0).toFixed(2));
        stepTimings.push({ index: i, op: op.op, duration_ms: dur, success: true });
        results.push({ index: i, op: op.op, output });
        completedSteps++;
      } catch (err) {
        const dur = Number((performance.now() - stepT0).toFixed(2));
        const msg = err instanceof Error ? err.message : String(err);
        stepTimings.push({ index: i, op: op.op, duration_ms: dur, success: false, error: msg });
        results.push({ index: i, op: op.op, error: msg });
        overallSuccess = false;
        overallError = `Step #${i} (${op.op}) failed: ${msg}`;
        if (input.bail) break;
      }
    }
  } finally {
    await release().catch(() => {});
  }

  const totalDurationMs = Number((performance.now() - tStart).toFixed(2));

  await logTelemetry({
    batch_id: batchId,
    engine,
    playbook_name: input.playbook_name ?? null,
    total_steps: input.opcodes.length,
    completed_steps: completedSteps,
    attach_ms: attachMs,
    total_duration_ms: totalDurationMs,
    success: overallSuccess,
    error_message: overallError,
    step_timings: stepTimings,
    screenshot_paths: screenshotPaths,
  });

  return {
    batch_id: batchId,
    engine,
    success: overallSuccess,
    attach_ms: attachMs,
    total_duration_ms: totalDurationMs,
    completed_steps: completedSteps,
    total_steps: input.opcodes.length,
    error: overallError,
    step_timings: stepTimings,
    results,
  };
}
