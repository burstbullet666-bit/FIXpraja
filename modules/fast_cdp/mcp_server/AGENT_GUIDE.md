# Fast CDP MCP — AI Agent Quickstart Guide

You are connected to **Fast CDP MCP**, a Dual-Engine high-speed browser automation server with Hot-Socket connections, declarative JSON opcode batching, and PostgreSQL telemetry.

## 1. Engine Selection (CRITICAL)
Choose the `engine` parameter in `cdp_batch` or `browser_snapshot`:
- **`"cdp"` (Chrome Hot-Socket `:9222`)**: Default for maximum speed (~15–60ms attach) on normal websites, internal dashboards, SPAs, and non-strict pages.
- **`"camoufox"` (Stealth Firefox Sidecar `:9333`)**: Use whenever a target has Cloudflare, anti-bot protection, strict fingerprinting, or requires humanized cursor trajectories (`humanize=True`, GeoIP `Asia/Jakarta`, 0 CDP leaks).

## 2. Golden Rules for Fast & Reliable Browsing
1. **Batch Everything in `cdp_batch`**: Combine `navigate` -> `wait_fn` -> `find`/`eval` -> `snapshot`/`screenshot` in ONE `cdp_batch` call instead of calling tools step-by-step.
2. **Never Use `sleep()`**: Always use `{ "op": "wait_fn", "script": "() => ...", "timeout_ms": 10000 }` to wait reactively for DOM readiness, text, or tokens.
3. **Use Compact Element Refs (`@e1`, `@e2`) + Dynamic Coordinates `@(cx,cy)`**:
   - Run `{ "op": "snapshot", "max_elements": 50 }` (or `browser_snapshot`) to get interactive elements:
     `@e1 [button] button#submit "Login" @(465,791)`
   - Click/fill via `{ "op": "find", "selector": "@e1", "action": "click" }` (preferred).
   - For closed Shadow DOM / canvas / cross-origin widgets (e.g., Turnstile), compute or read `rect` (`x, y, w, h, cx, cy`) and use `{ "op": "mouse_click", "x": 382, "y": 356 }`.
4. **Check Infrastructure First if Errors Occur**: Call `session_status` to verify `:9222` (Chrome CDP), `:9333` (Camoufox), and `:5432` (Docker PostgreSQL `fast-cdp-mcp`).

## 3. Available Opcodes in `cdp_batch`
- `navigate`: `{ op: "navigate", url: "https://..." }`
- `wait_fn`: `{ op: "wait_fn", script: "() => document.readyState === 'complete'", timeout_ms: 10000 }`
- `snapshot`: `{ op: "snapshot", max_elements: 60 }` -> returns `@eN` refs + `rect: { x, y, w, h, cx, cy }`
- `find`: `{ op: "find", selector: "@e1" | "css", action: "click" | "fill" | "press" | "text" | "hover", value?: "..." }`
- `mouse_click`: `{ op: "mouse_click", x: 382, y: 356 }` -> triggers humanized cursor click (great with `camoufox`)
- `eval`: `{ op: "eval", script: "() => ({ title: document.title })" }`
- `layout_audit`: `{ op: "layout_audit", min_touch_px: 44 }`
- `screenshot`: `{ op: "screenshot", path: "./artifacts/screenshots/out.png" }`

## 4. Playbooks & Telemetry (PostgreSQL)
- Save repeatable workflows with `save_playbook`, run them via `run_playbook`, list via `list_playbooks`, and inspect latency/history with `get_telemetry`.
- Full architecture documentation is available via MCP resource `fast-cdp://readme`.
