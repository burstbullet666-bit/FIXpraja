import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const PROJECT_ROOT = path.resolve(__dirname, "..", "..");

export const SERVER_INSTRUCTIONS = [
  "Fast CDP MCP — Dual-Engine High-Speed Browser Automation Server.",
  "ENGINE SELECTION: Use engine='cdp' (Chrome :9222) for fast browsing on normal sites; use engine='camoufox' (Stealth Firefox :9333 with humanized cursor & GeoIP) whenever a site has Cloudflare, anti-bot checks, or strict fingerprinting.",
  "BATCHING: Combine multiple steps (navigate, wait_fn, find, eval, snapshot, mouse_click, screenshot) in a single cdp_batch call to minimize latency.",
  "ELEMENT INTERACTION: Call snapshot (or browser_snapshot) to get compact refs (@e1, @e2...) with dynamic coordinates @(cx,cy) and rect {x,y,w,h,cx,cy}. Prefer 'find' with '@eN' for normal DOM elements, and 'mouse_click' with coordinates derived from rect for canvas/Shadow DOM/iframe widgets.",
  "WAIT STRATEGY: Never use static sleeps; use wait_fn with a JS predicate.",
  "DOCS: Read MCP resources 'fast-cdp://guide' (concise agent guide) or 'fast-cdp://readme' (full docs), or call 'get_agent_guide' if your client does not support MCP resources.",
].join("\n");

export async function readProjectDoc(filename: "AGENT_GUIDE.md" | "README.md"): Promise<string> {
  const fullPath = path.join(PROJECT_ROOT, filename);
  try {
    return await fs.readFile(fullPath, "utf8");
  } catch {
    return `${filename} not found at ${fullPath}.`;
  }
}

export function registerMcpResources(server: McpServer): void {
  server.resource(
    "agent-guide",
    "fast-cdp://guide",
    {
      description: "Concise AI Agent Quickstart Guide for Fast CDP MCP (engines, opcodes, best practices).",
      mimeType: "text/markdown",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: await readProjectDoc("AGENT_GUIDE.md"),
        },
      ],
    })
  );

  server.resource(
    "project-readme",
    "fast-cdp://readme",
    {
      description: "Full Fast CDP MCP README.md documentation and system architecture.",
      mimeType: "text/markdown",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: await readProjectDoc("README.md"),
        },
      ],
    })
  );
}
