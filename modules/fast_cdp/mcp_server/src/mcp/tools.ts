import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { BatchRequestSchema, OpcodeSchema, runOpcodeBatch } from "../opcodes/runner.js";
import { enginePool } from "../engines/pool.js";
import { captureCompactSnapshot } from "../opcodes/snapshot.js";
import { readProjectDoc } from "./resources.js";
import { callOmni } from "../burp/bridge.js";
import {
  getPlaybook,
  getRecentTelemetry,
  listPlaybooks,
  savePlaybook,
} from "../db/repository.js";

export function registerMcpTools(server: McpServer): void {
  server.tool(
    "cdp_batch",
    [
      "Execute an array of declarative JSON browser opcodes in one tight in-memory loop (zero sleep() hacks).",
      "Engine: runs in pure high-speed parallel Chrome CDP Hot-Socket (:9222 -> Burp Proxy :8080) mode with automatic tab isolation for concurrent workers. For Cloudflare/WAF challenges use WAF-Captcha-Hub MCP.",
      "Supported opcodes: navigate, wait_fn, snapshot (returns @eN refs + rect {x,y,w,h,cx,cy}), find (click/fill/press/text/hover via @eN or CSS), mouse_click (x,y coordinates), eval, layout_audit, screenshot.",
      "Best practice: batch navigate + wait_fn + snapshot/eval in ONE call.",
    ].join(" "),
    BatchRequestSchema.shape,
    async (args) => {
      const parsed = BatchRequestSchema.parse(args);
      const report = await runOpcodeBatch(parsed);
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
        isError: !report.success,
      };
    }
  );

  server.tool(
    "browser_snapshot",
    "Capture a token-efficient compact map of interactive DOM elements (@e1, @e2...) with dynamic center coordinates @(cx,cy) and rect bounds on the active page. Runs on Chrome CDP Hot-Socket (:9222).",
    {
      engine: z.enum(["cdp", "camoufox"]).optional().default("cdp"),
      max_elements: z.number().int().positive().max(200).optional().default(80),
    },
    async ({ engine, max_elements }) => {
      const { page, attachMs } = await enginePool.acquirePage(engine, { readOnly: true });
      const snap = await captureCompactSnapshot(page, max_elements);
      return {
        content: [
          {
            type: "text",
            text: `URL: ${snap.url}\\nTitle: ${snap.title}\\nAttach: ${attachMs} ms | Elements: ${snap.count}\\n\\n${snap.compactText}`,
          },
        ],
      };
    }
  );

  server.tool(
    "get_agent_guide",
    "Read the Fast CDP MCP manual (concise AGENT_GUIDE.md or full README.md) explaining engines, opcodes, anti-bot strategy, and workflow examples. Useful for MCP clients that do not automatically read MCP Resources.",
    {
      doc: z.enum(["guide", "readme"]).optional().default("guide"),
    },
    async ({ doc }) => {
      const text = await readProjectDoc(doc === "readme" ? "README.md" : "AGENT_GUIDE.md");
      return {
        content: [{ type: "text", text }],
      };
    }
  );

  server.tool(
    "save_playbook",
    "Save a reusable declarative JSON opcode workflow into Docker PostgreSQL (fast-cdp-postgres) for one-call replay later.",
    {
      name: z.string().min(2).max(120),
      description: z.string().optional().default(""),
      engine: z.enum(["cdp", "camoufox"]).optional().default("cdp"),
      opcodes: z.array(OpcodeSchema).min(1),
    },
    async ({ name, description, engine, opcodes }) => {
      const saved = await savePlaybook({ name, description, engine, opcodes });
      return {
        content: [{ type: "text", text: JSON.stringify({ saved }, null, 2) }],
      };
    }
  );

  server.tool(
    "run_playbook",
    "Run a saved opcode playbook from PostgreSQL by name, optionally overriding the engine ('cdp' or 'camoufox').",
    {
      name: z.string().min(1),
      engine_override: z.enum(["cdp", "camoufox"]).optional(),
      timeout_ms: z.number().int().positive().max(60000).optional().default(10000),
    },
    async ({ name, engine_override, timeout_ms }) => {
      const pb = await getPlaybook(name);
      if (!pb) {
        return {
          content: [{ type: "text", text: `Playbook "${name}" tidak ditemukan.` }],
          isError: true,
        };
      }
      const parsedOpcodes = z.array(OpcodeSchema).parse(pb.opcodes);
      const report = await runOpcodeBatch({
        engine: engine_override ?? pb.engine,
        bail: true,
        timeout_ms,
        new_tab: false,
        playbook_name: pb.name,
        opcodes: parsedOpcodes,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
        isError: !report.success,
      };
    }
  );

  server.tool(
    "list_playbooks",
    "List all saved browser automation playbooks stored in PostgreSQL.",
    {},
    async () => {
      const rows = await listPlaybooks();
      return {
        content: [{ type: "text", text: JSON.stringify(rows, null, 2) }],
      };
    }
  );

  server.tool(
    "get_telemetry",
    "Fetch recent batch execution timings, attach latency, and screenshot paths from PostgreSQL.",
    {
      limit: z.number().int().positive().max(100).optional().default(15),
    },
    async ({ limit }) => {
      const rows = await getRecentTelemetry(limit);
      return {
        content: [{ type: "text", text: JSON.stringify(rows, null, 2) }],
      };
    }
  );

  server.tool(
    "session_status",
    "Check live connection status of Chrome CDP Hot-Socket (:9222) and Docker PostgreSQL (:5432) in pure CDP-only mode.",
    {},
    async () => {
      let burpStatus: unknown = { reachable: false };
      try {
        burpStatus = await callOmni("/health", "GET");
      } catch (e) {
        burpStatus = { reachable: false, error: e instanceof Error ? e.message : String(e) };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ ...enginePool.getStatus(), burp_omnibridge: burpStatus }, null, 2),
          },
        ],
      };
    }
  );

  server.tool(
    "burp_health",
    "Check Burp OmniBridge (:8091) health, Burp Pro version, proxy :8080 listener state, and active scan/organizer counts.",
    {},
    async () => {
      const data = await callOmni("/health", "GET");
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_proxy_enable",
    "Ensure Burp Suite Proxy listener on loopback :8080 is enabled and running.",
    {},
    async () => {
      const data = await callOmni("/proxy/listener/enable", "POST", {});
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_crawl_and_audit",
    "Start or check a Burp Scanner Crawl + Active Audit job via OmniBridge. Pass url/urls to start, or job_id (or omit all) to poll status/issues.",
    {
      url: z.string().url().optional(),
      urls: z.array(z.string().url()).optional(),
      job_id: z.string().optional(),
      add_to_scope: z.boolean().optional().default(true),
      crawl_timeout_sec: z.number().int().positive().max(600).optional().default(45),
    },
    async ({ url, urls, job_id, add_to_scope, crawl_timeout_sec }) => {
      if (!url && (!urls || urls.length === 0)) {
        const qs = job_id ? `?id=${encodeURIComponent(job_id)}` : "";
        const data = await callOmni(`/scanner/crawl-and-audit${qs}`, "GET");
        return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
      }
      const data = await callOmni("/scanner/crawl-and-audit", "POST", {
        url,
        urls,
        add_to_scope,
        crawl_timeout_sec,
      });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_extensions",
    "List, toggle, or load Burp Suite extensions (JAR/Python/Ruby) via OmniBridge.",
    {
      action: z.enum(["list", "toggle", "add"]).default("list"),
      name: z.string().optional(),
      enabled: z.boolean().optional().default(true),
      path: z.string().optional(),
      type: z.enum(["java", "python", "ruby"]).optional(),
    },
    async ({ action, name, enabled, path, type }) => {
      if (action === "list") {
        const data = await callOmni("/extensions/all", "GET");
        return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
      }
      if (action === "toggle") {
        const data = await callOmni("/extensions/toggle", "POST", { name, enabled });
        return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
      }
      const data = await callOmni("/extensions/add", "POST", { path, name, type });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_bapp_store",
    "Search or trigger installation of BApp Store extensions in Burp Suite Pro GUI.",
    {
      query: z.string().min(1),
      install: z.boolean().optional().default(false),
    },
    async ({ query, install }) => {
      const endpoint = install ? "/bapp/install" : "/bapp/search";
      const data = await callOmni(endpoint, "POST", { query });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_sequencer_analyze",
    "Analyze token/cookie/header randomness using Burp Sequencer GUI + Shannon/monobit entropy metrics.",
    {
      samples: z.array(z.string()).optional(),
      cookie_name: z.string().optional(),
      header_name: z.string().optional(),
      regex: z.string().optional(),
    },
    async (args) => {
      const data = await callOmni("/sequencer/analyze", "POST", args);
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_comparer_send",
    "Send 2+ text payloads or Proxy history IDs to Burp Comparer and optionally open visual Words/Bytes diff.",
    {
      items: z.array(z.string()).optional(),
      proxy_ids: z.array(z.string()).optional(),
      mode: z.enum(["words", "bytes"]).optional(),
    },
    async (args) => {
      const data = await callOmni("/comparer/send", "POST", args);
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_organizer",
    "List items in Burp Organizer or send a Proxy history item / URL to Organizer with notes.",
    {
      action: z.enum(["list", "send"]).default("list"),
      proxy_id: z.number().int().nonnegative().optional(),
      url: z.string().url().optional(),
      method: z.string().optional(),
      notes: z.string().optional(),
    },
    async ({ action, proxy_id, url, method, notes }) => {
      if (action === "list") {
        const data = await callOmni("/organizer/items", "GET");
        return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
      }
      const data = await callOmni("/organizer/send", "POST", { proxy_id, url, method, notes });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_import_script",
    "Import a Bambda filter script or BCheck custom scan definition directly into Burp Suite Pro.",
    {
      kind: z.enum(["bambda", "bcheck"]),
      script: z.string().min(1),
    },
    async ({ kind, script }) => {
      const endpoint = kind === "bambda" ? "/bambda/apply" : "/bcheck/import";
      const data = await callOmni(endpoint, "POST", { script });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "burp_open_browser",
    "Trigger Burp Suite's built-in Chromium browser from Proxy - Intercept.",
    {},
    async () => {
      const data = await callOmni("/browser/open", "POST", {});
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );
}