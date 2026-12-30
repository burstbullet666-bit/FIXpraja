import pino from "pino";

// CRITICAL MCP GUARDRAIL:
// Always write logs to stderr (fd 2) so stdout stays 100% clean for STDIO JSON-RPC frames.
export const logger = pino(
  {
    level: process.env.LOG_LEVEL || "info",
    base: { service: "fast-cdp-mcp" },
  },
  pino.destination(2)
);
