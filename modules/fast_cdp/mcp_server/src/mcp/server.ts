import http from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { registerMcpTools } from "./tools.js";
import { registerMcpResources, SERVER_INSTRUCTIONS } from "./resources.js";
import { logger } from "../logger.js";
import { enginePool } from "../engines/pool.js";

export function createFastCdpServer(): McpServer {
  const server = new McpServer(
    {
      name: "fast-cdp-mcp",
      version: "1.0.0",
    },
    {
      instructions: SERVER_INSTRUCTIONS,
    }
  );
  registerMcpResources(server);
  registerMcpTools(server);
  return server;
}

export async function startStdioServer(): Promise<void> {
  const server = createFastCdpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info("Fast CDP MCP Server listening on STDIO");
}

export async function startStreamableHttpServer(port: number): Promise<http.Server> {
  const httpServer = http.createServer(async (req, res) => {
    const url = req.url || "/";

    if (url === "/health" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", engines: enginePool.getStatus() }));
      return;
    }

    if (url === "/mcp") {
      try {
        let body: unknown = undefined;
        if (req.method === "POST") {
          const chunks: Buffer[] = [];
          for await (const chunk of req) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          }
          const raw = Buffer.concat(chunks).toString("utf8");
          if (raw.trim()) body = JSON.parse(raw);
        }

        const server = createFastCdpServer();
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
        });
        res.on("close", () => {
          transport.close().catch(() => {});
          server.close().catch(() => {});
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, body);
      } catch (err) {
        logger.error({ err: String(err) }, "Error handling /mcp request");
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Internal MCP Server Error" }));
        }
      }
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not Found. Use /mcp or /health" }));
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(port, process.env.MCP_HTTP_HOST || "0.0.0.0", () => resolve());
  });
  logger.info({ port }, "Fast CDP MCP Streamable HTTP listening on /mcp");
  return httpServer;
}
