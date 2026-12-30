import "dotenv/config";
import { initDb, closeDb } from "./db/pool.js";
import { enginePool } from "./engines/pool.js";
import { startStdioServer, startStreamableHttpServer } from "./mcp/server.js";
import { logger } from "./logger.js";

function parseTransport(): "stdio" | "http" {
  const arg = process.argv.find((a) => a.startsWith("--transport="));
  const raw = arg ? arg.split("=")[1] : process.env.MCP_TRANSPORT || "stdio";
  return raw === "http" ? "http" : "stdio";
}

async function main() {
  await initDb();
  const transport = parseTransport();

  if (transport === "http") {
    const port = Number(process.env.MCP_HTTP_PORT || 3100);
    await startStreamableHttpServer(port);
  } else {
    await startStdioServer();
  }

  const shutdown = async (signal: string) => {
    logger.info({ signal }, "Graceful shutdown initiated");
    await enginePool.closeAll();
    await closeDb();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err) => {
  logger.error({ err: err instanceof Error ? err.stack : String(err) }, "Fatal startup error");
  process.exit(1);
});
