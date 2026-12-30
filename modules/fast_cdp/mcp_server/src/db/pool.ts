import { Pool } from "pg";
import { logger } from "../logger.js";

let pool: Pool | null = null;
let dbAvailable = false;

export async function initDb(): Promise<boolean> {
  if (pool) return dbAvailable;

  pool = new Pool({
    host: process.env.PG_HOST || "127.0.0.1",
    port: Number(process.env.PG_PORT || 5432),
    user: process.env.PG_USER || "cdp_admin",
    password: process.env.PG_PASSWORD || "cdp_local_dev",
    database: process.env.PG_DATABASE || "fast_cdp_mcp",
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 2000,
  });

  pool.on("error", (err) => {
    logger.warn({ err: err.message }, "PostgreSQL pool error; switching to fallback");
    dbAvailable = false;
  });

  try {
    const client = await pool.connect();
    await client.query("SELECT 1");
    client.release();
    dbAvailable = true;
    logger.info("PostgreSQL connected (Docker port 5432)");
  } catch (err) {
    dbAvailable = false;
    logger.warn(
      { err: err instanceof Error ? err.message : String(err) },
      "PostgreSQL unavailable — running in graceful in-memory fallback mode"
    );
  }

  return dbAvailable;
}

export function isDbAvailable(): boolean {
  return dbAvailable && pool !== null;
}

export function getPool(): Pool | null {
  return dbAvailable ? pool : null;
}

export async function closeDb(): Promise<void> {
  if (pool) {
    try {
      await pool.end();
    } catch {
      // ignore on shutdown
    }
    pool = null;
    dbAvailable = false;
  }
}
