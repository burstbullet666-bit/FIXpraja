import { getPool } from "./pool.js";
import { logger } from "../logger.js";

export type EngineType = "cdp" | "camoufox";

export interface StepTiming {
  index: number;
  op: string;
  duration_ms: number;
  success: boolean;
  error?: string;
}

export interface TelemetryRecord {
  batch_id: string;
  engine: EngineType;
  playbook_name?: string | null;
  total_steps: number;
  completed_steps: number;
  attach_ms: number;
  total_duration_ms: number;
  success: boolean;
  error_message?: string | null;
  step_timings: StepTiming[];
  screenshot_paths: string[];
  executed_at?: string;
}

export interface PlaybookRecord {
  name: string;
  description: string;
  engine: EngineType;
  opcodes: unknown[];
  updated_at?: string;
}

// Graceful in-memory fallback stores when Docker PostgreSQL is offline
const memSessions = new Map<string, Record<string, unknown>>();
const memCookies = new Map<string, Record<string, unknown>>();
const memTelemetry: TelemetryRecord[] = [];
const memPlaybooks = new Map<string, PlaybookRecord>([
  [
    "youtube_quick_search",
    {
      name: "youtube_quick_search",
      description: "Buka YouTube dan cari topik tertentu tanpa sleep() statis",
      engine: "cdp",
      opcodes: [
        { op: "navigate", url: "https://www.youtube.com" },
        { op: "wait_fn", script: '() => !!document.querySelector("input[name=search_query]")' },
        { op: "find", selector: "input[name=search_query]", action: "fill", value: "cybersecurity" },
        { op: "find", selector: "input[name=search_query]", action: "press", value: "Enter" },
        { op: "wait_fn", script: '() => document.querySelectorAll("ytd-video-renderer").length > 2' },
        { op: "screenshot", path: "./artifacts/screenshots/youtube_search.png" },
      ],
    },
  ],
]);

export async function upsertSession(
  sessionKey: string,
  engine: EngineType,
  wsEndpoint: string,
  targetUrl?: string,
  status = "active"
): Promise<void> {
  const pool = getPool();
  if (!pool) {
    memSessions.set(sessionKey, {
      session_key: sessionKey,
      engine,
      ws_endpoint: wsEndpoint,
      target_url: targetUrl ?? null,
      status,
      last_heartbeat: new Date().toISOString(),
    });
    return;
  }
  try {
    await pool.query(
      `INSERT INTO browser_sessions (session_key, engine, ws_endpoint, target_url, status, last_heartbeat)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (session_key)
       DO UPDATE SET ws_endpoint = EXCLUDED.ws_endpoint,
                     target_url = COALESCE(EXCLUDED.target_url, browser_sessions.target_url),
                     status = EXCLUDED.status,
                     last_heartbeat = NOW()`,
      [sessionKey, engine, wsEndpoint, targetUrl ?? null, status]
    );
  } catch (err) {
    logger.warn({ err: String(err) }, "Failed to upsert browser_sessions");
  }
}

export async function saveCookies(
  profileName: string,
  domain: string,
  storageState: Record<string, unknown>
): Promise<void> {
  const pool = getPool();
  if (!pool) {
    memCookies.set(`${profileName}:${domain}`, storageState);
    return;
  }
  try {
    await pool.query(
      `INSERT INTO saved_cookies (profile_name, domain, storage_state, updated_at)
       VALUES ($1, $2, $3::jsonb, NOW())
       ON CONFLICT (profile_name, domain)
       DO UPDATE SET storage_state = EXCLUDED.storage_state, updated_at = NOW()`,
      [profileName, domain, JSON.stringify(storageState)]
    );
  } catch (err) {
    logger.warn({ err: String(err) }, "Failed to save cookies");
  }
}

export async function getCookies(
  profileName: string,
  domain: string
): Promise<Record<string, unknown> | null> {
  const pool = getPool();
  if (!pool) {
    return memCookies.get(`${profileName}:${domain}`) ?? null;
  }
  try {
    const res = await pool.query(
      `SELECT storage_state FROM saved_cookies WHERE profile_name = $1 AND domain = $2`,
      [profileName, domain]
    );
    return res.rows[0]?.storage_state ?? null;
  } catch (err) {
    logger.warn({ err: String(err) }, "Failed to read cookies");
    return null;
  }
}

export async function savePlaybook(record: PlaybookRecord): Promise<PlaybookRecord> {
  const pool = getPool();
  if (!pool) {
    const saved = { ...record, updated_at: new Date().toISOString() };
    memPlaybooks.set(record.name, saved);
    return saved;
  }
  const res = await pool.query(
    `INSERT INTO opcode_playbooks (name, description, engine, opcodes, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, NOW())
     ON CONFLICT (name)
     DO UPDATE SET description = EXCLUDED.description,
                   engine = EXCLUDED.engine,
                   opcodes = EXCLUDED.opcodes,
                   updated_at = NOW()
     RETURNING name, description, engine, opcodes, updated_at`,
    [record.name, record.description, record.engine, JSON.stringify(record.opcodes)]
  );
  return res.rows[0];
}

export async function getPlaybook(name: string): Promise<PlaybookRecord | null> {
  const pool = getPool();
  if (!pool) {
    return memPlaybooks.get(name) ?? null;
  }
  const res = await pool.query(
    `SELECT name, description, engine, opcodes, updated_at FROM opcode_playbooks WHERE name = $1`,
    [name]
  );
  return res.rows[0] ?? null;
}

export async function listPlaybooks(): Promise<PlaybookRecord[]> {
  const pool = getPool();
  if (!pool) {
    return Array.from(memPlaybooks.values());
  }
  const res = await pool.query(
    `SELECT name, description, engine, opcodes, updated_at FROM opcode_playbooks ORDER BY updated_at DESC`
  );
  return res.rows;
}

export async function logTelemetry(record: TelemetryRecord): Promise<void> {
  const pool = getPool();
  if (!pool) {
    memTelemetry.unshift({ ...record, executed_at: new Date().toISOString() });
    if (memTelemetry.length > 200) memTelemetry.pop();
    return;
  }
  try {
    await pool.query(
      `INSERT INTO execution_telemetry
        (batch_id, engine, playbook_name, total_steps, completed_steps, attach_ms,
         total_duration_ms, success, error_message, step_timings, screenshot_paths)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb)`,
      [
        record.batch_id,
        record.engine,
        record.playbook_name ?? null,
        record.total_steps,
        record.completed_steps,
        record.attach_ms,
        record.total_duration_ms,
        record.success,
        record.error_message ?? null,
        JSON.stringify(record.step_timings),
        JSON.stringify(record.screenshot_paths),
      ]
    );
  } catch (err) {
    logger.warn({ err: String(err) }, "Failed to log execution_telemetry");
  }
}

export async function getRecentTelemetry(limit = 20): Promise<TelemetryRecord[]> {
  const pool = getPool();
  if (!pool) {
    return memTelemetry.slice(0, limit);
  }
  const res = await pool.query(
    `SELECT batch_id, engine, playbook_name, total_steps, completed_steps,
            attach_ms::float, total_duration_ms::float, success, error_message,
            step_timings, screenshot_paths, executed_at
     FROM execution_telemetry
     ORDER BY executed_at DESC
     LIMIT $1`,
    [limit]
  );
  return res.rows;
}
