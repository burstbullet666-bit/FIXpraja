import fs from "node:fs";
import path from "node:path";
import { config } from "./config.mjs";

fs.mkdirSync(path.dirname(config.auditLogPath), { recursive: true });

export function audit(event, details = {}) {
  const record = { ts: new Date().toISOString(), event, ...details };
  fs.appendFile(config.auditLogPath, JSON.stringify(record) + "\n", () => {});
  return record;
}
