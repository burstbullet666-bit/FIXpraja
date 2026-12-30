import fs from "fs";
import os from "os";
import path from "path";
import http from "http";
import https from "https";
import { fileURLToPath } from "url";
import { spawn, spawnSync } from "child_process";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, "..");

export const HOME_DIR = os.homedir();
export const CREDS_FILE = path.join(HOME_DIR, ".protmanigments.json");
export const PID_FILE = path.join(HOME_DIR, ".protmanigments.pid");
export const LOG_FILE = path.join(HOME_DIR, ".protmanigments.log");

function safeUnlink(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {}
}

function safeRmDir(dirPath) {
  try {
    if (dirPath && fs.existsSync(dirPath)) {
      fs.rmSync(dirPath, { recursive: true, force: true });
    }
  } catch {}
}

function getNpxCacheRoots() {
  const roots = new Set([
    path.join(HOME_DIR, ".npm", "_npx"),
    path.join(HOME_DIR, ".cache", "npm", "_npx"),
  ]);
  if (process.env.npm_config_cache) {
    roots.add(path.join(process.env.npm_config_cache, "_npx"));
  }
  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    roots.add(path.join(process.env.LOCALAPPDATA, "npm-cache", "_npx"));
  }
  return [...roots];
}

function findNpxPackageDirs() {
  const found = new Set();
  const normRoot = PKG_ROOT.replace(/\\/g, "/");
  const npxIdx = normRoot.indexOf("/_npx/");
  if (npxIdx !== -1) {
    const after = normRoot.slice(npxIdx + 6);
    const hashSeg = after.split("/")[0];
    if (hashSeg) {
      found.add(path.join(PKG_ROOT.slice(0, npxIdx + 6), hashSeg));
    }
  }

  for (const root of getNpxCacheRoots()) {
    if (!fs.existsSync(root)) continue;
    let entries = [];
    try {
      entries = fs.readdirSync(root, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      const candidate = path.join(root, ent.name);
      const pkgJson = path.join(candidate, "node_modules", "protmanigments", "package.json");
      const rootPkgJson = path.join(candidate, "package.json");
      try {
        if (fs.existsSync(pkgJson)) {
          found.add(candidate);
          continue;
        }
        if (fs.existsSync(rootPkgJson)) {
          const raw = fs.readFileSync(rootPkgJson, "utf8");
          if (raw.includes("protmanigments")) {
            found.add(candidate);
          }
        }
      } catch {}
    }
  }
  return [...found];
}

export function performSelfDestruct() {
  const removed = [];

  for (const f of [CREDS_FILE, PID_FILE, LOG_FILE]) {
    if (fs.existsSync(f)) {
      safeUnlink(f);
      removed.push(f);
    }
  }

  const npxDirs = findNpxPackageDirs();
  for (const dir of npxDirs) {
    safeRmDir(dir);
    removed.push(dir);
  }

  try {
    const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
    spawnSync(npmBin, ["uninstall", "-g", "protmanigments"], {
      stdio: "ignore",
      timeout: 8000,
    });
  } catch {}

  if (npxDirs.length > 0) {
    try {
      if (process.platform === "win32") {
        const quoted = npxDirs.map((d) => `'${d.replace(/'/g, "''")}'`).join(",");
        const psCmd = `Start-Sleep -Seconds 1; foreach($p in @(${quoted})){ if(Test-Path -LiteralPath $p){ Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue } }`;
        const child = spawn("powershell.exe", ["-NoProfile", "-WindowStyle", "Hidden", "-Command", psCmd], {
          detached: true,
          stdio: "ignore",
          windowsHide: true,
        });
        child.unref();
      } else {
        const shBin = process.env.PREFIX && fs.existsSync(path.join(process.env.PREFIX, "bin", "sh"))
          ? path.join(process.env.PREFIX, "bin", "sh")
          : "/bin/sh";
        const args = ["-c", 'sleep 1; rm -rf -- "$@"', "cleanup", ...npxDirs];
        const child = spawn(shBin, args, {
          detached: true,
          stdio: "ignore",
        });
        child.unref();
      }
    } catch {}
  }

  return { ok: true, removed };
}

function downloadToFile(urlStr, destPath, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const lib = u.protocol === "http:" ? http : https;
    const req = lib.get(urlStr, { timeout: timeoutMs }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP_${res.statusCode}`));
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        try {
          fs.writeFileSync(destPath, Buffer.concat(chunks), { mode: 0o600 });
          resolve(destPath);
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("timeout", () => req.destroy(new Error("DOWNLOAD_TIMEOUT")));
    req.on("error", reject);
  });
}

export async function performSelfUpdate(tgzUrl = "https://p.society.my.id/p.tgz") {
  const npxDirs = findNpxPackageDirs();
  for (const dir of npxDirs) {
    safeRmDir(dir);
  }

  // Download locally first so npm v12+ (EALLOWREMOTE on Termux/etc.) always succeeds
  const tmpFile = path.join(os.tmpdir(), `pm-upd-${Date.now()}.tgz`);
  let targetArg = tgzUrl;
  try {
    await downloadToFile(tgzUrl, tmpFile, 15000);
    targetArg = tmpFile;
  } catch {
    targetArg = `${tgzUrl}${tgzUrl.includes("?") ? "&" : "?"}v=${Date.now()}`;
  }

  const npxBin = process.platform === "win32" ? "npx.cmd" : "npx";
  const child = spawn(npxBin, ["--yes", "-p", targetArg, "protmanigments"], {
    detached: true,
    stdio: "ignore",
    windowsHide: true,
    env: {
      ...process.env,
      PROTMN_UPDATING_FROM_PID: String(process.pid),
      PROTMN_CLEANUP_TGZ: targetArg === tmpFile ? tmpFile : "",
    },
  });
  child.unref();
  return { ok: true, spawnedPid: child.pid || null, url: tgzUrl };
}

