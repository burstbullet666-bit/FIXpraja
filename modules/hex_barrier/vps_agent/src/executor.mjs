import fs from "fs";
import path from "path";
import { spawn } from "child_process";

function resolveUnixShell() {
  const candidates = [];
  if (process.env.SHELL) candidates.push(process.env.SHELL);
  if (process.env.PREFIX) {
    candidates.push(path.join(process.env.PREFIX, "bin", "bash"));
    candidates.push(path.join(process.env.PREFIX, "bin", "sh"));
  }
  if (process.platform === "darwin") {
    candidates.push("/bin/zsh");
  }
  candidates.push("/bin/bash", "/bin/sh");

  for (const cand of candidates) {
    try {
      if (cand && fs.existsSync(cand)) return cand;
    } catch {}
  }
  return "sh";
}

function buildShellArgs(command) {
  if (process.platform === "win32") {
    return {
      bin: "powershell.exe",
      args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
    };
  }
  const bin = resolveUnixShell();
  const base = path.basename(bin);
  if (base === "bash" || base === "zsh") {
    return { bin, args: ["-lc", command] };
  }
  return { bin, args: ["-c", command] };
}

function killTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === "win32") {
      spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      process.kill(-child.pid, "SIGKILL");
    }
  } catch {
    try { child.kill("SIGKILL"); } catch {}
  }
}

export function runCommand(command, { cwd, timeoutMs = 30000 } = {}) {
  return new Promise((resolve) => {
    const { bin, args } = buildShellArgs(command);
    const child = spawn(bin, args, {
      cwd: cwd || process.cwd(),
      detached: process.platform !== "win32",
      windowsHide: true,
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
    }, timeoutMs);

    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });

    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ exitCode: -1, stdout, stderr: stderr + err.message, timedOut });
    });

    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code != null ? code : -1, stdout, stderr, timedOut });
    });
  });
}

export function startJob(command, { cwd, timeoutMs = 600000, onChunk, onDone } = {}) {
  const { bin, args } = buildShellArgs(command);
  const child = spawn(bin, args, {
    cwd: cwd || process.cwd(),
    detached: process.platform !== "win32",
    windowsHide: true,
  });

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    killTree(child);
  }, timeoutMs);

  child.stdout.on("data", (d) => { if (onChunk) onChunk("stdout", d.toString("utf8")); });
  child.stderr.on("data", (d) => { if (onChunk) onChunk("stderr", d.toString("utf8")); });

  child.on("error", (err) => {
    clearTimeout(timer);
    if (onChunk) onChunk("stderr", err.message + "\n");
    if (onDone) onDone(-1, timedOut);
  });

  child.on("close", (code) => {
    clearTimeout(timer);
    if (onDone) onDone(code != null ? code : -1, timedOut);
  });

  return child;
}

export function writeFileBase64(targetPath, contentBase64) {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const buf = Buffer.from(contentBase64, "base64");
  fs.writeFileSync(resolved, buf);
  return { ok: true, path: resolved, bytesWritten: buf.length };
}

export function readFileSafe(targetPath, maxBytes = 32768) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  const fd = fs.openSync(resolved, "r");
  try {
    const len = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, 0);
    return {
      ok: true,
      path: resolved,
      totalBytes: stat.size,
      truncated: stat.size > maxBytes,
      contentBase64: buf.toString("base64"),
      contentText: buf.toString("utf8"),
    };
  } finally {
    fs.closeSync(fd);
  }
}
