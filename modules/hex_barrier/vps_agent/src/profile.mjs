import os from "os";
import fs from "fs";

export function collectProfile() {
  const isWin = process.platform === "win32";
  const shell = isWin
    ? "powershell"
    : process.env.SHELL || (fs.existsSync("/bin/bash") ? "/bin/bash" : "/bin/sh");
  let isAdmin = false;
  if (!isWin && typeof process.getuid === "function") {
    isAdmin = process.getuid() === 0;
  }

  let user = "unknown";
  try {
    user = os.userInfo().username;
  } catch {}

  return {
    hostname: os.hostname(),
    platform: process.platform,
    release: os.release(),
    arch: os.arch(),
    shell,
    user,
    isAdmin,
    cpus: os.cpus().length,
    totalMemGB: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    freeMemGB: Number((os.freemem() / 1024 ** 3).toFixed(2)),
    nodeVersion: process.version,
  };
}
