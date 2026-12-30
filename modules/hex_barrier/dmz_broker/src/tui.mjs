import readline from "node:readline";

const A = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  brightCyan: "\x1b[96m",
  blue: "\x1b[34m",
  brightBlue: "\x1b[94m",
  green: "\x1b[32m",
  brightGreen: "\x1b[92m",
  yellow: "\x1b[33m",
  brightYellow: "\x1b[93m",
  red: "\x1b[31m",
  brightRed: "\x1b[91m",
  magenta: "\x1b[35m",
  brightMagenta: "\x1b[95m",
  white: "\x1b[97m",
  bgBlue: "\x1b[44m",
  bgCyan: "\x1b[46m",
  bgGreen: "\x1b[42m",
  bgRed: "\x1b[41m",
};

const RELAY_HOST = "p.society.my.id";
const TGZ_BASE_URL = ["https:", "", RELAY_HOST, "p"].join("/");
const SH_BASE_URL = ["https:", "", RELAY_HOST, "i"].join("/");

function c(color, text) {
  return `${color}${text}${A.reset}`;
}

function formatDuration(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h}j ${m}m ${r}d`;
  if (m > 0) return `${m}m ${r}d`;
  return `${r}d`;
}

function padRight(str, len) {
  const raw = String(str ?? "");
  return raw.length >= len ? raw.slice(0, len) : raw + " ".repeat(len - raw.length);
}

export function createBarrierTui({
  nodes,
  pairing,
  killswitch,
  config,
  startedAt,
  keyFingerprint = "",
  registryCountFn = () => 0,
  issuePinFn,
  issueDownloadPinFn,
  requestNodeFn,
  disconnectNodeFn,
  revokeNodeFn,
  shutdownFn,
}) {
  let slide = 1; // 1 = Overview, 2 = Pilih Target VPS, 3 = Alat Target VPS
  let selectedNodeId = null;
  let lastPinInfo = null; // { pin, expiresAt }
  let statusBanner = null; // { type: 'ok'|'warn'|'err'|'info', text }
  let commandOutput = null; // { title, stdout, stderr, exitCode, durationMs }
  let awaitingInput = null; // null | 'quick_cmd' | 'confirm_destruct' | 'confirm_revoke'
  let inAltScreen = false;
  const eventFeed = [];

  function enterAltScreen() {
    if (process.stdout.isTTY && !inAltScreen) {
      process.stdout.write("\x1b[?1049h\x1b[H");
      inAltScreen = true;
    }
  }

  function cleanup() {
    if (process.stdout.isTTY && inAltScreen) {
      process.stdout.write("\x1b[?25h\x1b[?1049l");
      inAltScreen = false;
    }
  }

  function pushEvent(level, text) {
    const ts = new Date().toTimeString().slice(0, 8);
    eventFeed.unshift({ ts, level, text });
    if (eventFeed.length > 5) eventFeed.length = 5;
  }

  function ensurePin(ttlMs = 300000) {
    const pin = issuePinFn(ttlMs);
    lastPinInfo = { pin, expiresAt: Date.now() + ttlMs };
    pushEvent("info", `PIN 6-digit aktif: ${pin} (wajib PIN di URL, maks 3x salah)`);
    return lastPinInfo;
  }

  function getActivePin() {
    const st = pairing.status();
    if (!st.active || !lastPinInfo || Date.now() >= lastPinInfo.expiresAt) {
      return null;
    }
    const remSec = Math.max(1, Math.ceil((lastPinInfo.expiresAt - Date.now()) / 1000));
    const remTries = Math.max(0, (st.maxAttempts || 3) - (st.failedAttempts || 0));
    return { pin: lastPinInfo.pin, remSec, remTries };
  }

  function getNodeList() {
    return [...nodes.entries()].map(([id, n]) => ({
      id,
      profile: n.profile || {},
      connectedAt: n.connectedAt,
      lastSeen: n.lastSeen,
    }));
  }

  function buildHeader() {
    const lines = [];
    const hsOk = killswitch.online;
    const nodeCount = nodes.size;
    const regCount = registryCountFn();
    const uptime = formatDuration((Date.now() - startedAt) / 1000);

    lines.push(
      c(A.brightCyan + A.bold, "╔══════════════════════════════════════════════════════════════════════════════╗")
    );
    lines.push(
      c(A.brightCyan + A.bold, "║") +
        c(A.bold + A.white, "  ⚡ HEX-BARRIER COMMAND CENTER ") +
        c(A.dim, "│ ") +
        (hsOk
          ? c(A.bold + A.brightGreen, "● HEXSTRIKE ONLINE")
          : c(A.bold + A.brightRed, "● HEXSTRIKE OFFLINE (FAIL-CLOSED)")) +
        c(A.dim, " │ ") +
        c(A.brightYellow, `Online: ${nodeCount}/${regCount}`) +
        c(A.dim, " │ ") +
        c(A.cyan, `Up: ${uptime}`)
    );
    lines.push(
      c(A.brightCyan + A.bold, "║ ") +
        c(A.brightGreen, "🛡 Per-Node SHA-256 + Node Binding") +
        c(A.dim, " │ ") +
        c(A.brightMagenta, `Ed25519 E2E Sign: ${keyFingerprint || "active"}`)
    );

    const tab1 =
      slide === 1
        ? c(A.bold + A.bgCyan + "\x1b[30m", " [1] DAFTAR VPS & PIN ")
        : c(A.dim, " [1] Daftar VPS & PIN ");
    const tab2 =
      slide === 2
        ? c(A.bold + A.bgCyan + "\x1b[30m", " [2] PILIH TARGET VPS ")
        : c(A.dim, " [2] Pilih Target VPS ");
    const tab3Label = selectedNodeId ? ` [3] ALAT: ${selectedNodeId} ` : " [3] ALAT VPS ";
    const tab3 =
      slide === 3
        ? c(A.bold + A.bgGreen + "\x1b[30m", tab3Label)
        : c(A.dim, tab3Label);

    lines.push(
      c(A.brightCyan + A.bold, "╠══════════════════════════════════════════════════════════════════════════════╣")
    );
    lines.push(c(A.brightCyan + A.bold, "║ ") + `${tab1}   ${tab2}   ${tab3}`);
    lines.push(
      c(A.brightCyan + A.bold, "╚══════════════════════════════════════════════════════════════════════════════╝")
    );

    if (statusBanner) {
      const badge =
        statusBanner.type === "ok"
          ? c(A.bold + A.brightGreen, "✔ SUKSES: ")
          : statusBanner.type === "err"
          ? c(A.bold + A.brightRed, "✖ GAGAL: ")
          : statusBanner.type === "warn"
          ? c(A.bold + A.brightYellow, "▲ PERINGATAN: ")
          : c(A.bold + A.brightCyan, "ℹ INFO: ");
      lines.push(`  ${badge}${c(A.white, statusBanner.text)}`);
      lines.push("");
    }
    return lines;
  }

  function buildSlide1() {
    const lines = [];
    const list = getNodeList();
    const activePin = getActivePin();

    lines.push(c(A.bold + A.brightYellow, "  ┌─ PAIRING CEPAT (WAJIB PIN DI URL - /p.tgz & /i PUBLIK 404) ───────────────────────┐"));
    if (activePin) {
      lines.push(
        c(A.brightYellow, "  │ ") +
          c(A.white, "PIN 6-Digit Aktif : ") +
          c(A.bold + A.brightGreen, ` ${activePin.pin} `) +
          c(A.dim, ` (${activePin.remSec}d │ sisa percobaan: ${activePin.remTries}x │ PIN-LOCKED)`)
      );
    } else {
      lines.push(
        c(A.brightYellow, "  │ ") +
          c(A.dim, "PIN 6-Digit       : ") +
          c(A.yellow, "TERKUNCI (404) ") +
          c(A.dim, "— tekan ") +
          c(A.bold + A.brightCyan, "[P]") +
          c(A.dim, " untuk membuka gerbang")
      );
    }
    lines.push(
      c(A.brightYellow, "  │ ") +
        c(A.white, "VPS / Mac / RPi   : ") +
        c(A.bold + A.brightCyan, `npx -y ${TGZ_BASE_URL}/${activePin ? activePin.pin : "<PIN>"}.tgz`)
    );
    lines.push(
      c(A.brightYellow, "  │ ") +
        c(A.white, "Termux / npm 12+  : ") +
        c(A.bold + A.brightMagenta, `curl -fsSL ${SH_BASE_URL}/${activePin ? activePin.pin : "<PIN>"} | sh`)
    );
    lines.push(c(A.bold + A.brightYellow, "  └────────────────────────────────────────────────────────────────────────────┘"));
    lines.push("");

    lines.push(c(A.bold + A.brightCyan, `  ▸ SLIDE 1 — DAFTAR PERANGKAT TERHUBUNG (${list.length} ONLINE)`));
    lines.push(
      c(A.dim, "  ──────────────────────────────────────────────────────────────────────────────")
    );

    if (list.length === 0) {
      lines.push(c(A.yellow, "    Belum ada VPS / perangkat yang terhubung saat ini."));
      lines.push(c(A.dim, "    Jalankan command di atas lalu masukkan PIN 6-digit."));
      lines.push("");
    } else {
      lines.push(
        "  " +
          c(A.bold + A.cyan, padRight("NO", 4)) +
          c(A.bold + A.cyan, padRight("NODE / HOSTNAME", 22)) +
          c(A.bold + A.cyan, padRight("OS / ARCH", 16)) +
          c(A.bold + A.cyan, padRight("CPU / RAM", 18)) +
          c(A.bold + A.cyan, "STATUS")
      );
      list.forEach((n, idx) => {
        const p = n.profile;
        const osStr = `${p.platform || "?"}/${p.arch || "?"}`;
        const specStr = `${p.cpus || "?"}C / ${p.totalMemGB || "?"}GB`;
        const isSelected = n.id === selectedNodeId;
        const marker = isSelected ? c(A.brightMagenta, " ★") : "";
        lines.push(
          "  " +
            c(A.brightYellow, padRight(`${idx + 1}.`, 4)) +
            c(A.bold + A.white, padRight(n.id, 22)) +
            c(A.cyan, padRight(osStr, 16)) +
            c(A.dim, padRight(specStr, 18)) +
            c(A.brightGreen, "● ONLINE") +
            marker
        );
      });
      lines.push("");
    }

    if (eventFeed.length > 0) {
      lines.push(c(A.bold + A.dim, "  ▸ AKTIVITAS TERBARU"));
      for (const ev of eventFeed) {
        const col =
          ev.level === "plus"
            ? A.brightGreen
            : ev.level === "minus"
            ? A.brightRed
            : ev.level === "burn"
            ? A.bold + A.brightRed
            : A.cyan;
        lines.push(`    ${c(A.dim, `[${ev.ts}]`)} ${c(col, ev.text)}`);
      }
      lines.push("");
    }

    lines.push(
      c(A.bold + A.white, "  Navigasi: ") +
        c(A.bold + A.brightCyan, "[2]") +
        " Pilih Target   " +
        c(A.bold + A.brightYellow, "[P]") +
        " PIN Baru   " +
        c(A.bold + A.brightGreen, "[R]") +
        " Refresh   " +
        c(A.bold + A.brightRed, "[Q]") +
        " Matikan"
    );
    return lines;
  }

  function buildSlide2() {
    const lines = [];
    const list = getNodeList();
    lines.push(c(A.bold + A.brightCyan, "  ▸ SLIDE 2 — PILIH FOKUS TARGET PERANGKAT"));
    lines.push(
      c(A.dim, "  ──────────────────────────────────────────────────────────────────────────────")
    );

    if (list.length === 0) {
      lines.push("");
      lines.push(c(A.yellow, "    Tidak ada perangkat online untuk dipilih."));
      lines.push(c(A.dim, "    Hubungkan perangkat dulu menggunakan PIN 6-digit."));
      lines.push("");
    } else {
      lines.push(c(A.white, "  Ketik nomor urut target untuk membuka panel kontrolnya:"));
      lines.push("");
      list.forEach((n, idx) => {
        const p = n.profile;
        const connAge = formatDuration((Date.now() - Date.parse(n.connectedAt)) / 1000);
        lines.push(
          `    ${c(A.bold + A.bgBlue + A.white, ` [${idx + 1}] `)} ` +
            c(A.bold + A.brightGreen, n.id) +
            c(A.dim, `  (${p.platform || "?"} ${p.release || ""}, ${p.user || "user"}, ${p.cpus || "?"} vCPU, ${p.totalMemGB || "?"} GB RAM, aktif ${connAge})`)
        );
      });
      lines.push("");
    }

    lines.push(
      c(A.bold + A.white, "  Navigasi: ") +
        (list.length > 0 ? c(A.bold + A.brightGreen, `[1-${list.length}]`) + " Pilih Target   " : "") +
        c(A.bold + A.brightCyan, "[0]") +
        " Home   " +
        c(A.bold + A.brightYellow, "[P]") +
        " PIN Baru   " +
        c(A.bold + A.brightRed, "[Q]") +
        " Matikan"
    );
    return lines;
  }

  function buildSlide3() {
    const lines = [];
    const entry = selectedNodeId ? nodes.get(selectedNodeId) : null;
    if (!entry) {
      lines.push("");
      lines.push(c(A.brightRed, `  ⚠ Target "${selectedNodeId || "-"}" sudah offline atau terputus.`));
      lines.push("");
      lines.push(
        c(A.bold + A.white, "  Navigasi: ") +
          c(A.bold + A.brightCyan, "[B]") +
          " Pilih Target Lain   " +
          c(A.bold + A.brightCyan, "[H]") +
          " Home"
      );
      return lines;
    }

    const p = entry.profile || {};
    const connAge = formatDuration((Date.now() - Date.parse(entry.connectedAt)) / 1000);

    lines.push(
      c(A.bold + A.brightGreen, `  ▸ SLIDE 3 — PANEL ALAT KONTROL: `) +
        c(A.bold + A.bgGreen + "\x1b[30m", ` ${selectedNodeId} `)
    );
    lines.push(
      c(
        A.dim,
        `    OS: ${p.platform || "?"} (${p.arch || "?"}) │ User: ${p.user || "?"} │ Node: ${p.nodeVersion || "?"} │ RAM Bebas: ${p.freeMemGB || "?"}/${p.totalMemGB || "?"} GB │ Aktif: ${connAge}`
      )
    );
    lines.push(
      c(A.dim, "  ──────────────────────────────────────────────────────────────────────────────")
    );

    lines.push(
      `    ${c(A.bold + A.brightCyan, "[1]")} ${c(A.bold + A.white, "Update Agent Otomatis")}        ` +
        c(A.dim, "→ Tarik build terbaru (aman npm 12+) & restart tanpa PIN")
    );
    lines.push(
      `    ${c(A.bold + A.brightRed, "[2]")} ${c(A.bold + A.brightRed, "Putus & Hapus Total (Purge)")}  ` +
        c(A.dim, "→ Cabut token SHA-256 + hapus sesi & cache npx di target")
    );
    lines.push(
      `    ${c(A.bold + A.brightYellow, "[3]")} ${c(A.bold + A.white, "Putus Koneksi Sementara")}     ` +
        c(A.dim, "→ Tutup WebSocket saja (token & sesi target tetap ada)")
    );
    lines.push(
      `    ${c(A.bold + A.brightGreen, "[4]")} ${c(A.bold + A.white, "Cek Resource & PID Agent")}     ` +
        c(A.dim, "→ Lihat CPU, RAM, Disk, & status proses di target")
    );
    lines.push(
      `    ${c(A.bold + A.brightMagenta, "[5]")} ${c(A.bold + A.white, "Jalankan Command Cepat")}       ` +
        c(A.dim, "→ Eksekusi 1 perintah shell langsung ke target ini")
    );
    lines.push(
      `    ${c(A.bold + A.brightRed, "[6]")} ${c(A.bold + A.yellow, "Cabut Token Node (Revoke)")}    ` +
        c(A.dim, "→ Hanguskan token node ini saja (node lain tetap aman)")
    );
    lines.push("");

    if (commandOutput) {
      lines.push(
        c(A.bold + A.cyan, `  ┌─ OUTPUT: ${commandOutput.title} (exit=${commandOutput.exitCode}, ${commandOutput.durationMs}ms) ─────────────`)
      );
      const outLines = (commandOutput.stdout || "(no stdout)").trim().split(/\r?\n/).slice(0, 10);
      for (const l of outLines) {
        lines.push(c(A.cyan, "  │ ") + c(A.white, l));
      }
      if (commandOutput.stderr && commandOutput.stderr.trim()) {
        const errLines = commandOutput.stderr.trim().split(/\r?\n/).slice(0, 5);
        for (const l of errLines) {
          lines.push(c(A.cyan, "  │ ") + c(A.brightRed, l));
        }
      }
      lines.push(c(A.bold + A.cyan, "  └────────────────────────────────────────────────────────────────────────────"));
      lines.push("");
    }

    lines.push(
      c(A.bold + A.white, "  Navigasi: ") +
        c(A.bold + A.brightGreen, "[1-6]") +
        " Pilih Alat   " +
        c(A.bold + A.brightCyan, "[B]") +
        " Ganti Target   " +
        c(A.bold + A.brightCyan, "[H]") +
        " Home   " +
        c(A.bold + A.brightYellow, "[P]") +
        " PIN Baru   " +
        c(A.bold + A.brightRed, "[Q]") +
        " Matikan"
    );
    return lines;
  }

  function render() {
    if (!process.stdout.isTTY) return;
    enterAltScreen();
    const lines = [
      ...buildHeader(),
      ...(slide === 1 ? buildSlide1() : slide === 2 ? buildSlide2() : buildSlide3()),
    ];

    let promptStr = c(A.bold + A.brightCyan, "\n  Pilihan > ");
    if (awaitingInput === "quick_cmd") {
      promptStr = c(A.bold + A.brightMagenta, `\n  ${selectedNodeId} $ `);
    } else if (awaitingInput === "confirm_destruct") {
      promptStr = c(
        A.bold + A.brightRed,
        `\n  ⚠ Yakin hapus TOTAL agent, cache npx & cabut token "${selectedNodeId}"? Ketik YA: `
      );
    } else if (awaitingInput === "confirm_revoke") {
      promptStr = c(
        A.bold + A.brightYellow,
        `\n  ⚠ Cabut token SHA-256 milik "${selectedNodeId}" (harus pair ulang)? Ketik YA: `
      );
    }

    // Atomic redraw inside alternate screen buffer (no scrollback stack)
    process.stdout.write("\x1b[H\x1b[J" + lines.join("\n") + "\n" + promptStr);
  }

  async function runTool(choice) {
    const target = selectedNodeId;
    if (!target || !nodes.has(target)) {
      statusBanner = { type: "err", text: "Target tidak terhubung." };
      render();
      return;
    }

    if (choice === "1") {
      statusBanner = { type: "info", text: `Menyiapkan one-time update URL & mengirim self-update ke "${target}"...` };
      render();
      try {
        const dl = issueDownloadPinFn ? issueDownloadPinFn(60000) : null;
        const updateUrl = dl
          ? ["https:", "", RELAY_HOST, "p", `${dl.pin}.tgz`].join("/")
          : `${TGZ_BASE_URL}.tgz`;
        const res = await requestNodeFn(target, "self_update", { url: updateUrl }, 20000);
        pushEvent("plus", `Self-update dikirim ke ${target} (new PID: ${res.spawnedPid || "?"})`);
        statusBanner = {
          type: "ok",
          text: `Update dipicu pada "${target}" (PID baru: ${res.spawnedPid || "auto"}). Agent akan tersambung ulang dalam beberapa detik.`,
        };
      } catch (err) {
        statusBanner = { type: "err", text: `Gagal update "${target}": ${err.message}` };
      }
      render();
      return;
    }

    if (choice === "2") {
      awaitingInput = "confirm_destruct";
      render();
      return;
    }

    if (choice === "3") {
      disconnectNodeFn(target, "Disconnected by host operator");
      pushEvent("minus", `Koneksi "${target}" diputus sementara oleh operator`);
      statusBanner = {
        type: "warn",
        text: `Koneksi "${target}" diputus sementara. (Mode standby akan mencoba reconnect otomatis.)`,
      };
      render();
      return;
    }

    if (choice === "4") {
      statusBanner = { type: "info", text: `Mengambil data resource & proses dari "${target}"...` };
      render();
      const isWin = (nodes.get(target)?.profile?.platform || "") === "win32";
      const checkCmd = isWin
        ? 'powershell -NoProfile -Command "Get-ComputerInfo | Select-Object CsName,OsName,CsNumberOfLogicalProcessors; Get-Process node -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,WS"'
        : 'uname -sr && (uptime -p 2>/dev/null || uptime) && (free -h 2>/dev/null | awk \'/^Mem:/ {print "RAM: "$3" / "$2}\' || true) && df -h . | awk \'NR==2 {print "Disk: "$3" / "$2" ("$5")"}\' && echo "Agent PID: $(cat ~/.protmanigments.pid 2>/dev/null || echo none)"';
      try {
        const t0 = Date.now();
        const res = await requestNodeFn(target, "exec", { command: checkCmd, timeoutMs: 15000 }, 20000);
        commandOutput = {
          title: `Resource ${target}`,
          stdout: res.stdout || "",
          stderr: res.stderr || "",
          exitCode: res.exitCode ?? 0,
          durationMs: Date.now() - t0,
        };
        statusBanner = { type: "ok", text: `Data resource "${target}" berhasil diambil.` };
      } catch (err) {
        statusBanner = { type: "err", text: `Gagal cek resource: ${err.message}` };
      }
      render();
      return;
    }

    if (choice === "5") {
      awaitingInput = "quick_cmd";
      render();
      return;
    }

    if (choice === "6") {
      awaitingInput = "confirm_revoke";
      render();
    }
  }

  function start() {
    if (!process.stdout.isTTY || !process.stdin.isTTY) return;

    enterAltScreen();
    if (process.env.BARRIER_AUTO_PIN === "1") {
      ensurePin(300000);
    }

    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: "" });

    rl.on("line", async (line) => {
      const raw = String(line || "").trim();
      const low = raw.toLowerCase();

      if (awaitingInput === "confirm_destruct") {
        awaitingInput = null;
        const target = selectedNodeId;
        if (low === "ya" || low === "yes" || low === "y") {
          statusBanner = { type: "warn", text: `Mengirim perintah SELF-DESTRUCT ke "${target}"...` };
          render();
          try {
            const res = await requestNodeFn(target, "self_destruct", {}, 15000);
            if (revokeNodeFn) revokeNodeFn(target, "Self-destruct completed");
            else disconnectNodeFn(target, "Self-destruct completed");
            const count = Array.isArray(res.removed) ? res.removed.length : 0;
            pushEvent("minus", `SELF-DESTRUCT "${target}" + token dicabut (${count} item dibersihkan)`);
            statusBanner = {
              type: "ok",
              text: `"${target}" diputus permanen, token SHA-256 dicabut, & ${count} file/folder cache npx dihapus.`,
            };
            selectedNodeId = null;
            slide = 1;
          } catch (err) {
            statusBanner = { type: "err", text: `Gagal self-destruct "${target}": ${err.message}` };
          }
        } else {
          statusBanner = { type: "info", text: "Penghapusan total dibatalkan." };
        }
        render();
        return;
      }

      if (awaitingInput === "confirm_revoke") {
        awaitingInput = null;
        const target = selectedNodeId;
        if (low === "ya" || low === "yes" || low === "y") {
          if (revokeNodeFn) revokeNodeFn(target, "Token revoked by operator");
          else disconnectNodeFn(target, "Token revoked by operator");
          pushEvent("burn", `Token SHA-256 "${target}" dicabut permanen`);
          statusBanner = {
            type: "ok",
            text: `Token "${target}" sudah hangus (403 jika coba reconnect). Node lain tidak terpengaruh.`,
          };
          selectedNodeId = null;
          slide = 1;
        } else {
          statusBanner = { type: "info", text: "Pencabutan token dibatalkan." };
        }
        render();
        return;
      }

      if (awaitingInput === "quick_cmd") {
        awaitingInput = null;
        const target = selectedNodeId;
        if (!raw) {
          statusBanner = { type: "info", text: "Command kosong dibatalkan." };
          render();
          return;
        }
        statusBanner = { type: "info", text: `Menjalankan perintah di "${target}"...` };
        render();
        try {
          const t0 = Date.now();
          const res = await requestNodeFn(target, "exec", { command: raw, timeoutMs: 30000 }, 35000);
          commandOutput = {
            title: raw.slice(0, 42),
            stdout: res.stdout || "",
            stderr: res.stderr || "",
            exitCode: res.exitCode ?? 0,
            durationMs: Date.now() - t0,
          };
          statusBanner = { type: "ok", text: `Command selesai (exit=${res.exitCode ?? 0}).` };
        } catch (err) {
          statusBanner = { type: "err", text: `Gagal eksekusi: ${err.message}` };
        }
        render();
        return;
      }

      if (low === "q" || low === "exit" || low === "quit") {
        rl.close();
        cleanup();
        shutdownFn("CONSOLE_EXIT");
        return;
      }
      if (low === "p" || low === "pin") {
        const info = ensurePin(300000);
        statusBanner = {
          type: "ok",
          text: `PIN Pairing baru: ${info.pin} (berlaku 5 menit, wajib di URL /p/${info.pin}.tgz atau /i/${info.pin}, maks 3x salah).`,
        };
        render();
        return;
      }
      if (low === "r" || low === "refresh") {
        statusBanner = null;
        render();
        return;
      }
      if (low === "h" || low === "home") {
        slide = 1;
        statusBanner = null;
        render();
        return;
      }

      if (slide === 1) {
        if (low === "2" || low === "s" || low === "select") {
          slide = 2;
          statusBanner = null;
        } else if (low === "3" && selectedNodeId && nodes.has(selectedNodeId)) {
          slide = 3;
          statusBanner = null;
        } else if (raw !== "") {
          statusBanner = { type: "warn", text: `Perintah "${raw}" tidak dikenal di Slide 1.` };
        }
        render();
        return;
      }

      if (slide === 2) {
        if (low === "0" || low === "b" || low === "back") {
          slide = 1;
          statusBanner = null;
          render();
          return;
        }
        const list = getNodeList();
        const num = Number(raw);
        if (Number.isInteger(num) && num >= 1 && num <= list.length) {
          selectedNodeId = list[num - 1].id;
          commandOutput = null;
          statusBanner = { type: "ok", text: `Fokus terkunci ke "${selectedNodeId}".` };
          slide = 3;
        } else if (raw !== "") {
          statusBanner = {
            type: "warn",
            text: list.length > 0 ? `Pilih nomor 1 sampai ${list.length}, atau 0 untuk kembali.` : "Belum ada perangkat online.",
          };
        }
        render();
        return;
      }

      if (slide === 3) {
        if (low === "b" || low === "back") {
          slide = 2;
          statusBanner = null;
          render();
          return;
        }
        if (["1", "2", "3", "4", "5", "6"].includes(low)) {
          await runTool(low);
          return;
        }
        if (raw !== "") {
          statusBanner = { type: "warn", text: "Pilih alat 1-6, B (Ganti Target), atau H (Home)." };
          render();
        }
      }
    });

    render();
  }

  return {
    start,
    render,
    cleanup,
    onNodeRegistered(nodeId, profile) {
      pushEvent("plus", `Terhubung: ${nodeId} (${profile?.platform || "?"}/${profile?.arch || "?"})`);
      if (!selectedNodeId) selectedNodeId = nodeId;
      if (!awaitingInput) render();
    },
    onNodeDisconnected(nodeId) {
      pushEvent("minus", `Terputus: ${nodeId}`);
      if (!awaitingInput) render();
    },
    onKillswitchChange(isOnline) {
      pushEvent(isOnline ? "plus" : "minus", isOnline ? "HexStrike KillSwitch ONLINE" : "HexStrike OFFLINE (Fail-Closed)");
      if (!awaitingInput) render();
    },
    onPinBurned({ source, ip }) {
      lastPinInfo = null;
      pushEvent("burn", `PIN HANGUS! 3x salah tebak via ${source} (${ip})`);
      statusBanner = {
        type: "err",
        text: `PIN 6-digit otomatis HANGUS setelah 3x percobaan gagal (${source} dari ${ip}). Tekan [P] untuk buat PIN baru.`,
      };
      if (!awaitingInput) render();
    },
  };
}
