# ⚡ Fast CDP MCP — High-Speed Browser Automation Server (Windows + Docker PostgreSQL)

Blueprint arsitektur & panduan implementasi **Model Context Protocol (MCP) Server** untuk otomasi browser super cepat (< 1,5 detik per alur), tahan banting (*bug-free*), dan terintegrasi dengan **PostgreSQL (Docker)** di lingkungan **Windows**.

Dokumen ini menjadi *master specification* sebelum penulisan kode, menggabungkan pola **Hot-Socket CDP**, **Declarative JSON Opcode Streaming**, **Reactive In-DOM Telemetry**, serta opsi **Dual-Engine** (Chromium CDP untuk kecepatan maksimal & Camoufox Remote Server untuk *stealth*).

---

## 1. Ringkasan Tujuan & Target Performa

| Metrik | Otomasi Tradisional (E2E/Playwright biasa) | Target Fast CDP MCP |
|---|---|---|
| **Browser Attach / Startup** | 5 – 10 detik (*cold-start* setiap sesi) | **< 15 ms** (*Hot-Socket WebSocket attach*) |
| **Eksekusi 10–40 Langkah** | 15 – 35 detik (1 aksi = 1 *LLM round-trip*) | **< 1,2 – 2,0 detik** (1 *batch JSON opcode*) |
| **Strategi Menunggu (Wait)** | `sleep(3000)` statis & rawan *flaky* | **0 ms `sleep()`** (Reactive DOM / `wait_fn`) |
| **Audit Layout / DOM** | Banyak panggilan IPC per elemen | **< 1 ms** (1 *In-Engine JS Closure*) |
| **Efisiensi Token AI** | Full HTML DOM (boros konteks) | **Compact Element Refs** (`@e1`, `@e2`, ...) |

---

## 2. Lingkungan Terverifikasi (Host Windows)

Blueprint ini disesuaikan langsung dengan perangkat yang tersedia di mesin Windows target:
* **OS:** Windows 10 Pro (64-bit)
* **Runtime Utama:** Node.js `v24.14.0` (`npm 11.9.0`)
* **Runtime Sidecar (Stealth):** Python `3.12.7` (paket `camoufox` + binary sudah terpasang)
* **Database Container:** Docker `29.6.2` (PostgreSQL 16 Alpine di port `5432`)
* **Browser Terdeteksi:** Google Chrome, Microsoft Edge, Brave, dan Camoufox (`152.0.4-beta.31`)

---

## 3. Arsitektur Sistem (4 Pilar Utama)

```text
+-----------------------------------------------------------------------+
|                    AI Client / LLM Host (Gemini / CLI)                |
+-----------------------------------+-----------------------------------+
                                    | MCP (STDIO atau Streamable HTTP /mcp)
                                    v
+-----------------------------------------------------------------------+
|                     Fast CDP MCP Server (Node.js TS)                  |
|  +-----------------------+  +-------------------+  +---------------+  |
|  | Tool Router & Zod     |  | Declarative JSON  |  | Telemetry &   |  |
|  | Schema Validation     |->| Opcode Runner     |->| Playbook Repo |  |
|  | (cdp_batch, snapshot) |  | (--bail, in-mem)  |  | (pg Pool)     |  |
|  +-----------------------+  +---------+---------+  +-------+-------+  |
+---------------------------------------+--------------------+----------+
                                        |                    |
                  +---------------------+--------+           | TCP :5432
                  |                              |           v
                  v (Hot-Socket WS :9222)        v (WS :9333)+------------------+
+----------------------------------+  +--------------------+ | Docker Container |
| Chromium / Chrome Persistent     |  | Camoufox Persistent| | PostgreSQL 16    |
| (--remote-debugging-port=9222)   |  | Python WS Server   | | - sessions       |
| -> Kecepatan Maksimal (< 15ms)   |  | -> Anti-Detect     | | - cookies        |
+----------------------------------+  +--------------------+ | - playbooks      |
                                                             | - telemetry_logs |
                                                             +------------------+
```

### Pilar 1: Hot-Socket Connection (Nol *Cold-Start*)
* **Speed Mode (CDP Port `9222`):** Chrome/Edge dijalankan sekali sebagai *persistent daemon* dengan flag `--remote-debugging-port=9222` dan profil terisolasi (`--user-data-dir`). MCP membaca endpoint `127.0.0.1:9222/json/version` lalu *attach* lewat WebSocket (< 15 ms).
* **Stealth Mode (Camoufox Port `9333`):** Karena Camoufox berbasis Firefox (bukan CDP Chromium), mode *stealth* memakai *sidecar* `camoufox.server.launch_server(port=9333, ws_path="camoufox")` lalu disambungkan via Playwright `firefox.connect()`.
  * *Catatan Teknis Penting:* `launch_server()` di Camoufox tidak mendukung `persistent_context` secara langsung. Solusinya: simpan `storageState` / *cookies* di PostgreSQL dan suntikkan otomatis saat membuat `browser.newContext({ storageState })`.

### Pilar 2: Declarative JSON Opcode Streaming (`cdp_batch`)
Daripada AI memanggil 10 *tool* terpisah (yang memakan waktu 10–25 detik karena jeda *round-trip* LLM), MCP menyediakan satu *tool* utama `cdp_batch` yang menerima array JSON *opcode* dan mengeksekusinya dalam satu *tight loop* di memori dengan opsi `bail: true` (berhenti seketika jika satu langkah gagal):

```json
{
  "engine": "cdp",
  "bail": true,
  "timeout_ms": 10000,
  "opcodes": [
    { "op": "navigate", "url": "https://www.youtube.com" },
    { "op": "wait_fn", "script": "() => !!document.querySelector('input[name=\"search_query\"]')" },
    { "op": "find", "selector": "input[name=\"search_query\"]", "action": "fill", "value": "cybersecurity" },
    { "op": "find", "selector": "button#search-icon-legacy", "action": "click" },
    { "op": "wait_fn", "script": "() => document.querySelectorAll('ytd-video-renderer').length > 3" },
    { "op": "screenshot", "path": "./artifacts/screenshots/yt-result.png" }
  ]
}
```

**Daftar Opcode Standar:**
* `navigate` — Pindah URL dengan strategi `domcontentloaded` (lebih cepat dari `networkidle` yang sering macet di situs modern).
* `find` — Cari elemen (CSS selector atau `@eN` ref) lalu jalankan aksi (`click`, `fill`, `press`, `hover`, `text`).
* `wait_fn` — Eksekusi fungsi JS reaktif di dalam halaman (Reactive In-DOM Telemetry, misal cek `data-hydration-status="ready"`).
* `eval` — Jalankan *closure* JS langsung di dalam *engine* browser dengan argumen JSON terstruktur.
* `layout_audit` — 1 *closure* JS untuk mengecek 50+ elemen (*touch target* >= 44px, *clipping*, *viewport overflow*) dalam < 1 ms.
* `snapshot` — Hasilkan peta elemen interaktif ringkas (`@e1: button "Login"`, `@e2: input "Search"`) agar menghemat hingga ~90% token konteks AI.
* `screenshot` — Ambil bukti visual (*visual proof artifact*) dan catat *path*-nya ke PostgreSQL.

### Pilar 3: Reactive In-DOM Telemetry (Zero `sleep()` Hacks)
* Dilarang keras memakai `setTimeout` / `sleep()` statis di *opcode* maupun kode *runner*.
* Semua penantian wajib berbasis kondisi DOM nyata (`wait_fn` / `MutationObserver` / atribut `data-*`) dengan batas *timeout* tegas agar kegagalan langsung terdeteksi dalam hitungan detik, bukan menggantung.

### Pilar 4: PostgreSQL (Docker) sebagai Memori, Playbook, & Telemetry
Database PostgreSQL berjalan di Docker (`postgres:16-alpine`) dan diakses dari Windows via `localhost:5432` menggunakan *connection pool* (`pg.Pool`):

| Tabel | Fungsi Utama |
|---|---|
| `browser_sessions` | Menyimpan status sesi aktif, engine (`cdp`/`camoufox`), `ws_endpoint`, `target_url`, dan *heartbeat*. |
| `saved_cookies` | Menyimpan `storage_state` (JSONB) per domain/profil agar login persisten tanpa *re-login* (terutama untuk Camoufox). |
| `opcode_playbooks` | Menyimpan makro *array opcode* JSONB yang sudah teruji (misal `youtube_search`, `login_portal`) agar bisa dipanggil ulang dalam 1 perintah. |
| `execution_telemetry` | Mencatat durasi eksekusi (ms) tiap *batch* & *opcode*, status sukses/gagal, pesan error, serta *path* *screenshot* bukti visual. |

---

## 4. Tech Stack & Struktur Proyek

**Rekomendasi Stack:** **Node.js (TypeScript)** sebagai *core* MCP Server (memanfaatkan Node `v24` yang sudah terinstal, latensi WebSocket sangat rendah, dan SDK resmi `@modelcontextprotocol/sdk`), ditambah *sidecar* Python minimal untuk `camoufox.server`.

```text
FIXpraja/modules/fast_cdp/mcp_server/
├── README.md                     # Blueprint & dokumentasi utama ini
├── package.json                  # Dependencies: @modelcontextprotocol/sdk, playwright-core, pg, zod, pino
├── tsconfig.json                 # Konfigurasi TypeScript (ESM clean build)
├── .env.example                  # Konfigurasi PORT, PG_URL, CDP_URL, CAMOUFOX_WS
├── docker/
│   ├── docker-compose.yml        # PostgreSQL 16 Alpine + healthcheck + persistent volume
│   └── init.sql                  # Skema awal 4 tabel + index JSONB
├── scripts/
│   ├── start-chrome-cdp.ps1      # Launcher persistent Chrome :9222 (profil terisolasi)
│   └── start-camoufox-server.py  # Launcher persistent Camoufox WS :9333
├── src/
│   ├── index.ts                  # Entry point (flag --transport=stdio | http)
│   ├── mcp/
│   │   ├── server.ts             # Registrasi tool MCP + Zod schema + Streamable HTTP / STDIO
│   │   └── tools.ts              # Definisi tool: cdp_batch, browser_snapshot, run_playbook, session_status
│   ├── engines/
│   │   ├── pool.ts               # Hot-Socket Manager (auto-attach, healthcheck, reconnect backoff)
│   │   ├── cdp-engine.ts         # Adapter Chromium CDP (:9222)
│   │   └── camoufox-engine.ts    # Adapter Camoufox WS (:9333)
│   ├── opcodes/
│   │   ├── runner.ts             # In-memory synchronous loop + --bail + per-step timing
│   │   ├── snapshot.ts           # Compact DOM/AXTree ref generator (@e1, @e2)
│   │   └── layout-closure.ts     # In-engine JS closure untuk audit layout < 1ms
│   └── db/
│       ├── pool.ts               # PostgreSQL pool + graceful degradation (memory fallback)
│       └── repository.ts         # Query terparameterisasi (sessions, cookies, playbooks, telemetry)
└── artifacts/
    └── screenshots/              # Bukti visual hasil eksekusi
```

---

## 5. Daftar Anti-Bug & Production Guardrails (Wajib Dipatuhi)

Berdasarkan praktik terbaik MCP dan otomasi CDP modern, aturan berikut **wajib diterapkan** sejak baris kode pertama:

1. **Larangan Keras `console.log()` di Transport STDIO:**
   STDIO memakai `stdout` eksklusif untuk frame JSON-RPC MCP. Satu baris `console.log()` saja akan merusak protokol dan membuat klien MCP gagal terhubung. **Semua log wajib diarahkan ke `stderr`** (via `pino` ke `process.stderr` atau `console.error`).
2. **Gunakan Streamable HTTP (`/mcp`), Bukan Legacy SSE:**
   Protokol HTTP+SSE lama sudah *deprecated*. Untuk akses jarak jauh atau multi-klien, gunakan **Streamable HTTP** pada satu endpoint `/mcp` dengan manajemen `Mcp-Session-Id`.
3. **Anti-Zombie Browser & Graceful Shutdown di Windows:**
   * Selalu bungkus pemakaian tab/context sementara dalam `try { ... } finally { await page.close(); }` agar RAM tidak bocor.
   * Tangani sinyal `SIGINT` / `SIGTERM` untuk melepas koneksi WebSocket secara bersih (*clean close frame* kode `1000`) tanpa mematikan daemon browser jika mode *persistent* aktif.
   * Sebelum mengeksekusi *batch*, cek `readyState` WebSocket; jika putus, lakukan *auto-reconnect* dengan *exponential backoff* (maksimal 3 percobaan) agar tidak terjadi *rapid reconnect loop*.
4. **Profil Browser Terisolasi & Keamanan Kredensial:**
   * Selalu jalankan Chrome CDP dengan `--user-data-dir="FIXpraja/modules/fast_cdp/mcp_server/.chrome-profile"` (jangan pakai profil Chrome harian yang berisi akun pribadi/bank).
   * Jangan pernah menyimpan atau meneruskan *password* / *API key* mentah di argumen *tool* MCP—simpan rahasia di `.env` atau tabel `saved_cookies` terenkripsi.
5. **Graceful Degradation jika Docker PostgreSQL Mati:**
   Jika container PostgreSQL di Docker sedang belum menyala, server MCP **tidak boleh crash**. Modul `db/pool.ts` harus mendeteksi kegagalan koneksi dengan cepat (`connectionTimeoutMillis: 2000`), mencatat peringatan ke `stderr`, lalu otomatis berjalan dalam mode *in-memory fallback* sampai Docker dinyalakan.
6. **Gunakan `domcontentloaded` + `wait_fn`, Hindari `networkidle`:**
   Situs modern (seperti YouTube atau dashboard SPA) terus melakukan *polling*/analytics di latar belakang sehingga `networkidle` sering macet sampai *timeout*. Selalu pakai `domcontentloaded` diikuti *opcode* `wait_fn` yang menunggu elemen target muncul.

---

## 6. Roadmap Implementasi

* **Tahap 1 — Infrastruktur & Hot-Socket Daemon**
  * Buat `docker/docker-compose.yml` + `docker/init.sql` (PostgreSQL 16).
  * Buat `scripts/start-chrome-cdp.ps1` (port `9222`) & `scripts/start-camoufox-server.py` (port `9333`).
  * Verifikasi *attach* WebSocket < 15 ms di Windows.
* **Tahap 2 — Core Opcode Engine & Compact Snapshot**
  * Implementasi `src/opcodes/runner.ts` (`navigate`, `find`, `wait_fn`, `eval`, `layout_audit`, `snapshot`, `screenshot`) dengan mode `bail`.
  * Implementasi generator ref ringkas `@e1..@eN` dan *in-engine layout closure*.
* **Tahap 3 — MCP Server & Integrasi PostgreSQL**
  * Registrasi *tool* MCP (`cdp_batch`, `browser_snapshot`, `save_playbook`, `run_playbook`, `get_telemetry`) dengan validasi skema `zod`.
  * Dukung transport `stdio` dan `streamable-http`.
  * Hubungkan pencatatan otomatis ke PostgreSQL + *fallback* aman.
* **Tahap 4 — Pengujian & Benchmark (Untuk Laporan Tugas)**
  * Uji skema & *handshake* memakai **MCP Inspector**.
  * Benchmark perbandingan waktu eksekusi *Traditional Cold-Start* vs *Fast CDP Batch* (target < 1,5 detik) lalu ekspor hasil dari tabel `execution_telemetry` sebagai bukti laporan dosen.

---

## 7. Referensi Teknis Utama
* **Model Context Protocol (MCP) Specification** — STDIO & Streamable HTTP Transports.
* **Chrome DevTools Protocol (CDP) & Chrome DevTools MCP** — Low-level WebSocket debugging, performance tracing, dan isolasi sesi.
* **Agent-Browser Architecture** — Pola daemon persisten & compact element references (`@e1`) untuk efisiensi konteks LLM.
* **Camoufox Remote Server Documentation** — Menjalankan *stealth* Firefox sebagai *persistent Playwright WebSocket server*.
