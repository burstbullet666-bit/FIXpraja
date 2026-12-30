-- Skema awal Fast CDP MCP (PostgreSQL 16)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Status sesi browser (CDP / Camoufox)
CREATE TABLE IF NOT EXISTS browser_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_key VARCHAR(100) UNIQUE NOT NULL,
    engine VARCHAR(20) NOT NULL CHECK (engine IN ('cdp', 'camoufox')),
    ws_endpoint TEXT NOT NULL,
    target_url TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Penyimpanan cookies & storageState (JSONB) untuk login persisten
CREATE TABLE IF NOT EXISTS saved_cookies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    profile_name VARCHAR(100) NOT NULL,
    domain VARCHAR(255) NOT NULL,
    storage_state JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (profile_name, domain)
);

CREATE INDEX IF NOT EXISTS idx_saved_cookies_domain ON saved_cookies (domain);

-- 3. Playbook / Makro array opcode JSONB yang reusable
CREATE TABLE IF NOT EXISTS opcode_playbooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(120) UNIQUE NOT NULL,
    description TEXT,
    engine VARCHAR(20) NOT NULL DEFAULT 'cdp' CHECK (engine IN ('cdp', 'camoufox')),
    opcodes JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_opcode_playbooks_gin ON opcode_playbooks USING GIN (opcodes);

-- 4. Log telemetri & bukti visual (untuk debugging dan benchmark laporan)
CREATE TABLE IF NOT EXISTS execution_telemetry (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    batch_id VARCHAR(80) NOT NULL,
    engine VARCHAR(20) NOT NULL,
    playbook_name VARCHAR(120),
    total_steps INT NOT NULL,
    completed_steps INT NOT NULL,
    attach_ms NUMERIC(10, 2),
    total_duration_ms NUMERIC(10, 2) NOT NULL,
    success BOOLEAN NOT NULL,
    error_message TEXT,
    step_timings JSONB NOT NULL DEFAULT '[]'::jsonb,
    screenshot_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_telemetry_executed_at ON execution_telemetry (executed_at DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_engine ON execution_telemetry (engine);

-- Seed 1 contoh playbook siap pakai (YouTube Search)
INSERT INTO opcode_playbooks (name, description, engine, opcodes)
VALUES (
    'youtube_quick_search',
    'Buka YouTube dan cari topik tertentu tanpa sleep() statis',
    'cdp',
    '[
      {"op": "navigate", "url": "https://www.youtube.com"},
      {"op": "wait_fn", "script": "() => !!document.querySelector(\"input[name=search_query]\")"},
      {"op": "find", "selector": "input[name=search_query]", "action": "fill", "value": "cybersecurity"},
      {"op": "find", "selector": "input[name=search_query]", "action": "press", "value": "Enter"},
      {"op": "wait_fn", "script": "() => document.querySelectorAll(\"ytd-video-renderer\").length > 2"},
      {"op": "screenshot", "path": "./artifacts/screenshots/youtube_search.png"}
    ]'::jsonb
)
ON CONFLICT (name) DO NOTHING;
