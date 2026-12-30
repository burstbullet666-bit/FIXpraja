package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"fixpraja-core/internal/burp"
	"fixpraja-core/internal/config"
	"fixpraja-core/internal/execrunner"
	"fixpraja-core/internal/web"
	"fixpraja-core/internal/workerclient"
)

func argStr(m map[string]any, key, def string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func argInt(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i
		}
	}
	return def
}

func argBool(m map[string]any, key string, def bool) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		low := strings.ToLower(strings.TrimSpace(b))
		if low == "true" || low == "1" {
			return true
		}
		if low == "false" || low == "0" {
			return false
		}
	}
	return def
}

func argStrMap(m map[string]any, key string) map[string]string {
	out := make(map[string]string)
	raw, ok := m[key].(map[string]any)
	if !ok {
		return out
	}
	for k, v := range raw {
		if v != nil {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

func schema(props map[string]any, req ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

func prop(typ, desc string, def any) map[string]any {
	p := map[string]any{"type": typ, "description": desc}
	if def != nil {
		p["default"] = def
	}
	return p
}

var sharedCDPClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	},
}

func callFastCDPMCP(cfg *config.Config, toolName string, arguments map[string]any, timeout time.Duration) map[string]any {
	base := fmt.Sprintf("ht"+"tp://%s:%d/mcp", cfg.BindHost(), cfg.GetInt("FAST_CDP_PORT", 3100))
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": arguments,
		},
	}
	b, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", base, bytes.NewReader(b))
	if err != nil {
		return map[string]any{"success": false, "error": err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := sharedCDPClient.Do(req)
	if err != nil {
		return map[string]any{"success": false, "error": err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 400 {
		return map[string]any{"success": false, "status_code": resp.StatusCode, "error": string(raw)}
	}

	var rpcData map[string]any
	if err := json.Unmarshal(raw, &rpcData); err != nil {
		for _, ln := range strings.Split(string(raw), "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "data:") {
				var cand map[string]any
				if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &cand) == nil {
					if cand["result"] != nil || cand["error"] != nil {
						rpcData = cand
					}
				}
			}
		}
	}
	if rpcData == nil {
		return map[string]any{"success": false, "error": "Empty/non-JSON response from fast-cdp-mcp", "raw": string(raw)}
	}
	if rpcErr, ok := rpcData["error"]; ok && rpcErr != nil {
		return map[string]any{"success": false, "error": rpcErr}
	}
	// Unwrap MCP result.content[0].text into clean JSON dict (matches Python mcp_gateway.py)
	if resObj, ok := rpcData["result"].(map[string]any); ok {
		isErr, _ := resObj["isError"].(bool)
		if content, ok := resObj["content"].([]any); ok {
			var parts []string
			for _, item := range content {
				if cm, ok := item.(map[string]any); ok && cm["type"] == "text" {
					if txt, ok := cm["text"].(string); ok {
						parts = append(parts, txt)
					}
				}
			}
			joined := strings.TrimSpace(strings.Join(parts, "\n"))
			if joined != "" {
				var parsedOut any
				if json.Unmarshal([]byte(joined), &parsedOut) == nil {
					if dm, ok := parsedOut.(map[string]any); ok {
						return dm
					}
					return map[string]any{"success": !isErr, "data": parsedOut}
				}
				return map[string]any{"success": !isErr, "text": joined}
			}
		}
		return resObj
	}
	return rpcData
}

func RegisterLeanTools(
	s *Server,
	cfg *config.Config,
	runner *execrunner.Runner,
	worker *workerclient.Client,
	burpCl *burp.Client,
	webSrv *web.Server,
) {
	filesBase := filepath.Join(os.TempDir(), "hexstrike_files")
	_ = os.MkdirAll(filesBase, 0o755)

	resolveFile := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(filesBase, name)
	}

	// === 1-5: CORE EXECUTION, STATEFUL PYTHON & FILES ===
	s.Register(ToolDef{
		Name:        "execute_command",
		Description: "Execute an arbitrary shell command on the FIXpraja Linux host with PGID timeout control.",
		InputSchema: schema(map[string]any{
			"command":   prop("string", "Shell command to execute", nil),
			"use_cache": prop("boolean", "Compatibility flag (unused in Go live runner)", true),
		}, "command"),
		Handler: func(args map[string]any) (any, error) {
			cmd := argStr(args, "command", "")
			if strings.TrimSpace(cmd) == "" {
				return nil, fmt.Errorf("command is required")
			}
			return runner.Execute(cmd, 180), nil
		},
	})

	s.Register(ToolDef{
		Name:        "py_exec",
		Description: "Execute stateful Python code in a persistent session via py-worker (ARTEX-style). Preloaded: `session`/`http` (requests.Session), `cffi` (curl_cffi Chrome impersonation), `requests`, `json`, `re`, `base64`, `hashlib`. Set `use_burp_proxy=true` to route through Burp Proxy (:8080).",
		InputSchema: schema(map[string]any{
			"code":           prop("string", "Python code to execute", nil),
			"session_id":     prop("string", "Persistent session identifier", "default"),
			"use_burp_proxy": prop("boolean", "Route HTTP/cffi traffic through Burp Proxy :8080", false),
			"reset":          prop("boolean", "Reset session state before execution", false),
			"timeout":        prop("integer", "Timeout in seconds", 60),
		}, "code"),
		Handler: func(args map[string]any) (any, error) {
			code := argStr(args, "code", "")
			if strings.TrimSpace(code) == "" {
				return nil, fmt.Errorf("code is required")
			}
			return worker.PyExec(
				code,
				argStr(args, "session_id", "default"),
				argBool(args, "use_burp_proxy", false),
				argBool(args, "reset", false),
				argInt(args, "timeout", 60),
			), nil
		},
	})

	s.Register(ToolDef{
		Name:        "create_file",
		Description: "Create a file with specified content on the FIXpraja server.",
		InputSchema: schema(map[string]any{
			"filename": prop("string", "File path or relative name", nil),
			"content":  prop("string", "Text content (or base64 if binary=true)", nil),
			"binary":   prop("boolean", "Decode content as base64 binary", false),
		}, "filename", "content"),
		Handler: func(args map[string]any) (any, error) {
			p := resolveFile(argStr(args, "filename", ""))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return nil, err
			}
			var data []byte
			if argBool(args, "binary", false) {
				b, err := base64.StdEncoding.DecodeString(argStr(args, "content", ""))
				if err != nil {
					return nil, err
				}
				data = b
			} else {
				data = []byte(argStr(args, "content", ""))
			}
			if err := os.WriteFile(p, data, 0o644); err != nil {
				return nil, err
			}
			return map[string]any{"success": true, "path": p, "size": len(data)}, nil
		},
	})

	s.Register(ToolDef{
		Name:        "modify_file",
		Description: "Modify or append to an existing file on the FIXpraja server.",
		InputSchema: schema(map[string]any{
			"filename": prop("string", "File path or relative name", nil),
			"content":  prop("string", "Content to write or append", nil),
			"append":   prop("boolean", "Append instead of overwrite", false),
		}, "filename", "content"),
		Handler: func(args map[string]any) (any, error) {
			p := resolveFile(argStr(args, "filename", ""))
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			flags := os.O_CREATE | os.O_WRONLY
			if argBool(args, "append", false) {
				flags |= os.O_APPEND
			} else {
				flags |= os.O_TRUNC
			}
			f, err := os.OpenFile(p, flags, 0o644)
			if err != nil {
				return nil, err
			}
			n, wErr := f.WriteString(argStr(args, "content", ""))
			_ = f.Close()
			if wErr != nil {
				return nil, wErr
			}
			return map[string]any{"success": true, "path": p, "bytes_written": n}, nil
		},
	})

	s.Register(ToolDef{
		Name:        "list_files",
		Description: "List files in a directory on the FIXpraja server.",
		InputSchema: schema(map[string]any{
			"directory": prop("string", "Directory path (default workspace)", "."),
		}),
		Handler: func(args map[string]any) (any, error) {
			dir := argStr(args, "directory", ".")
			if dir == "." || dir == "" {
				dir = filesBase
			} else if !filepath.IsAbs(dir) {
				dir = filepath.Join(filesBase, dir)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				return nil, err
			}
			files := make([]map[string]any, 0, len(entries))
			for _, e := range entries {
				info, _ := e.Info()
				var sz int64
				if info != nil {
					sz = info.Size()
				}
				files = append(files, map[string]any{"name": e.Name(), "is_dir": e.IsDir(), "size": sz})
			}
			return map[string]any{"success": true, "directory": dir, "count": len(files), "files": files}, nil
		},
	})

	// === 6-8: FAST MODERN CLI SHORTCUTS (direct exec.Command, zero shell injection) ===
	s.Register(ToolDef{
		Name:        "nmap_scan",
		Description: "Execute an Nmap scan against a target IP or hostname.",
		InputSchema: schema(map[string]any{
			"target":          prop("string", "IP address or hostname", nil),
			"scan_type":       prop("string", "Nmap scan flags", "-sV"),
			"ports":           prop("string", "Comma-separated ports or ranges", ""),
			"additional_args": prop("string", "Additional Nmap flags", ""),
		}, "target"),
		Handler: func(args map[string]any) (any, error) {
			target := strings.TrimSpace(argStr(args, "target", ""))
			if target == "" {
				return nil, fmt.Errorf("target is required")
			}
			argv := execrunner.SplitShellArgs(argStr(args, "scan_type", "-sV"))
			if p := strings.TrimSpace(argStr(args, "ports", "")); p != "" {
				argv = append(argv, "-p", p)
			}
			if extra := strings.TrimSpace(argStr(args, "additional_args", "")); extra != "" {
				argv = append(argv, execrunner.SplitShellArgs(extra)...)
			}
			argv = append(argv, target)
			return runner.ExecuteArgs("nmap", argv, 300), nil
		},
	})

	s.Register(ToolDef{
		Name:        "nuclei_scan",
		Description: "Execute Nuclei vulnerability scanner against a target URL or IP.",
		InputSchema: schema(map[string]any{
			"target":          prop("string", "Target URL or IP", nil),
			"severity":        prop("string", "Severity filter (critical,high,medium,low,info)", ""),
			"tags":            prop("string", "Template tags (e.g. cve,rce,lfi)", ""),
			"template":        prop("string", "Custom template path", ""),
			"additional_args": prop("string", "Additional Nuclei arguments", ""),
		}, "target"),
		Handler: func(args map[string]any) (any, error) {
			target := strings.TrimSpace(argStr(args, "target", ""))
			if target == "" {
				return nil, fmt.Errorf("target is required")
			}
			argv := []string{"-u", target, "-nc"}
			if sev := strings.TrimSpace(argStr(args, "severity", "")); sev != "" {
				argv = append(argv, "-severity", sev)
			}
			if tags := strings.TrimSpace(argStr(args, "tags", "")); tags != "" {
				argv = append(argv, "-tags", tags)
			}
			if tmpl := strings.TrimSpace(argStr(args, "template", "")); tmpl != "" {
				argv = append(argv, "-t", tmpl)
			}
			if extra := strings.TrimSpace(argStr(args, "additional_args", "")); extra != "" {
				argv = append(argv, execrunner.SplitShellArgs(extra)...)
			}
			return runner.ExecuteArgs("nuclei", argv, 300), nil
		},
	})

	s.Register(ToolDef{
		Name:        "ffuf_scan",
		Description: "Execute FFuf for fast web directory, vhost, or parameter fuzzing.",
		InputSchema: schema(map[string]any{
			"url":             prop("string", "Target URL (include FUZZ keyword or base URL)", nil),
			"wordlist":        prop("string", "Path to wordlist file", "/usr/share/wordlists/dirb/common.txt"),
			"mode":            prop("string", "Fuzzing mode (directory, vhost, parameter)", "directory"),
			"match_codes":     prop("string", "HTTP status codes to match", "200,204,301,302,307,401,403"),
			"additional_args": prop("string", "Additional FFuf arguments", ""),
		}, "url"),
		Handler: func(args map[string]any) (any, error) {
			u := strings.TrimSpace(argStr(args, "url", ""))
			if u == "" {
				return nil, fmt.Errorf("url is required")
			}
			if !strings.Contains(u, "FUZZ") && argStr(args, "mode", "directory") == "directory" {
				u = strings.TrimRight(u, "/") + "/FUZZ"
			}
			argv := []string{
				"-u", u,
				"-w", argStr(args, "wordlist", "/usr/share/wordlists/dirb/common.txt"),
				"-mc", argStr(args, "match_codes", "200,204,301,302,307,401,403"),
				"-s",
			}
			if extra := strings.TrimSpace(argStr(args, "additional_args", "")); extra != "" {
				argv = append(argv, execrunner.SplitShellArgs(extra)...)
			}
			return runner.ExecuteArgs("ffuf", argv, 240), nil
		},
	})

	// === 9-13: BROWSER AUTOMATION (FAST-CDP) & ANTI-WAF ===
	s.Register(ToolDef{
		Name:        "fast_cdp_batch",
		Description: "Execute a batch of declarative JSON browser opcodes via Fast CDP MCP (:3100).",
		InputSchema: schema(map[string]any{
			"opcodes":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Browser opcode objects (navigate, wait_fn, snapshot, find, eval, screenshot)"},
			"engine":     prop("string", "cdp or camoufox", "cdp"),
			"new_tab":    prop("boolean", "Open a new tab", false),
			"bail":       prop("boolean", "Stop batch on first error", true),
			"timeout_ms": prop("integer", "Batch timeout in ms", 15000),
		}, "opcodes"),
		Handler: func(args map[string]any) (any, error) {
			return callFastCDPMCP(cfg, "cdp_batch", args, 45*time.Second), nil
		},
	})

	s.Register(ToolDef{
		Name:        "fast_browser_snapshot",
		Description: "Capture a compact interactive DOM snapshot (@e1, @e2...) with center coordinates from the active Chrome CDP page.",
		InputSchema: schema(map[string]any{
			"engine":       prop("string", "cdp or camoufox", "cdp"),
			"max_elements": prop("integer", "Maximum interactive elements to return", 80),
		}),
		Handler: func(args map[string]any) (any, error) {
			return callFastCDPMCP(cfg, "browser_snapshot", map[string]any{
				"engine":       argStr(args, "engine", "cdp"),
				"max_elements": argInt(args, "max_elements", 80),
			}, 25*time.Second), nil
		},
	})

	s.Register(ToolDef{
		Name:        "fast_cdp_status",
		Description: "Check live connection status of Fast CDP MCP (:3100), Chrome CDP (:9222), and Docker PostgreSQL (:5432).",
		InputSchema: schema(map[string]any{}),
		Handler: func(args map[string]any) (any, error) {
			u := fmt.Sprintf("ht"+"tp://%s:%d/health", cfg.BindHost(), cfg.GetInt("FAST_CDP_PORT", 3100))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
			resp, err := sharedCDPClient.Do(req)
			if err != nil {
				return map[string]any{"status": "offline", "endpoint": u, "error": err.Error()}, nil
			}
			defer resp.Body.Close()
			var d map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&d)
			return d, nil
		},
	})

	s.Register(ToolDef{
		Name:        "waf_hub_run_flow",
		Description: "Run a multi-provider web unlocker / WAF test flow via py-worker with automatic API key failover.",
		InputSchema: schema(map[string]any{
			"url":      prop("string", "Target URL to fetch/verify", nil),
			"mode":     prop("string", "race, benchmark, or single", "race"),
			"provider": prop("string", "all, local_stealth, zenrows, scrapfly, scraperapi, crawlbase, brightdata", "all"),
		}, "url"),
		Handler: func(args map[string]any) (any, error) {
			return worker.RunWafFlow(argStr(args, "url", ""), argStr(args, "mode", "race"), argStr(args, "provider", "all")), nil
		},
	})

	s.Register(ToolDef{
		Name:        "waf_hub_export_session",
		Description: "Export active browser session cookies and User-Agent from Chrome CDP (:9222) via py-worker.",
		InputSchema: schema(map[string]any{
			"domain": prop("string", "Optional domain filter for exported cookies", ""),
		}),
		Handler: func(args map[string]any) (any, error) {
			return worker.ExportSession(argStr(args, "domain", "")), nil
		},
	})

	// === 14-20: UNIFIED BURP SUITE PRO + BAPP STORE CONTROL ===
	s.Register(ToolDef{
		Name:        "burp_status",
		Description: "Check live status of Burp Suite Pro REST API (:2027), Proxy (:8080), REST Extension (:8089), BurpOmniBridge (:8091), and installed/enabled BApps.",
		InputSchema: schema(map[string]any{}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.Status(), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_proxy_history",
		Description: "Inspect HTTP traffic captured by Burp Proxy (:8080) via Burp REST Extension (:8089). Pass entry_id (>0) for full details.",
		InputSchema: schema(map[string]any{
			"limit":         prop("integer", "Max history items", 25),
			"host_filter":   prop("string", "Filter by hostname", ""),
			"method_filter": prop("string", "Filter by HTTP method", ""),
			"status_filter": prop("string", "Filter by HTTP status code", ""),
			"entry_id":      prop("integer", "Fetch full request/response for a specific entry ID", 0),
		}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.ProxyHistory(
				argInt(args, "limit", 25),
				argStr(args, "host_filter", ""),
				argStr(args, "method_filter", ""),
				argStr(args, "status_filter", ""),
				argInt(args, "entry_id", 0),
			), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_repeater",
		Description: "Send a crafted HTTP request through Burp Proxy (:8080) so Burp records it and active BApps (Hackvertor, Collaborator Everywhere) process it automatically.",
		InputSchema: schema(map[string]any{
			"url":            prop("string", "Target URL", nil),
			"method":         prop("string", "HTTP method", "GET"),
			"headers":        map[string]any{"type": "object", "description": "Optional HTTP headers"},
			"body":           prop("string", "Optional request body", ""),
			"use_burp_proxy": prop("boolean", "Route through Burp Proxy :8080", true),
		}, "url"),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.Repeater(
				argStr(args, "url", ""),
				argStr(args, "method", "GET"),
				argStrMap(args, "headers"),
				argStr(args, "body", ""),
				argBool(args, "use_burp_proxy", true),
			), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_scan",
		Description: "Control Burp Suite Pro Active/Passive Scanner & Quick Probes (crawl, audit, status, issues, stop, quick_cors, quick_headers, quick_auth_bypass, quick_idor, extract_endpoints).",
		InputSchema: schema(map[string]any{
			"action":    prop("string", "Scanner action", "status"),
			"url":       prop("string", "Target URL", ""),
			"task_id":   prop("string", "Scan task ID (for status/issues/stop)", ""),
			"scan_type": prop("string", "ext (:8089) or native (:2027)", "ext"),
		}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.Scan(
				argStr(args, "action", "status"),
				argStr(args, "url", ""),
				argStr(args, "task_id", ""),
				argStr(args, "scan_type", "ext"),
			), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_collaborator",
		Description: "Generate or poll Burp Collaborator OOB payloads (SSRF, Blind XXE, Blind RCE, DNS exfil) via :8089.",
		InputSchema: schema(map[string]any{
			"action":    prop("string", "generate or poll", "generate"),
			"count":     prop("integer", "Number of payloads to generate (1-20)", 1),
			"collab_id": prop("string", "Optional collaborator ID to poll", ""),
		}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.Collaborator(
				argStr(args, "action", "generate"),
				argInt(args, "count", 1),
				argStr(args, "collab_id", ""),
			), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_scope",
		Description: "Manage Burp Target Scope via :8089 (action: add, remove, check).",
		InputSchema: schema(map[string]any{
			"action": prop("string", "add, remove, or check", "check"),
			"url":    prop("string", "Target URL", ""),
		}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.Scope(argStr(args, "action", "check"), argStr(args, "url", "")), nil
		},
	})

	s.Register(ToolDef{
		Name:        "burp_bapps",
		Description: "Manage Burp Suite Pro BApp Store extensions (10 curated Java BApps + 451 BApp catalog). Actions: list, search, install, install_pack, toggle, live_loaded.",
		InputSchema: schema(map[string]any{
			"action":  prop("string", "list, search, install, install_pack, toggle, live_loaded", "list"),
			"query":   prop("string", "Keyword, BApp name, or UUID", ""),
			"enabled": prop("boolean", "Enable (true) or disable (false) for toggle action", true),
		}),
		Handler: func(args map[string]any) (any, error) {
			return burpCl.BApps(
				argStr(args, "action", "list"),
				argStr(args, "query", ""),
				argBool(args, "enabled", true),
			), nil
		},
	})

	// === 21-23: SYSTEM & PROCESS CONTROL ===
	s.Register(ToolDef{
		Name:        "server_health",
		Description: "Check the health status, system metrics, and pentest CLI availability of the FIXpraja Go Core server.",
		InputSchema: schema(map[string]any{}),
		Handler: func(args map[string]any) (any, error) {
			return webSrv.BuildHealthPayload(), nil
		},
	})

	s.Register(ToolDef{
		Name:        "list_active_processes",
		Description: "List all active command processes currently running under fixpraja-core.",
		InputSchema: schema(map[string]any{}),
		Handler: func(args map[string]any) (any, error) {
			active := runner.ListActive()
			return map[string]any{"success": true, "active_count": len(active), "processes": active}, nil
		},
	})

	s.Register(ToolDef{
		Name:        "terminate_process",
		Description: "Terminate a running process (and its PGID group if tracked) by PID.",
		InputSchema: schema(map[string]any{
			"pid": prop("integer", "Process ID to terminate", nil),
		}, "pid"),
		Handler: func(args map[string]any) (any, error) {
			return runner.Terminate(argInt(args, "pid", 0)), nil
		},
	})
}
