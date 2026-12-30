package web

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fixpraja-core/internal/config"
	"fixpraja-core/internal/execrunner"
	"fixpraja-core/internal/registry"
	"fixpraja-core/internal/supervisor"
	"fixpraja-core/internal/workerclient"
)

var (
	wafSecretKeys = []string{
		"ZENROWS_API_KEY",
		"SCRAPFLY_API_KEY",
		"SCRAPERAPI_API_KEY",
		"CRAWLBASE_TOKEN",
		"CRAWLBASE_JS_TOKEN",
		"BRIGHTDATA_API_KEY",
	}
	wafPlainKeys = []string{
		"SCRAPERAPI_ULTRA",
		"BRIGHTDATA_CUSTOMER_ID",
		"BRIGHTDATA_DATASET_ID",
		"BRIGHTDATA_ZONE",
	}
	essentialTools = []string{"nmap", "gobuster", "dirb", "nikto", "sqlmap", "hydra", "john", "hashcat"}
	pentestTools   = []string{"nmap", "sqlmap", "nikto", "gobuster", "ffuf", "hydra", "wafw00f", "nuclei", "subfinder", "katana", "dalfox", "httpx", "curl", "feroxbuster", "amass", "masscan", "john", "hashcat", "dirb", "wfuzz", "wpscan", "msfconsole", "radare2", "binwalk", "exiftool", "tshark", "tcpdump"}
)

type Server struct {
	Cfg    *config.Config
	Sup    *supervisor.Supervisor
	Runner *execrunner.Runner
	Worker *workerclient.Client
}

func New(cfg *config.Config, sup *supervisor.Supervisor, runner *execrunner.Runner, worker *workerclient.Client) *Server {
	return &Server{Cfg: cfg, Sup: sup, Runner: runner, Worker: worker}
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if str, ok := v.(string); ok {
		return strings.TrimSpace(str)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func isLocalClient(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

func (s *Server) checkKey(r *http.Request) bool {
	got := r.Header.Get("X-API-Key")
	if got == "" {
		got = r.URL.Query().Get("key")
	}
	if got == "" || s.Cfg.APIKey == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.Cfg.APIKey)) == 1
}

func (s *Server) checkControlAuth(r *http.Request, requireLocal bool) bool {
	if requireLocal && !isLocalClient(r) {
		return false
	}
	return s.checkKey(r)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Server) BuildHealthPayload() map[string]any {
	toolsStatus := make(map[string]bool, len(pentestTools))
	avail := 0
	for _, t := range pentestTools {
		_, err := exec.LookPath(t)
		ok := err == nil
		toolsStatus[t] = ok
		if ok {
			avail++
		}
	}
	allEss := true
	for _, t := range essentialTools {
		if !toolsStatus[t] {
			_, err := exec.LookPath(t)
			if err != nil {
				allEss = false
			}
			toolsStatus[t] = err == nil
		}
	}
	sysM := registry.ReadSystemMetrics(s.Cfg.RootDir)
	rStats := s.Runner.Stats()
	rStats["system_metrics"] = sysM
	return map[string]any{
		"status":                      "healthy",
		"engine":                      "go (fixpraja-core v2.0)",
		"version":                     "2.0.0-go",
		"message":                     "FIXpraja Go Unified Control Plane is operational",
		"all_essential_tools_available": allEss,
		"tools_status":                toolsStatus,
		"total_tools_available":       avail,
		"total_tools_count":           len(toolsStatus),
		"uptime":                      rStats["uptime_seconds"],
		"telemetry":                   rStats,
	}
}

func maskSingle(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		if len(s) > 2 {
			return "••••" + s[len(s)-2:]
		}
		return "••••"
	}
	return s[:4] + "••••" + s[len(s)-4:]
}

func maskList(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	if len(keys) == 1 {
		return maskSingle(keys[0])
	}
	return fmt.Sprintf("%s (+%d failover)", maskSingle(keys[0]), len(keys)-1)
}

func (s *Server) buildWafConfig() map[string]any {
	s.Cfg.Reload()
	wHealth, bridgeUp := s.Worker.Health()
	cdpUp := registry.CheckTCP(s.Cfg.BindHost(), s.Cfg.GetInt("CHROME_CDP_PORT", 9222), 400*time.Millisecond)
	fields := make(map[string]any)
	for _, k := range wafSecretKeys {
		list := s.Cfg.GetProviderKeys(k)
		maskedList := make([]string, 0, len(list))
		for _, item := range list {
			maskedList = append(maskedList, maskSingle(item))
		}
		joined := strings.Join(list, ",")
		fields[k] = map[string]any{
			"configured":  len(list) > 0,
			"key_count":   len(list),
			"masked":      maskList(list),
			"keys_masked": maskedList,
			"length":      len(joined),
		}
	}
	for _, k := range wafPlainKeys {
		v := s.Cfg.GetRaw(k)
		fields[k] = map[string]any{"configured": v != "", "value": v}
	}
	getCfg := func(k string) (bool, int) {
		m := fields[k].(map[string]any)
		return m["configured"].(bool), m["key_count"].(int)
	}
	zrOk, zrCnt := getCfg("ZENROWS_API_KEY")
	sfOk, sfCnt := getCfg("SCRAPFLY_API_KEY")
	saOk, saCnt := getCfg("SCRAPERAPI_API_KEY")
	cbOk, cbCnt := getCfg("CRAWLBASE_TOKEN")
	cbJsOk, _ := getCfg("CRAWLBASE_JS_TOKEN")
	bdOk, bdCnt := getCfg("BRIGHTDATA_API_KEY")
	_, envErr := os.Stat(s.Cfg.EnvFile)
	return map[string]any{
		"ok":              true,
		"env_exists":      envErr == nil,
		"bridge_8899":     bridgeUp,
		"chrome_cdp_9222": cdpUp,
		"bridge_health":   wHealth,
		"fields":          fields,
		"providers": map[string]any{
			"local_stealth": map[string]any{"configured": true, "free": true, "label": "local_stealth (curl_cffi + nodriver)"},
			"zenrows":       map[string]any{"configured": zrOk, "key_count": zrCnt, "label": "ZenRows"},
			"scrapfly":      map[string]any{"configured": sfOk, "key_count": sfCnt, "label": "Scrapfly"},
			"scraperapi":    map[string]any{"configured": saOk, "key_count": saCnt, "ultra": s.Cfg.GetBool("SCRAPERAPI_ULTRA", false), "label": "ScraperAPI"},
			"crawlbase":     map[string]any{"configured": cbOk, "key_count": cbCnt, "has_js_token": cbJsOk, "label": "Crawlbase"},
			"brightdata":    map[string]any{"configured": bdOk, "key_count": bdCnt, "label": "Bright Data"},
		},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 1. Dashboard HTML
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "Not found"})
			return
		}
		html := EmbeddedIndexHTML
		if isLocalClient(r) && s.Cfg.APIKey != "" {
			meta := fmt.Sprintf(`<meta name="hex-api-key" content="%s">`, s.Cfg.APIKey)
			html = strings.Replace(html, "</head>", "  "+meta+"\n</head>", 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(html))
	})

	// 2. Public /health
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.BuildHealthPayload())
	})

	// 3. /api/services/status
	mux.HandleFunc("/api/services/status", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkKey(r) && !isLocalClient(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized"})
			return
		}
		svcs := s.Sup.StatusAll()
		tunnelMeta := s.Sup.GetTunnelStatus()
		provider, _ := tunnelMeta["provider"].(string)
		liveMCP, _ := tunnelMeta["mcp_url"].(string)
		tInfo := svcs["tunnel"]
		tRunning, _ := tInfo["running"].(bool)
		if tInfo != nil && liveMCP != "" {
			tInfo["endpoint"] = liveMCP
		}
		if fc, ok := svcs["fast_cdp"]; ok {
			dup := make(map[string]any, len(fc))
			for k, v := range fc {
				dup[k] = v
			}
			dup["key"] = "fastcdp"
			svcs["fastcdp"] = dup
		}
		isNgrok := provider == "ngrok"
		isCF := strings.HasPrefix(provider, "cloudflare")
		svcs["ngrok"] = map[string]any{
			"key": "ngrok", "name": "Ngrok Public Tunnel",
			"port": func() any { if isNgrok { return tInfo["port"] }; return 0 }(),
			"running": tRunning && isNgrok, "managed": true,
			"pid": func() any { if isNgrok { return tInfo["pid"] }; return nil }(),
			"rss_mb": func() any { if isNgrok { return tInfo["rss_mb"] }; return 0.0 }(),
			"memory_mb": func() any { if isNgrok { return tInfo["memory_mb"] }; return 0.0 }(),
			"uptime_sec": func() any { if isNgrok { return tInfo["uptime_sec"] }; return 0.0 }(),
			"endpoint": func() string { if isNgrok { return liveMCP }; return "" }(),
		}
		svcs["cloudflare"] = map[string]any{
			"key": "cloudflare", "name": "Cloudflare Edge Tunnel",
			"port": 0, "running": tRunning && isCF, "managed": true,
			"pid": func() any { if isCF { return tInfo["pid"] }; return nil }(),
			"rss_mb": func() any { if isCF { return tInfo["rss_mb"] }; return 0.0 }(),
			"memory_mb": func() any { if isCF { return tInfo["memory_mb"] }; return 0.0 }(),
			"uptime_sec": func() any { if isCF { return tInfo["uptime_sec"] }; return 0.0 }(),
			"endpoint": func() string { if isCF { return liveMCP }; return "" }(),
		}
		svcs["public_mcp"] = map[string]any{
			"key": "public_mcp", "name": fmt.Sprintf("Public MCP (%s)", provider),
			"port": 0, "running": liveMCP != "", "managed": false, "endpoint": liveMCP,
		}
		boolRun := func(k string) bool {
			if m, ok := svcs[k]; ok {
				b, _ := m["running"].(bool)
				return b
			}
			return false
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"flask":      true,
			"engine":     "go",
			"mcp_win":    boolRun("mcp") || boolRun("oauth"),
			"mcp":        boolRun("mcp") || boolRun("oauth"),
			"oauth":      boolRun("oauth"),
			"fastcdp":    boolRun("fast_cdp"),
			"burp":       boolRun("burp"),
			"burp_mcp":   boolRun("burp_mcp"),
			"waf_bridge": boolRun("waf_bridge"),
			"waf_mcp":    boolRun("waf_mcp"),
			"ngrok":      tRunning && isNgrok,
			"cloudflare": tRunning && isCF,
			"tunnel":     tunnelMeta,
			"services":   svcs,
		})
	})

	// 4. /api/telemetry
	mux.HandleFunc("/api/telemetry", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkKey(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized"})
			return
		}
		st := s.Runner.Stats()
		st["system_metrics"] = registry.ReadSystemMetrics(s.Cfg.RootDir)
		writeJSON(w, http.StatusOK, st)
	})

	// 5. /api/logs/unified & /api/logs/<service>
	mux.HandleFunc("/api/logs/", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkKey(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized"})
			return
		}
		svc := strings.TrimPrefix(r.URL.Path, "/api/logs/")
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		if n <= 0 {
			n = 160
		}
		if svc == "unified" {
			items := s.Sup.UnifiedLogs(n)
			writeJSON(w, http.StatusOK, map[string]any{"entries": items, "count": len(items)})
			return
		}
		lines, src := s.Sup.TailLog(svc, n)
		if len(lines) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"service": svc,
				"lines":   []string{fmt.Sprintf("[Waiting for %s log output...]", svc)},
				"total":   0, "showing": 0, "source": src,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"service": svc, "lines": lines, "total": len(lines), "showing": len(lines), "source": src,
		})
	})

	// 6. /api/system/service/<svc>/<action>, restart-all, shutdown-all
	mux.HandleFunc("/api/system/service/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden (localhost + valid key required)"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/system/service/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) != 2 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Expected /api/system/service/<svc>/<action>"})
			return
		}
		writeJSON(w, http.StatusOK, s.Sup.ControlService(parts[0], parts[1]))
	})

	mux.HandleFunc("/api/system/restart-all", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden"})
			return
		}
		results := make(map[string]any)
		for _, k := range []string{"waf_bridge", "burp", "chrome_cdp", "fast_cdp", "tunnel"} {
			results[k] = s.Sup.ControlService(k, "restart")
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarted": results})
	})

	mux.HandleFunc("/api/system/shutdown-all", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden"})
			return
		}
		go func() {
			time.Sleep(400 * time.Millisecond)
			for _, k := range []string{"tunnel", "fast_cdp", "chrome_cdp", "burp", "waf_bridge"} {
				s.Sup.ControlService(k, "stop")
			}
			os.Exit(0)
		}()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "shutting_down", "message": "All FIXpraja services are shutting down."})
	})

	// 7. /api/processes/tree & /api/processes/kill/<pid>
	mux.HandleFunc("/api/processes/tree", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden"})
			return
		}
		items := s.Sup.ProcessTree()
		writeJSON(w, http.StatusOK, map[string]any{"processes": items, "count": len(items)})
	})

	mux.HandleFunc("/api/processes/kill/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden"})
			return
		}
		pidStr := strings.TrimPrefix(r.URL.Path, "/api/processes/kill/")
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 1 || pid == os.Getpid() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Cannot kill protected/self PID"})
			return
		}
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "killed_pid": pid})
	})

	// 8. /api/waf/* routes
	mux.HandleFunc("/api/waf/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if !isLocalClient(r) && !s.checkKey(r) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Forbidden"})
				return
			}
			writeJSON(w, http.StatusOK, s.buildWafConfig())
			return
		}
		if r.Method == http.MethodPost {
			if !s.checkControlAuth(r, true) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Forbidden"})
				return
			}
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			updates := make(map[string]string)
			for _, k := range wafSecretKeys {
				if raw, ok := payload[k]; ok && raw != nil {
					v := strings.TrimSpace(fmt.Sprint(raw))
					if v != "" && !strings.Contains(v, "••••") && !strings.Contains(v, "****") {
						updates[k] = v
					}
				}
			}
			for _, k := range wafPlainKeys {
				if raw, ok := payload[k]; ok && raw != nil {
					v := strings.TrimSpace(fmt.Sprint(raw))
					if k == "SCRAPERAPI_ULTRA" {
						low := strings.ToLower(v)
						if low == "true" || low == "1" || low == "yes" || low == "on" {
							v = "true"
						} else {
							v = "false"
						}
					}
					updates[k] = v
				}
			}
			_ = s.Cfg.UpdateEnv(updates)
			resp := s.buildWafConfig()
			resp["message"] = "Saved configuration to " + s.Cfg.EnvFile
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed"})
	})

	mux.HandleFunc("/api/waf/bridge/restart", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Forbidden"})
			return
		}
		detail := s.Sup.ControlService("waf_bridge", "restart")
		_, ready := s.Worker.Health()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              ready,
			"bridge_8899":     ready,
			"chrome_cdp_9222": registry.CheckTCP(s.Cfg.BindHost(), s.Cfg.GetInt("CHROME_CDP_PORT", 9222), 400*time.Millisecond),
			"detail":          detail,
		})
	})

	mux.HandleFunc("/api/waf/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Forbidden"})
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		u := strField(payload, "url")
		if u == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Target URL is required"})
			return
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			u = "ht" + "tps://" + u
		}
		mode := strings.ToLower(strField(payload, "mode"))
		if mode != "single" && mode != "race" && mode != "benchmark" {
			mode = "race"
		}
		prov := strings.ToLower(strField(payload, "provider"))
		if prov == "" {
			prov = "all"
		}
		writeJSON(w, http.StatusOK, s.Worker.RunWafFlow(u, mode, prov))
	})

	mux.HandleFunc("/api/waf/export-session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !s.checkControlAuth(r, true) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Forbidden"})
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		dom := strField(payload, "domain")
		writeJSON(w, http.StatusOK, s.Worker.ExportSession(dom))
	})

	// 9. /api/tunnel/status
	mux.HandleFunc("/api/tunnel/status", func(w http.ResponseWriter, r *http.Request) {
		tm := s.Sup.GetTunnelStatus()
		prov, _ := tm["provider"].(string)
		pub, _ := tm["public_url"].(string)
		ng, cf := "offline", "offline"
		if prov == "ngrok" && pub != "" {
			ng = pub
		}
		if strings.HasPrefix(prov, "cloudflare") && pub != "" {
			cf = pub
		}
		writeJSON(w, http.StatusOK, map[string]any{"provider": prov, "ngrok": ng, "cloudflare": cf})
	})

	return mux
}
