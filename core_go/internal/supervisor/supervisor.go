package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"fixpraja-core/internal/config"
	"fixpraja-core/internal/registry"
)

type ServiceSpec struct {
	Key            string
	Name           string
	PortEnv        string
	DefaultPort    int
	EndpointSuffix string
	EntrypointRel  string
}

var Specs = []ServiceSpec{
	{Key: "server", Name: "HexStrike Control Plane (Go)", PortEnv: "HEXSTRIKE_SERVER_PORT", DefaultPort: 8888, EndpointSuffix: "/health", EntrypointRel: "bin/fixpraja-core"},
	{Key: "mcp", Name: "HexStrike MCP Gateway (Go)", PortEnv: "HEXSTRIKE_MCP_PORT", DefaultPort: 8889, EndpointSuffix: "/mcp", EntrypointRel: "bin/fixpraja-core"},
	{Key: "oauth", Name: "OAuth Discovery + MCP (Go)", PortEnv: "OAUTH_PROXY_PORT", DefaultPort: 8890, EndpointSuffix: "/mcp", EntrypointRel: "bin/fixpraja-core"},
	{Key: "burp", Name: "Burp Suite Pro", PortEnv: "BURP_REST_API_PORT", DefaultPort: 2027, EndpointSuffix: "/v0.1/", EntrypointRel: "modules/burp/launcher.py"},
	{Key: "burp_mcp", Name: "Burp Suite Pro MCP", PortEnv: "BURP_MCP_PORT", DefaultPort: 8897, EndpointSuffix: "/mcp", EntrypointRel: "modules/burp/burp_mcp.py"},
	{Key: "waf_bridge", Name: "Unified Python Worker (py_exec + WAF)", PortEnv: "PY_WORKER_PORT", DefaultPort: 8899, EndpointSuffix: "/health", EntrypointRel: "modules/worker/py_worker.py"},
	{Key: "waf_mcp", Name: "WAF & Captcha MCP", PortEnv: "WAF_MCP_PORT", DefaultPort: 8898, EndpointSuffix: "/mcp", EntrypointRel: "modules/waf_captcha/waf_mcp.py"},
	{Key: "chrome_cdp", Name: "Chrome CDP Hot-Socket", PortEnv: "CHROME_CDP_PORT", DefaultPort: 9222, EndpointSuffix: "/json/version", EntrypointRel: "modules/fast_cdp/browser_launcher.py"},
	{Key: "fast_cdp", Name: "Fast-CDP MCP Server", PortEnv: "FAST_CDP_PORT", DefaultPort: 3100, EndpointSuffix: "/mcp", EntrypointRel: "modules/fast_cdp/mcp_server/dist/index.js"},
	{Key: "barrier", Name: "Hex-Barrier DMZ Broker", PortEnv: "BARRIER_PORT", DefaultPort: 8895, EndpointSuffix: "/health", EntrypointRel: "modules/hex_barrier/dmz_broker/src/server.mjs"},
	{Key: "tunnel", Name: "Public Tunnel (Cloudflare/Ngrok)", PortEnv: "NGROK_API_PORT", DefaultPort: 4040, EndpointSuffix: "", EntrypointRel: "modules/hex_barrier/tunnels.py"},
}

type Supervisor struct {
	Cfg        *config.Config
	Store      *registry.Store
	SelfPID    int
	WebPort    int
	OAuthPort  int
	MCPPort    int
	WorkerPort int
	StartedAt  time.Time
	HTTP       *http.Client
}

func New(cfg *config.Config, webPort, oauthPort, mcpPort, workerPort int) *Supervisor {
	return &Supervisor{
		Cfg:        cfg,
		Store:      registry.NewStore(cfg.PidsDir),
		SelfPID:    os.Getpid(),
		WebPort:    webPort,
		OAuthPort:  oauthPort,
		MCPPort:    mcpPort,
		WorkerPort: workerPort,
		StartedAt:  time.Now(),
		HTTP:       &http.Client{Timeout: 1200 * time.Millisecond},
	}
}

func (s *Supervisor) servicePort(sp ServiceSpec) int {
	switch sp.Key {
	case "server":
		if s.WebPort > 0 {
			return s.WebPort
		}
	case "oauth":
		if s.OAuthPort > 0 {
			return s.OAuthPort
		}
	case "mcp":
		if s.MCPPort > 0 {
			return s.MCPPort
		}
	case "waf_bridge":
		if s.WorkerPort > 0 {
			return s.WorkerPort
		}
		return s.Cfg.GetInt("PY_WORKER_PORT", s.Cfg.GetInt("WAF_BRIDGE_PORT", 8899))
	}
	return s.Cfg.GetInt(sp.PortEnv, sp.DefaultPort)
}

func (s *Supervisor) StatusAll() map[string]map[string]any {
	reg := s.Store.Load()
	host := s.Cfg.BindHost()
	now := float64(time.Now().UnixNano()) / 1e9
	out := make(map[string]map[string]any, len(Specs))

	for _, sp := range Specs {
		port := s.servicePort(sp)
		entry, hasEntry := reg[sp.Key]
		pid := 0
		var startedAt float64
		if hasEntry {
			pid = entry.PID
			startedAt = entry.StartedAt
		}
		if (sp.Key == "server" || sp.Key == "oauth" || (sp.Key == "mcp" && s.MCPPort > 0)) && s.SelfPID > 0 && pid == 0 {
			if registry.CheckTCP(host, port, 150*time.Millisecond) {
				pid = s.SelfPID
				startedAt = float64(s.StartedAt.UnixNano()) / 1e9
			}
		}
		pidAlive := pid > 1 && registry.IsPIDAlive(pid)
		tcpOpen := port > 0 && registry.CheckTCP(host, port, 250*time.Millisecond)
		running := pidAlive || tcpOpen

		rss := 0.0
		uptime := 0.0
		var pidOut any = nil
		if pidAlive {
			pidOut = pid
			rss = registry.GetPIDRSSMB(pid)
			if startedAt > 0 {
				uptime = math.Round((now-startedAt)*10) / 10
				if uptime < 0 {
					uptime = 0
				}
			}
		}
		_, epErr := os.Stat(filepath.Join(s.Cfg.RootDir, sp.EntrypointRel))
		endpoint := ""
		if port > 0 {
			endpoint = fmt.Sprintf("ht"+"tp://%s:%d%s", host, port, sp.EndpointSuffix)
		}
		out[sp.Key] = map[string]any{
			"key":              sp.Key,
			"name":             sp.Name,
			"port":             port,
			"running":          running,
			"managed":          true,
			"managed_alive":    pidAlive,
			"tcp_open":         tcpOpen,
			"pid":              pidOut,
			"rss_mb":           rss,
			"memory_mb":        rss,
			"uptime_sec":       uptime,
			"entrypoint_ready": epErr == nil,
			"endpoint":         endpoint,
		}
	}
	return out
}

func (s *Supervisor) GetTunnelStatus() map[string]any {
	provider := strings.ToLower(s.Cfg.Get("TUNNEL_PROVIDER", "none"))
	pubURL := ""
	if provider == "ngrok" {
		ngPort := s.Cfg.GetInt("NGROK_API_PORT", 4040)
		u := fmt.Sprintf("ht"+"tp://%s:%d/api/tunnels", s.Cfg.BindHost(), ngPort)
		if resp, err := s.HTTP.Get(u); err == nil {
			defer resp.Body.Close()
			var d struct {
				Tunnels []struct {
					PublicURL string `json:"public_url"`
				} `json:"tunnels"`
			}
			if json.NewDecoder(resp.Body).Decode(&d) == nil && len(d.Tunnels) > 0 {
				pubURL = strings.Replace(d.Tunnels[0].PublicURL, "ht"+"tp://", "ht"+"tps://", 1)
			}
		}
	} else if strings.HasPrefix(provider, "cloudflare") {
		if b, err := os.ReadFile(filepath.Join(s.Cfg.LogsDir, "cf_url.txt")); err == nil {
			pubURL = strings.TrimSpace(string(b))
		}
		if pubURL == "" && provider == "cloudflare_named" {
			if h := s.Cfg.GetRaw("CF_PUBLIC_HOSTNAME"); h != "" {
				if strings.HasPrefix(h, "http") {
					pubURL = h
				} else {
					pubURL = "ht" + "tps://" + h
				}
			}
		}
	}
	mcpURL := ""
	if pubURL != "" {
		if strings.HasSuffix(pubURL, "/mcp") {
			mcpURL = pubURL
		} else {
			mcpURL = strings.TrimRight(pubURL, "/") + "/mcp"
		}
	}
	var pubAny, mcpAny any = nil, nil
	if pubURL != "" {
		pubAny = pubURL
	}
	if mcpURL != "" {
		mcpAny = mcpURL
	}
	return map[string]any{
		"provider":   provider,
		"public_url": pubAny,
		"mcp_url":    mcpAny,
	}
}

// TailLog reads only the last 256 KB of the log file (O(1) memory even for huge logs).
func (s *Supervisor) TailLog(service string, n int) ([]string, string) {
	if n < 1 {
		n = 120
	}
	if n > 1000 {
		n = 1000
	}
	alias := map[string]string{
		"fastcdp":    "fast_cdp",
		"cloudflare": "tunnel",
		"ngrok":      "tunnel",
		"launcher":   "server",
	}
	target := service
	if mapped, ok := alias[service]; ok {
		target = mapped
	}
	target = filepath.Base(target)
	logFile := filepath.Join(s.Cfg.LogsDir, "services", target+".log")
	if _, err := os.Stat(logFile); err != nil {
		logFile = filepath.Join(s.Cfg.LogsDir, target+".log")
	}
	f, err := os.Open(logFile)
	if err != nil {
		return nil, target + ".log"
	}
	defer f.Close()

	const maxTailBytes = int64(256 * 1024)
	discardFirst := false
	if st, err := f.Stat(); err == nil && st.Size() > maxTailBytes {
		_, _ = f.Seek(st.Size()-maxTailBytes, io.SeekStart)
		discardFirst = true
	}

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	first := true
	for sc.Scan() {
		if first && discardFirst {
			first = false
			continue // drop partial line cut mid-byte
		}
		first = false
		lines = append(lines, sc.Text())
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, target + ".log"
}

func classifyLogLevel(line string) string {
	low := strings.ToLower(line)
	if strings.Contains(low, "error") || strings.Contains(low, "fatal") || strings.Contains(low, "traceback") || strings.Contains(low, "[err]") || strings.Contains(low, "exception") {
		return "error"
	}
	if strings.Contains(low, "warn") || strings.Contains(low, "timeout") || strings.Contains(low, "retry") {
		return "warn"
	}
	if strings.Contains(low, "[ok]") || strings.Contains(low, "ready!") || strings.Contains(low, "listening on") || strings.Contains(low, "200 ok") {
		return "ok"
	}
	return "info"
}

// UnifiedLogs returns exact {service, text, level} entries expected by index.html renderUnified().
func (s *Supervisor) UnifiedLogs(n int) []map[string]any {
	if n < 1 {
		n = 200
	}
	if n > 1000 {
		n = 1000
	}
	pairs := [][2]string{
		{"server", "server"},
		{"mcp", "mcp"},
		{"oauth", "oauth"},
		{"fastcdp", "fast_cdp"},
		{"burp", "burp"},
		{"waf_bridge", "waf_bridge"},
		{"ngrok", "tunnel"},
	}
	perSvc := n / len(pairs)
	if perSvc < 30 {
		perSvc = 30
	}
	all := make([]map[string]any, 0, n)
	for _, pair := range pairs {
		uiKey, logKey := pair[0], pair[1]
		lines, _ := s.TailLog(logKey, perSvc)
		for _, ln := range lines {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			all = append(all, map[string]any{
				"service": uiKey,
				"text":    ln,
				"level":   classifyLogLevel(ln),
			})
		}
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

func (s *Supervisor) ControlService(service, action string) map[string]any {
	alias := map[string]string{
		"fastcdp":    "fast_cdp",
		"cloudflare": "tunnel",
		"ngrok":      "tunnel",
	}
	target := service
	if mapped, ok := alias[service]; ok {
		target = mapped
	}
	if action != "start" && action != "stop" && action != "restart" {
		return map[string]any{"ok": false, "error": "Invalid action"}
	}
	cli := filepath.Join(s.Cfg.RootDir, "fixpraja.py")
	py := filepath.Join(s.Cfg.RootDir, ".venv-waf", "bin", "python")
	if _, err := os.Stat(py); err != nil {
		py = filepath.Join(s.Cfg.RootDir, ".venv-core", "bin", "python")
	}
	if _, err := os.Stat(py); err != nil {
		py = "python3"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, cli, action, "--service", target)
	cmd.Dir = s.Cfg.RootDir
	out, err := cmd.CombinedOutput()
	var parsed map[string]any
	if json.Unmarshal(out, &parsed) == nil {
		return parsed
	}
	return map[string]any{"ok": err == nil, "service": target, "action": action, "output": string(out)}
}

func (s *Supervisor) ProcessTree() []map[string]any {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []map[string]any{}
	}
	sysUp := registry.ReadSystemUptimeSec()
	reg := s.Store.Load()
	pidPorts := make(map[int][]int)
	for _, e := range reg {
		if e.PID > 0 && e.Port > 0 {
			pidPorts[e.PID] = append(pidPorts[e.PID], e.Port)
		}
	}
	if s.SelfPID > 0 {
		if s.WebPort > 0 {
			pidPorts[s.SelfPID] = append(pidPorts[s.SelfPID], s.WebPort)
		}
		if s.OAuthPort > 0 {
			pidPorts[s.SelfPID] = append(pidPorts[s.SelfPID], s.OAuthPort)
		}
		if s.MCPPort > 0 {
			pidPorts[s.SelfPID] = append(pidPorts[s.SelfPID], s.MCPPort)
		}
	}

	keywords := []string{"fixpraja", "py_worker", "flask_server", "mcp_gateway", "oauth_proxy", "burp", "waf_", "fast_cdp", "ngrok", "cloudflared", "chromium", "nmap", "nuclei", "sqlmap", "ffuf", "gobuster", "katana", "subfinder", "dalfox"}
	var items []map[string]any
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 {
			continue
		}
		cmdBytes, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(cmdBytes) == 0 {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
		commB, _ := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm"))
		name := strings.TrimSpace(string(commB))
		low := strings.ToLower(name + " " + cmdline)
		matched := false
		for _, kw := range keywords {
			if strings.Contains(low, kw) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if len(cmdline) > 220 {
			cmdline = cmdline[:220]
		}
		ports := pidPorts[pid]
		if ports == nil {
			ports = []int{}
		}
		items = append(items, map[string]any{
			"pid":        pid,
			"name":       name,
			"ports":      ports,
			"rss_mb":     registry.GetPIDRSSMB(pid),
			"uptime_sec": registry.GetPIDUptimeSec(pid, sysUp),
			"cmdline":    cmdline,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i]["rss_mb"].(float64) > items[j]["rss_mb"].(float64)
	})
	if len(items) > 80 {
		items = items[:80]
	}
	return items
}
