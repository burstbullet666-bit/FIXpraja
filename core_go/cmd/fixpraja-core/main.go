package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fixpraja-core/internal/burp"
	"fixpraja-core/internal/config"
	"fixpraja-core/internal/execrunner"
	"fixpraja-core/internal/license"
	"fixpraja-core/internal/mcp"
	"fixpraja-core/internal/oauth"
	"fixpraja-core/internal/supervisor"
	"fixpraja-core/internal/web"
	"fixpraja-core/internal/workerclient"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: fixpraja-core <serve|status|urls|health> [flags]")
		os.Exit(1)
	}
	sub := os.Args[1]
	cfg := config.Load("")

	switch sub {
	case "serve":
		runServe(cfg, os.Args[2:])
	case "status":
		runStatus(cfg, os.Args[2:])
	case "urls":
		runURLs(cfg, os.Args[2:])
	case "health":
		sup := supervisor.New(cfg, 0, 0, 0, 0)
		runner := execrunner.New(cfg.RootDir)
		worker := workerclient.New(cfg.BindHost(), cfg.GetInt("PY_WORKER_PORT", 8899), cfg.GetRaw("PY_WORKER_KEY"))
		ws := web.New(cfg, sup, runner, worker)
		b, _ := json.MarshalIndent(ws.BuildHealthPayload(), "", "  ")
		fmt.Println(string(b))
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n", sub)
		os.Exit(2)
	}
}

func runServe(cfg *config.Config, args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	bindHost := fs.String("bind", cfg.BindHost(), "Bind host")
	webPort := fs.Int("web-port", cfg.GetInt("HEXSTRIKE_SERVER_PORT", 8888), "Web Control Panel port")
	oauthPort := fs.Int("oauth-port", cfg.GetInt("OAUTH_PROXY_PORT", 8890), "Unified OAuth Discovery + MCP port")
	mcpPort := fs.Int("mcp-port", cfg.GetInt("HEXSTRIKE_MCP_PORT", 8889), "Optional secondary local MCP port (0 to disable)")
	workerPort := fs.Int("worker-port", cfg.GetInt("PY_WORKER_PORT", cfg.GetInt("WAF_BRIDGE_PORT", 8899)), "Python worker port")
	_ = fs.Parse(args)

	// Stage 3 / Fase C Native License Hook
	lic := license.Verify(cfg)
	if !lic.Allowed {
		log.Fatalf("[LICENSE] Blocked by gatekeeper (mode=%s): %s", lic.Mode, lic.Detail)
	}

	sup := supervisor.New(cfg, *webPort, *oauthPort, *mcpPort, *workerPort)
	runner := execrunner.New(cfg.RootDir)
	worker := workerclient.New(*bindHost, *workerPort, cfg.GetRaw("PY_WORKER_KEY"))
	burpCl := burp.New(cfg)
	webSrv := web.New(cfg, sup, runner, worker)

	mcpSrv := mcp.NewServer(
		"fixpraja-core-mcp",
		"2.0.0",
		"FIXpraja v2 Hybrid Go Core MCP (23 sharp lean tools + ARTEX-style stateful py_exec + Burp Suite Pro 10 BApps + Fast-CDP + WAF Hub).",
	)
	mcp.RegisterLeanTools(mcpSrv, cfg, runner, worker, burpCl, webSrv)

	// Unified OAuth + MCP HTTP mux on :8890
	oauthMux := http.NewServeMux()
	oauthAddr := fmt.Sprintf("%s:%d", *bindHost, *oauthPort)
	oauth.RegisterRoutes(oauthMux, oauthAddr)
	oauthMux.Handle("/mcp", mcpSrv)
	oauthMux.Handle("/mcp/", mcpSrv)

	webAddr := fmt.Sprintf("%s:%d", *bindHost, *webPort)
	servers := []*http.Server{
		{Addr: webAddr, Handler: webSrv.Handler(), ReadHeaderTimeout: 15 * time.Second},
		{Addr: oauthAddr, Handler: oauthMux, ReadHeaderTimeout: 15 * time.Second},
	}

	if *mcpPort > 0 && *mcpPort != *oauthPort && *mcpPort != *webPort {
		mcpAddr := fmt.Sprintf("%s:%d", *bindHost, *mcpPort)
		mcpMux := http.NewServeMux()
		oauth.RegisterRoutes(mcpMux, mcpAddr)
		mcpMux.Handle("/mcp", mcpSrv)
		mcpMux.Handle("/mcp/", mcpSrv)
		servers = append(servers, &http.Server{Addr: mcpAddr, Handler: mcpMux, ReadHeaderTimeout: 15 * time.Second})
	}

	errCh := make(chan error, len(servers))
	for _, srv := range servers {
		go func(s *http.Server) {
			log.Printf("[FIXPRAJA-GO] Listening on %s", s.Addr)
			if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("%s: %w", s.Addr, err)
			}
		}(srv)
	}
	log.Printf("[FIXPRAJA-GO] Ready! engine=go | tools=%d (lean) | worker=%s:%d | license=%s",
		len(mcpSrv.ToolNames()), *bindHost, *workerPort, lic.Mode)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("[FIXPRAJA-GO] Signal %v received, shutting down gracefully...", sig)
	case err := <-errCh:
		log.Fatalf("[FIXPRAJA-GO] Server fatal error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
}

func runStatus(cfg *config.Config, args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	sup := supervisor.New(cfg, 0, 0, 0, 0)
	st := sup.StatusAll()
	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println("========================================================================")
	fmt.Println("   FIXpraja SERVICE STATUS (Go Core)")
	fmt.Println("========================================================================")
	for _, sp := range supervisor.Specs {
		info := st[sp.Key]
		state := "OFF"
		if b, _ := info["running"].(bool); b {
			state = "ON "
		}
		port := info["port"].(int)
		portS := fmt.Sprintf(":%d", port)
		pidS := "-"
		if p, ok := info["pid"].(int); ok && p > 0 {
			pidS = fmt.Sprintf("%d", p)
		}
		ramS := "-"
		if r, ok := info["rss_mb"].(float64); ok && r > 0 {
			ramS = fmt.Sprintf("%.1f MB", r)
		}
		fmt.Printf("  [%s] %-11s %-6s PID=%-7s RAM=%-9s %s\n", state, sp.Key, portS, pidS, ramS, sp.Name)
	}
	fmt.Println("========================================================================")
}

func runURLs(cfg *config.Config, args []string) {
	fs := flag.NewFlagSet("urls", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	sup := supervisor.New(cfg, 0, 0, 0, 0)
	t := sup.GetTunnelStatus()
	host := cfg.BindHost()
	links := map[string]any{
		"web_panel":       fmt.Sprintf("ht"+"tp://%s:%d/", host, cfg.GetInt("HEXSTRIKE_SERVER_PORT", 8888)),
		"local_mcp":       fmt.Sprintf("ht"+"tp://%s:%d/mcp", host, cfg.GetInt("OAUTH_PROXY_PORT", 8890)),
		"public_mcp":      t["mcp_url"],
		"public_url":      t["public_url"],
		"tunnel_provider": t["provider"],
		"burp_rest":       fmt.Sprintf("ht"+"tp://%s:%d/v0.1/", host, cfg.GetInt("BURP_REST_API_PORT", 2027)),
		"fast_cdp_mcp":    fmt.Sprintf("ht"+"tp://%s:%d/mcp", host, cfg.GetInt("FAST_CDP_PORT", 3100)),
		"py_worker":       fmt.Sprintf("ht"+"tp://%s:%d/health", host, cfg.GetInt("PY_WORKER_PORT", 8899)),
	}
	if *asJSON {
		b, _ := json.MarshalIndent(links, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println("========================================================================")
	fmt.Println("   FIXpraja ACCESS LINKS & MCP URLS (Go Core)")
	fmt.Println("========================================================================")
	fmt.Printf("  Web Control Panel : %v\n", links["web_panel"])
	fmt.Printf("  Public MCP URL    : %v\n", links["public_mcp"])
	fmt.Printf("  Local MCP (OAuth) : %v\n", links["local_mcp"])
	fmt.Printf("  Burp Pro REST     : %v\n", links["burp_rest"])
	fmt.Printf("  Fast-CDP MCP      : %v\n", links["fast_cdp_mcp"])
	fmt.Printf("  Python Worker     : %v\n", links["py_worker"])
	fmt.Println("========================================================================")
}
