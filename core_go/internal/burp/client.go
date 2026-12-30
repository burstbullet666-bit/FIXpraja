package burp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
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

type Client struct {
	Cfg        *config.Config
	Host       string
	RestPort   int
	ProxyPort  int
	ExtPort    int
	OmniPort   int
	HTTP       *http.Client
	DirectHTTP *http.Client
	ProxyHTTP  *http.Client
}

func New(cfg *config.Config) *Client {
	host := cfg.Get("BURP_HOST", cfg.BindHost())
	proxyPort := cfg.GetInt("BURP_PROXY_PORT", 8080)
	proxyURL, _ := url.Parse(fmt.Sprintf("ht"+"tp://%s:%d", host, proxyPort))

	noRedirect := func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{
		Cfg:       cfg,
		Host:      host,
		RestPort:  cfg.GetInt("BURP_REST_API_PORT", 2027),
		ProxyPort: proxyPort,
		ExtPort:   cfg.GetInt("BURP_EXT_PORT", 8089),
		OmniPort:  cfg.GetInt("BURP_OMNI_PORT", 8091),
		HTTP: &http.Client{
			Timeout: 25 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     30 * time.Second,
			},
		},
		DirectHTTP: &http.Client{
			Timeout:       25 * time.Second,
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     30 * time.Second,
			},
		},
		ProxyHTTP: &http.Client{
			Timeout:       25 * time.Second,
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				Proxy:               http.ProxyURL(proxyURL),
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     30 * time.Second,
			},
		},
	}
}

func (c *Client) extBase() string  { return fmt.Sprintf("ht"+"tp://%s:%d", c.Host, c.ExtPort) }
func (c *Client) restBase() string { return fmt.Sprintf("ht"+"tp://%s:%d/v0.1", c.Host, c.RestPort) }
func (c *Client) omniBase() string { return fmt.Sprintf("ht"+"tp://%s:%d", c.Host, c.OmniPort) }

func (c *Client) httpJSON(method, targetURL string, body any, timeout time.Duration) map[string]any {
	var br io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		br = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), targetURL, br)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	var parsed any
	if len(bytes.TrimSpace(raw)) == 0 {
		parsed = map[string]any{}
	} else if err := json.Unmarshal(raw, &parsed); err != nil {
		s := string(raw)
		if len(s) > 4000 {
			s = s[:4000]
		}
		parsed = map[string]any{"raw": s}
	}
	if resp.StatusCode >= 400 {
		return map[string]any{"ok": false, "status": resp.StatusCode, "error": parsed}
	}
	return map[string]any{"ok": true, "status": resp.StatusCode, "data": parsed}
}

func (c *Client) ListInstalledBApps() []map[string]any {
	sf := filepath.Join(c.Cfg.BurpDir, "bapps_state.json")
	b, err := os.ReadFile(sf)
	if err != nil {
		return []map[string]any{}
	}
	raw := make(map[string]map[string]any)
	if err := json.Unmarshal(b, &raw); err != nil {
		return []map[string]any{}
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		m := make(map[string]any, len(raw[k])+1)
		for mk, mv := range raw[k] {
			m[mk] = mv
		}
		jp, _ := m["jar_path"].(string)
		_, err := os.Stat(jp)
		m["exists"] = jp != "" && err == nil
		out = append(out, m)
	}
	return out
}

func (c *Client) Status() map[string]any {
	restUp := registry.CheckTCP(c.Host, c.RestPort, 500*time.Millisecond)
	proxyUp := registry.CheckTCP(c.Host, c.ProxyPort, 500*time.Millisecond)
	extH := map[string]any{"ok": false}
	if registry.CheckTCP(c.Host, c.ExtPort, 500*time.Millisecond) {
		extH = c.httpJSON("GET", c.extBase()+"/health", nil, 4*time.Second)
	}
	omniH := map[string]any{"ok": false}
	if registry.CheckTCP(c.Host, c.OmniPort, 500*time.Millisecond) {
		omniH = c.httpJSON("GET", c.omniBase()+"/health", nil, 4*time.Second)
	}
	bapps := c.ListInstalledBApps()
	enabled := make([]string, 0, len(bapps))
	for _, b := range bapps {
		en, _ := b["enabled"].(bool)
		ex, _ := b["exists"].(bool)
		if en && ex {
			if name, ok := b["name"].(string); ok {
				enabled = append(enabled, name)
			}
		}
	}
	return map[string]any{
		"rest_api_2027":         restUp,
		"proxy_8080":            proxyUp,
		"rest_extension_8089":   extH["ok"],
		"omnibridge_8091":       omniH["ok"],
		"rest_ext_info":         extH["data"],
		"omnibridge_info":       omniH["data"],
		"bapps_enabled":         enabled,
		"bapps_total_installed": len(bapps),
	}
}

func (c *Client) ProxyHistory(limit int, hostFilter, methodFilter, statusFilter string, entryID int) map[string]any {
	if entryID > 0 {
		return c.httpJSON("GET", fmt.Sprintf("%s/proxy/history/%d", c.extBase(), entryID), nil, 15*time.Second)
	}
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if hostFilter != "" {
		q.Set("host", hostFilter)
	}
	if methodFilter != "" {
		q.Set("method", strings.ToUpper(methodFilter))
	}
	if statusFilter != "" {
		q.Set("status", statusFilter)
	}
	return c.httpJSON("GET", c.extBase()+"/proxy/history?"+q.Encode(), nil, 18*time.Second)
}

func (c *Client) Repeater(targetURL, method string, headers map[string]string, body string, useBurpProxy bool) map[string]any {
	if method == "" {
		method = "GET"
	}
	cl := c.DirectHTTP
	routedProxy := false
	if useBurpProxy && registry.CheckTCP(c.Host, c.ProxyPort, 400*time.Millisecond) {
		cl = c.ProxyHTTP
		routedProxy = true
	}
	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), targetURL, br)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	respHdrs := make(map[string]string, len(resp.Header))
	for k, v := range resp.Header {
		respHdrs[k] = strings.Join(v, ", ")
	}
	preview := string(raw)
	if len(preview) > 8000 {
		preview = preview[:8000]
	}
	return map[string]any{
		"ok":                    true,
		"routed_via_burp_proxy": routedProxy,
		"status_code":           resp.StatusCode,
		"elapsed_ms":            math.Round(float64(time.Since(t0).Microseconds())/100.0) / 10.0,
		"headers":               respHdrs,
		"body_length":           len(raw),
		"body_preview":          preview,
	}
}

func (c *Client) Scan(action, targetURL, taskID, scanType string) map[string]any {
	act := strings.ToLower(strings.TrimSpace(action))
	if strings.ToLower(scanType) == "native" {
		switch act {
		case "start", "crawl", "audit":
			return c.httpJSON("POST", c.restBase()+"/scan", map[string]any{"urls": []string{targetURL}}, 20*time.Second)
		case "status", "issues":
			if taskID != "" {
				return c.httpJSON("GET", c.restBase()+"/scan/"+url.PathEscape(taskID), nil, 20*time.Second)
			}
		}
		return c.httpJSON("GET", c.restBase()+"/knowledge_base/issue_definitions", nil, 20*time.Second)
	}
	switch act {
	case "crawl":
		return c.httpJSON("POST", c.extBase()+"/scanner/crawl", map[string]any{"url": targetURL, "config": map[string]any{}}, 20*time.Second)
	case "audit", "start":
		return c.httpJSON("POST", c.extBase()+"/scanner/audit", map[string]any{"url": targetURL, "config": map[string]any{}}, 20*time.Second)
	case "status":
		if taskID != "" {
			return c.httpJSON("GET", c.extBase()+"/scanner/"+url.PathEscape(taskID)+"/status", nil, 12*time.Second)
		}
	case "issues":
		if taskID != "" {
			return c.httpJSON("GET", c.extBase()+"/scanner/"+url.PathEscape(taskID)+"/issues", nil, 15*time.Second)
		}
	case "stop":
		if taskID != "" {
			return c.httpJSON("POST", c.extBase()+"/scanner/"+url.PathEscape(taskID)+"/stop", map[string]any{}, 12*time.Second)
		}
	case "quick_cors":
		return c.httpJSON("POST", c.extBase()+"/scan/cors", map[string]any{"url": targetURL, "method": "GET"}, 25*time.Second)
	case "quick_headers":
		return c.httpJSON("POST", c.extBase()+"/scan/headers", map[string]any{"url": targetURL, "method": "GET"}, 25*time.Second)
	case "quick_auth_bypass":
		return c.httpJSON("POST", c.extBase()+"/scan/auth-bypass", map[string]any{"url": targetURL, "method": "GET"}, 25*time.Second)
	case "quick_idor":
		return c.httpJSON("POST", c.extBase()+"/scan/idor", map[string]any{"url": targetURL, "method": "GET"}, 25*time.Second)
	case "extract_endpoints":
		return c.httpJSON("POST", c.extBase()+"/utils/extract-endpoints", map[string]any{"url": targetURL}, 25*time.Second)
	}
	return map[string]any{"ok": false, "error": fmt.Sprintf("Unsupported action '%s' (need task_id for status/issues/stop)", action)}
}

func (c *Client) Collaborator(action string, count int, collabID string) map[string]any {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "generate" {
		if count > 1 {
			if count > 20 {
				count = 20
			}
			return c.httpJSON("POST", c.extBase()+"/collaborator/generate/batch", map[string]any{"count": count}, 12*time.Second)
		}
		return c.httpJSON("POST", c.extBase()+"/collaborator/generate", map[string]any{}, 12*time.Second)
	}
	if act == "poll" {
		ep := "/collaborator/poll"
		if strings.TrimSpace(collabID) != "" {
			ep += "/" + url.PathEscape(strings.TrimSpace(collabID))
		}
		return c.httpJSON("GET", c.extBase()+ep, nil, 15*time.Second)
	}
	return map[string]any{"ok": false, "error": "action must be 'generate' or 'poll'"}
}

func (c *Client) Scope(action, targetURL string) map[string]any {
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "add":
		return c.httpJSON("POST", c.extBase()+"/target/scope/add", map[string]any{"url": targetURL}, 10*time.Second)
	case "remove":
		return c.httpJSON("POST", c.extBase()+"/target/scope/remove", map[string]any{"url": targetURL}, 10*time.Second)
	case "check":
		return c.httpJSON("GET", c.extBase()+"/target/scope/check?url="+url.QueryEscape(targetURL), nil, 10*time.Second)
	default:
		return map[string]any{"ok": false, "error": "action must be 'add', 'remove', or 'check'"}
	}
}

func (c *Client) runBAppManager(args ...string) map[string]any {
	py := filepath.Join(c.Cfg.RootDir, ".venv-waf", "bin", "python")
	if _, err := os.Stat(py); err != nil {
		py = filepath.Join(c.Cfg.RootDir, ".venv-core", "bin", "python")
	}
	if _, err := os.Stat(py); err != nil {
		py = "python3"
	}
	script := filepath.Join(c.Cfg.RootDir, "modules", "burp", "bapp_manager.py")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, append([]string{script}, args...)...)
	cmd.Dir = c.Cfg.RootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error(), "output": string(out)}
	}
	var parsed any
	if err := json.Unmarshal(out, &parsed); err != nil {
		return map[string]any{"ok": true, "raw": string(out)}
	}
	if m, ok := parsed.(map[string]any); ok {
		return m
	}
	return map[string]any{"ok": true, "items": parsed}
}

func (c *Client) BApps(action, query string, enabled bool) map[string]any {
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "list":
		items := c.ListInstalledBApps()
		return map[string]any{"ok": true, "count": len(items), "bapps": items}
	case "live_loaded":
		return c.httpJSON("GET", c.omniBase()+"/extensions/all", nil, 10*time.Second)
	case "search":
		res := c.runBAppManager("search", query, "--type", "java", "--limit", "25")
		if items, ok := res["items"].([]any); ok {
			return map[string]any{"ok": true, "count": len(items), "matches": items}
		}
		return res
	case "install":
		return c.runBAppManager("install", query)
	case "install_pack":
		return c.runBAppManager("install-pack")
	case "toggle":
		if enabled {
			return c.runBAppManager("toggle", query)
		}
		return c.runBAppManager("toggle", query, "--disable")
	default:
		return map[string]any{"ok": false, "error": fmt.Sprintf("Unknown action '%s'", action)}
	}
}
