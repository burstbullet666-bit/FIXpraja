package workerclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Client struct {
	BaseURL string
	Key     string
	HTTP    *http.Client
}

func New(host string, port int, key string) *Client {
	return &Client{
		BaseURL: fmt.Sprintf("ht"+"tp://%s:%d", host, port),
		Key:     key,
		HTTP: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}
}

func (c *Client) DoJSON(method, path string, body any, timeout time.Duration) (int, map[string]any, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Key != "" {
		req.Header.Set("X-Worker-Key", c.Key)
	}
	client := c.HTTP
	if timeout > 0 && timeout != c.HTTP.Timeout {
		cl := *c.HTTP
		cl.Timeout = timeout
		client = &cl
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	out := make(map[string]any)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			out["raw"] = string(raw)
		}
	}
	return resp.StatusCode, out, nil
}

func (c *Client) Health() (map[string]any, bool) {
	st, data, err := c.DoJSON("GET", "/health", nil, 3*time.Second)
	if err != nil || st >= 400 {
		return nil, false
	}
	return data, true
}

func (c *Client) PyExec(code, sessionID string, useBurpProxy, reset bool, timeout int) map[string]any {
	if timeout <= 0 {
		timeout = 60
	}
	st, data, err := c.DoJSON("POST", "/py/exec", map[string]any{
		"code":           code,
		"session_id":     sessionID,
		"use_burp_proxy": useBurpProxy,
		"reset":          reset,
		"timeout":        timeout,
	}, time.Duration(timeout+10)*time.Second)
	if err != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("py-worker unreachable (%s): %v", c.BaseURL, err)}
	}
	if st >= 400 && data["error"] == nil {
		data["error"] = fmt.Sprintf("py-worker HTTP %d", st)
	}
	return data
}

func (c *Client) RunWafFlow(targetURL, mode, provider string) map[string]any {
	st, data, err := c.DoJSON("POST", "/run", map[string]any{
		"url":      targetURL,
		"mode":     mode,
		"provider": provider,
	}, 115*time.Second)
	if err != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("py-worker WAF error: %v", err)}
	}
	if _, hasOK := data["ok"]; !hasOK {
		if results, ok := data["results"].([]any); ok {
			anyOK := false
			for _, item := range results {
				if m, ok2 := item.(map[string]any); ok2 {
					if b, ok3 := m["ok"].(bool); ok3 && b {
						anyOK = true
						break
					}
				}
			}
			data["ok"] = anyOK
		} else {
			data["ok"] = st < 400
		}
	}
	return data
}

func (c *Client) ExportSession(domain string) map[string]any {
	st, data, err := c.DoJSON("POST", "/export-session", map[string]any{
		"domain": domain,
	}, 30*time.Second)
	if err != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("py-worker export-session error: %v", err)}
	}
	if st >= 400 && data["error"] == nil {
		data["error"] = fmt.Sprintf("HTTP %d", st)
	}
	return data
}
