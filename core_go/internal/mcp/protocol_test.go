package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMCPProtocolFlow(t *testing.T) {
	srv := NewServer("test-mcp", "2.0.0", "instructions")
	srv.Register(ToolDef{
		Name:        "echo_tool",
		Description: "Echo input",
		InputSchema: schema(map[string]any{"msg": prop("string", "message", nil)}, "msg"),
		Handler: func(args map[string]any) (any, error) {
			return map[string]any{"echo": argStr(args, "msg", "")}, nil
		},
	})

	post := func(body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// initialize
	rec := post(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-03-26"}})
	if rec.Code != 200 || rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("init failed: code=%d hdr=%v", rec.Code, rec.Header())
	}

	// notification
	rec = post(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if rec.Code != 202 {
		t.Fatalf("expected 202 for notification, got %d", rec.Code)
	}

	// tools/list
	rec = post(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	var listResp struct {
		Result struct {
			Tools []ToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil || len(listResp.Result.Tools) != 1 {
		t.Fatalf("tools/list failed: %s", rec.Body.String())
	}

	// tools/call
	rec = post(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "echo_tool", "arguments": map[string]any{"msg": "hello"}},
	})
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("hello")) {
		t.Fatalf("tools/call failed: %s", rec.Body.String())
	}
}
