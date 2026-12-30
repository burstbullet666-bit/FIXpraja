package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
)

type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Handler     func(args map[string]any) (any, error) `json:"-"`
}

type Server struct {
	Name         string
	Version      string
	Instructions string
	mu           sync.RWMutex
	tools        map[string]ToolDef
}

func NewServer(name, version, instructions string) *Server {
	return &Server{
		Name:         name,
		Version:      version,
		Instructions: instructions,
		tools:        make(map[string]ToolDef),
	}
}

func (s *Server) Register(t ToolDef) {
	s.mu.Lock()
	s.tools[t.Name] = t
	s.mu.Unlock()
}

func (s *Server) ToolNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.tools))
	for k := range s.tools {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

func setMCPHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version")
}

func writeRPC(w http.ResponseWriter, status int, payload any) {
	setMCPHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setMCPHeaders(w)
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodGet:
		writeRPC(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"server":  s.Name,
			"version": s.Version,
			"tools":   len(s.tools),
			"mode":    "streamable-http-stateless",
		})
		return
	case http.MethodPost:
		// proceed
	default:
		writeRPC(w, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed"})
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil {
		writeRPC(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "Failed to read body"}})
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPC(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "Parse error: " + err.Error()}})
		return
	}

	// JSON-RPC notifications (no id) -> 202 Accepted
	if req.ID == nil && (req.Method == "notifications/initialized" || req.Method == "notifications/cancelled") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		protoVer := "2025-03-26"
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &initParams) == nil && initParams.ProtocolVersion != "" {
			protoVer = initParams.ProtocolVersion
		}
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    s.Name,
					"version": s.Version,
				},
				"instructions": s.Instructions,
			},
		})
		return

	case "ping":
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
		return

	case "tools/list":
		names := s.ToolNames()
		s.mu.RLock()
		list := make([]ToolDef, 0, len(names))
		for _, n := range names {
			list = append(list, s.tools[n])
		}
		s.mu.RUnlock()
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": list},
		})
		return

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "Invalid params: " + err.Error()}})
			return
		}
		s.mu.RLock()
		tool, exists := s.tools[params.Name]
		s.mu.RUnlock()
		if !exists {
			writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: fmt.Sprintf("Unknown tool: %s", params.Name)}})
			return
		}
		args := params.Arguments
		if args == nil {
			args = map[string]any{}
		}
		res, callErr := tool.Handler(args)
		if callErr != nil {
			writeRPC(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]any{{"type": "text", "text": callErr.Error()}},
					"isError": true,
				},
			})
			return
		}
		resBytes, _ := json.MarshalIndent(res, "", "  ")
		out := map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(resBytes)}},
			"isError": false,
		}
		if m, ok := res.(map[string]any); ok {
			out["structuredContent"] = map[string]any{"result": m}
		}
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: out})
		return

	default:
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		})
	}
}
