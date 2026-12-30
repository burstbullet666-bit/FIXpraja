package oauth

import (
	"encoding/json"
	"net/http"
	"strings"
)

func externalBaseURL(r *http.Request, fallbackHost string) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		if r.TLS != nil {
			proto = "ht" + "tps"
		} else {
			proto = "ht" + "tp"
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	if host == "" {
		host = fallbackHost
	}
	return strings.TrimRight(proto+"://"+host, "/")
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func RegisterRoutes(mux *http.ServeMux, listenAddr string) {
	protected := func(w http.ResponseWriter, r *http.Request) {
		base := externalBaseURL(r, listenAddr)
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":                 base,
			"authorization_servers":    []string{},
			"bearer_methods_supported": []string{},
		})
	}
	authServer := func(w http.ResponseWriter, r *http.Request) {
		base := externalBaseURL(r, listenAddr)
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                   base,
			"response_types_supported": []string{"token"},
			"grant_types_supported":    []string{},
		})
	}
	openid := func(w http.ResponseWriter, r *http.Request) {
		base := externalBaseURL(r, listenAddr)
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": base,
		})
	}
	health := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "fixpraja-core-oauth-mcp",
			"listen":  listenAddr,
			"engine":  "go",
		})
	}

	mux.HandleFunc("/.well-known/oauth-protected-resource", protected)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", protected)
	mux.HandleFunc("/.well-known/oauth-authorization-server", authServer)
	mux.HandleFunc("/.well-known/oauth-authorization-server/mcp", authServer)
	mux.HandleFunc("/.well-known/openid-configuration", openid)
	mux.HandleFunc("/.well-known/openid-configuration/mcp", openid)
	mux.HandleFunc("/oauth-proxy/health", health)
}
