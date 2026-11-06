package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
)

// openAPIPath serves the host's OpenAPI document publicly, without
// credentials, at this exact path only.
const openAPIPath = "/.well-known/openapi.json"

//go:embed openapi.json
var openAPIDocument []byte

// hostHandlers are the handlers behind the host's public HTTP listener.
type hostHandlers struct {
	MCP         http.Handler
	State       http.Handler
	Validate    http.Handler
	Revocations http.Handler
}

type route struct {
	pattern string
	handler http.Handler
}

// hostRoutes lists every route on the public HTTP listener. The OpenAPI
// document must describe each of them.
func hostRoutes(h hostHandlers) []route {
	orNotFound := func(handler http.Handler) http.Handler {
		if handler == nil {
			return http.NotFoundHandler()
		}
		return handler
	}
	return []route{
		{"POST /mcp", orNotFound(h.MCP)},
		{"GET /v1/workbench/state", orNotFound(h.State)},
		// Nebartva's grant validation callback and revocation push.
		{"POST /.well-known/nebartva/validate", orNotFound(h.Validate)},
		{"POST /.well-known/nebartva/revocations", orNotFound(h.Revocations)},
		{"GET /health", http.HandlerFunc(serveHealth)},
		{openAPIPath, http.HandlerFunc(serveOpenAPI)},
	}
}

func newHostMux(h hostHandlers) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range hostRoutes(h) {
		mux.Handle(r.pattern, r.handler)
	}
	return mux
}

func serveHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "azima", "version": version})
}

// serveOpenAPI answers GET and HEAD; the pattern has no method so every
// other method gets 405 here rather than falling through.
func serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodGet {
		w.Write(openAPIDocument)
	}
}
