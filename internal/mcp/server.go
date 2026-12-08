// Package mcp serves Azima's MCP tools over plain JSON-RPC HTTP (hand-rolled,
// no SDK). Every call is authenticated by Nebartva; tools that
// touch devices additionally require a grant.
package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/hostusb"
	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

const skillURI = "skill://azima/SKILL.md"

//go:embed skills/azima/SKILL.md
var skill []byte

type Authorizer interface {
	Authorize(ctx context.Context, r *http.Request, body []byte, capability, port string) (nebartva.Decision, int)
	AuthenticateIdentity(ctx context.Context, r *http.Request, body []byte) (nebartva.Decision, int)
}

type Inventory interface {
	Devices() map[string]hostusb.Device
}

type Server struct {
	Auth      Authorizer
	Inventory Inventory
	Claims    *claims.Manager
	// Ports lists the configured port names in display order.
	Ports   []string
	Version string
	Log     *slog.Logger
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCall struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// toolError carries a message that is safe to show the agent.
type toolError struct{ msg string }

func (e *toolError) Error() string { return e.msg }

func write(w http.ResponseWriter, v response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) portArg(call toolCall) (string, bool) {
	port, _ := call.Arguments["port"].(string)
	return port, len(call.Arguments) == 1 && slices.Contains(s.Ports, port)
}

// capability classifies every executable tool; unknown tools get nothing.
func (s *Server) capability(call toolCall) (cap string, port string, ok bool) {
	switch call.Name {
	case "list_ports":
		return nebartva.CapList, "", len(call.Arguments) == 0
	case "attach_port":
		port, ok := s.portArg(call)
		return nebartva.CapPort, port, ok
	case "release_port":
		port, ok := s.portArg(call)
		return "", port, ok // identity plus ownership
	}
	return "", "", false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "invalid request body", http.StatusRequestEntityTooLarge)
		return
	}
	var req request
	if !singleEnvelope(body) || json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" {
		write(w, response{JSONRPC: "2.0", Error: &rpcError{Code: -32600, Message: "invalid request"}})
		return
	}
	var decision nebartva.Decision
	var status int
	var call toolCall
	switch req.Method {
	// server/discover is the MCP 2026-07-28 connection probe. It returns the
	// same metadata as initialize and clients treat a 401/403 on it as a fatal
	// connect error, so it needs identity only. Azima does not implement it;
	// the dispatcher answers method-not-found and clients fall back to
	// initialize.
	//
	// Listing needs identity only, so a gateway can list Azima under
	// its own identity without a grant.
	case "initialize", "server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list", "skills/list", "resources/read", "ping", "notifications/initialized":
		decision, status = s.Auth.AuthenticateIdentity(r.Context(), r, body)
	case "tools/call":
		cap, port, ok := "", "", false
		if json.Unmarshal(req.Params, &call) == nil {
			cap, port, ok = s.capability(call)
		}
		if !ok {
			msg := "unknown tool or invalid arguments"
			if call.Name == "attach_port" || call.Name == "release_port" {
				msg = "unknown port; the Azima host's ports are " + strings.Join(s.Ports, ", ")
			}
			write(w, response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: msg}})
			return
		}
		if cap == "" {
			decision, status = s.Auth.AuthenticateIdentity(r.Context(), r, body)
		} else {
			decision, status = s.Auth.Authorize(r.Context(), r, body, cap, port)
		}
		if status == http.StatusForbidden && !decision.ServiceIdentity {
			payload, _ := json.Marshal(nebartva.Payload(cap, port))
			hint := fmt.Sprintf("Nebartva grant required: type %s, payload %s, service %s, scope %s", cap, payload, nebartva.ServiceID, nebartva.ScopeFor(cap))
			if cap == nebartva.CapPort {
				hint += ", standing false"
			}
			http.Error(w, hint, status)
			return
		}
	default:
		http.Error(w, "unsupported request", http.StatusForbidden)
		return
	}
	// A Nebartva service identity is refused on the MCP path before any grant
	// check (403 service_identity_http_only), and no grant makes it right: MCP
	// is for agents, and a service identity calls the host's HTTP API. Name
	// that instead of the generic status text or a grant hint.
	if status == http.StatusForbidden && decision.ServiceIdentity {
		http.Error(w, "a Nebartva service identity calls Azima's HTTP API, not MCP", status)
		return
	}
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted) // notification
		return
	}
	var result any
	switch req.Method {
	case "ping":
		result = map[string]any{}
	case "initialize":
		result = s.initialize(req.Params)
	case "tools/list":
		result = map[string]any{"tools": s.tools()}
	case "skills/list":
		result = skillsList()
	// Azima has no prompts and serves its skill through skills/list.
	case "prompts/list":
		result = map[string]any{"prompts": []any{}}
	case "resources/list":
		result = map[string]any{"resources": []any{}}
	case "resources/templates/list":
		result = map[string]any{"resourceTemplates": []any{}}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(req.Params, &p) != nil || p.URI != skillURI {
			write(w, response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "unknown resource"}})
			return
		}
		result = map[string]any{"contents": []map[string]any{{"uri": skillURI, "mimeType": "text/markdown", "text": string(skill)}}}
	case "tools/call":
		value, err := s.call(decision, call)
		if err != nil {
			msg := "internal error"
			var te *toolError
			if errors.As(err, &te) {
				msg = te.msg
			} else {
				s.Log.Error("tool call", "tool", call.Name, "agent", decision.AgentID, "error", err)
			}
			write(w, response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": msg}}}})
			return
		}
		b, _ := json.MarshalIndent(value, "", "  ")
		result = map[string]any{"content": []map[string]string{{"type": "text", "text": string(b)}}, "structuredContent": value}
	default:
		write(w, response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}})
		return
	}
	write(w, response{JSONRPC: "2.0", ID: req.ID, Result: result})
}

type portView struct {
	Port    string           `json:"port"`
	Devices []hostusb.Device `json:"devices"`
	HeldBy  *claims.Holder   `json:"held_by,omitempty"`
}

func (s *Server) call(d nebartva.Decision, call toolCall) (any, error) {
	agent := d.AgentID
	switch call.Name {
	case "list_ports":
		devices := s.Inventory.Devices()
		holders := s.Claims.Holders(agent)
		out := make([]portView, 0, len(s.Ports))
		for _, port := range s.Ports {
			v := portView{Port: port, Devices: []hostusb.Device{}}
			for _, dev := range devices {
				if dev.Port == port {
					v.Devices = append(v.Devices, dev)
				}
			}
			sort.Slice(v.Devices, func(i, j int) bool { return v.Devices[i].BusID < v.Devices[j].BusID })
			if h, ok := holders[port]; ok {
				v.HeldBy = &h
			}
			out = append(out, v)
		}
		return map[string]any{"ports": out}, nil
	case "attach_port":
		port, _ := s.portArg(call)
		var expiresAt time.Time // zero: a standing grant Nebartva chose to honor
		if d.ExpiresAt != nil {
			expiresAt = *d.ExpiresAt
		}
		c, err := s.Claims.Claim(agent, port, d.GrantID, expiresAt)
		var held *claims.HeldError
		switch {
		case errors.As(err, &held):
			return nil, &toolError{held.Error() + ". Ask that agent to call release_port, or pick another port."}
		case errors.Is(err, claims.ErrUnknownPort), errors.Is(err, claims.ErrGrantExpired):
			return nil, &toolError{err.Error()}
		case err != nil:
			return nil, err
		}
		var grantExpiresAt any // null for a standing grant
		if !c.GrantExpiresAt.IsZero() {
			grantExpiresAt = c.GrantExpiresAt.UTC().Format(time.RFC3339)
		}
		return map[string]any{
			"port":             port,
			"grant_expires_at": grantExpiresAt,
			"workbench":        fmt.Sprintf("Your workbench attaches everything on the %s port within seconds, including devices plugged in later. Run `workbench status` to see each device's tty (for example /dev/ttyACM0; also linked at /run/azima/dev/%s/).", port, port),
		}, nil
	case "release_port":
		port, _ := s.portArg(call)
		if err := s.Claims.Release(agent, port); err != nil {
			return nil, &toolError{err.Error()}
		}
		return map[string]any{"port": port, "released": true, "note": "Your Nebartva grant is unchanged; attach_port works again until it expires. Release the grant itself with Nebartva release_grant when you no longer need it."}, nil
	}
	return nil, &toolError{"unknown tool"}
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	version := "2025-03-26"
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools":      map[string]any{"listChanged": false},
			"resources":  map[string]any{"listChanged": false},
			"extensions": map[string]any{"io.modelcontextprotocol/skills": map[string]any{}},
		},
		"serverInfo": map[string]any{"name": "azima", "version": s.Version},
	}
}

func skillsList() map[string]any {
	digest := sha256.Sum256(skill)
	return map[string]any{
		"resultType": "complete",
		"skills": []map[string]any{{
			"uri":         skillURI,
			"frontmatter": map[string]any{"name": "azima", "description": "Borrow physical USB devices (boards, serial adapters, probes) from the Azima host into your workbench, and use your workbench to build, flash, and talk to them."},
			"resources":   []map[string]any{{"uri": skillURI, "digest": fmt.Sprintf("sha256:%x", digest), "size": len(skill)}},
		}},
	}
}

func (s *Server) tools() []map[string]any {
	port := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"port"},
		"properties": map[string]any{"port": map[string]any{"type": "string", "enum": s.Ports, "description": "port name from list_ports"}},
	}
	return []map[string]any{
		{"name": "list_ports", "description": "List the Azima host's USB ports, the devices plugged into each, and who holds them (held_by). Needs a usb.list grant.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}},
		{"name": "attach_port", "description": "Claim a USB port and attach everything plugged into it (now or later, including devices behind a hub) to your workbench. Needs a usb.port grant for that port, requested with scope session, standing false, and ttl_seconds 300 to 259200 (5 minutes to 72 hours). While the grant lasts you may attach and release as often as you like.", "inputSchema": port},
		{"name": "release_port", "description": "Detach a port you hold and let other agents claim it. Does not release your Nebartva grant.", "inputSchema": port},
	}
}

// singleEnvelope rejects duplicate keys, batches, and trailing JSON.
func singleEnvelope(body []byte) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		token, err = d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	return d.Decode(new(any)) == io.EOF
}
