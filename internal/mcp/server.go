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
	"sort"
	"time"

	"github.com/carlos-sarmiento/azima/internal/claims"
	"github.com/carlos-sarmiento/azima/internal/hostusb"
	"github.com/carlos-sarmiento/azima/internal/nebartva"
)

const skillURI = "skill://azima/SKILL.md"

//go:embed skills/azima/SKILL.md
var skill []byte

type Authorizer interface {
	Authorize(ctx context.Context, r *http.Request, body []byte, capability, deviceID string) (nebartva.Decision, int)
	AuthenticateIdentity(ctx context.Context, r *http.Request, body []byte) (nebartva.Decision, int)
}

type Inventory interface {
	Devices() map[string]hostusb.Device
}

type Server struct {
	Auth      Authorizer
	Inventory Inventory
	Claims    *claims.Manager
	Version   string
	Log       *slog.Logger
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

func deviceArg(call toolCall) (string, bool) {
	id, _ := call.Arguments["device_id"].(string)
	return id, hostusb.ValidDeviceID(id) && len(call.Arguments) == 1
}

// capability classifies every executable tool; unknown tools get nothing.
func capability(call toolCall) (cap string, deviceID string, ok bool) {
	switch call.Name {
	case "list_devices":
		return nebartva.CapList, "", len(call.Arguments) == 0
	case "attach_device":
		id, ok := deviceArg(call)
		return nebartva.CapDevice, id, ok
	case "release_device":
		id, ok := deviceArg(call)
		return "", id, ok // identity plus ownership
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
	case "initialize", "tools/list", "skills/list", "resources/read", "ping", "notifications/initialized":
		decision, status = s.Auth.AuthenticateIdentity(r.Context(), r, body)
	case "tools/call":
		cap, deviceID, ok := "", "", false
		if json.Unmarshal(req.Params, &call) == nil {
			cap, deviceID, ok = capability(call)
		}
		if !ok {
			write(w, response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "unknown tool or invalid arguments"}})
			return
		}
		if cap == "" {
			decision, status = s.Auth.AuthenticateIdentity(r.Context(), r, body)
		} else {
			decision, status = s.Auth.Authorize(r.Context(), r, body, cap, deviceID)
		}
		if status == http.StatusForbidden {
			payload, _ := json.Marshal(nebartva.Payload(cap, deviceID))
			http.Error(w, fmt.Sprintf("Nebartva grant required: type %s, payload %s, service %s, scope agent", cap, payload, nebartva.ServiceID), status)
			return
		}
	default:
		http.Error(w, "unsupported request", http.StatusForbidden)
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
		result = map[string]any{"tools": tools()}
	case "skills/list":
		result = skillsList()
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

type deviceView struct {
	hostusb.Device
	Present bool           `json:"present"`
	HeldBy  *claims.Holder `json:"held_by,omitempty"`
}

func (s *Server) call(d nebartva.Decision, call toolCall) (any, error) {
	agent := d.AgentID
	switch call.Name {
	case "list_devices":
		devices := s.Inventory.Devices()
		holders := s.Claims.Holders(agent)
		var out []deviceView
		for id, dev := range devices {
			v := deviceView{Device: dev, Present: true}
			if h, ok := holders[id]; ok {
				v.HeldBy = &h
			}
			out = append(out, v)
		}
		for id, h := range holders {
			if _, ok := devices[id]; !ok {
				h := h
				out = append(out, deviceView{Device: hostusb.Device{ID: id}, HeldBy: &h})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		if out == nil {
			out = []deviceView{}
		}
		return map[string]any{"devices": out}, nil
	case "attach_device":
		id, _ := deviceArg(call)
		if d.ExpiresAt == nil {
			return nil, &toolError{"device grants must be finite"}
		}
		c, err := s.Claims.Claim(agent, id, d.GrantID, *d.ExpiresAt)
		var held *claims.HeldError
		switch {
		case errors.As(err, &held):
			return nil, &toolError{held.Error() + ". Ask that agent to call release_device, or pick another device."}
		case errors.Is(err, claims.ErrNotPresent), errors.Is(err, claims.ErrGrantExpired):
			return nil, &toolError{err.Error()}
		case err != nil:
			return nil, err
		}
		return map[string]any{
			"device_id":        id,
			"grant_expires_at": c.GrantExpiresAt.UTC().Format(time.RFC3339),
			"workbench":        fmt.Sprintf("Your workbench attaches the device within seconds. Run `azima status` in your workbench to see its tty (also linked at /run/azima/dev/%s/).", id),
		}, nil
	case "release_device":
		id, _ := deviceArg(call)
		if err := s.Claims.Release(agent, id); err != nil {
			return nil, &toolError{err.Error()}
		}
		return map[string]any{"device_id": id, "released": true, "note": "Your Nebartva grant is unchanged; attach_device works again until it expires. Release the grant itself with Nebartva release_grant when you no longer need it."}, nil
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

func tools() []map[string]any {
	device := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"device_id"},
		"properties": map[string]any{"device_id": map[string]any{"type": "string", "description": "device_id from list_devices"}},
	}
	return []map[string]any{
		{"name": "list_devices", "description": "List USB devices the Azima host can lend, including devices held by other agents (held_by). Needs a usb.list grant.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}},
		{"name": "attach_device", "description": "Claim a device and attach it to your workbench. Needs a finite usb.device grant for that device (5 minutes to 72 hours). While the grant lasts you may attach and release as often as you like.", "inputSchema": device},
		{"name": "release_device", "description": "Detach a device you hold and let other agents claim it. Does not release your Nebartva grant.", "inputSchema": device},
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
