package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func openAPIRequest(t *testing.T, server *httptest.Server, method, path string) (*http.Response, []byte) {
	t.Helper()
	request, _ := http.NewRequest(method, server.URL+path, nil)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response, body
}

// The OpenAPI document is public: GET and HEAD answer 200 JSON without any
// credentials, and every other method gets 405.
func TestOpenAPIDocumentIsPublic(t *testing.T) {
	server := httptest.NewServer(newHostMux(hostHandlers{}))
	defer server.Close()

	response, body := openAPIRequest(t, server, http.MethodGet, "/.well-known/openapi.json")
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("GET: status %d, content type %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	if !bytes.Equal(body, openAPIDocument) {
		t.Fatal("GET did not serve the embedded document")
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || !strings.HasPrefix(doc.OpenAPI, "3.") {
		t.Fatalf("document: openapi %q, err %v", doc.OpenAPI, err)
	}

	response, body = openAPIRequest(t, server, http.MethodHead, "/.well-known/openapi.json")
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || len(body) != 0 {
		t.Fatalf("HEAD: status %d, content type %q, %d body bytes", response.StatusCode, response.Header.Get("Content-Type"), len(body))
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if response, _ := openAPIRequest(t, server, method, "/.well-known/openapi.json"); response.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: status %d, want 405", method, response.StatusCode)
		}
	}
	for _, path := range []string{"/.well-known/openapi.json/", "/.well-known/openapi.jsonx", "/.well-known/", "/openapi.json", "/api/openapi.json", "/docs"} {
		if response, _ := openAPIRequest(t, server, http.MethodGet, path); response.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, response.StatusCode)
		}
	}
}

// Every route on the public listener appears in the OpenAPI document, and
// the document lists no route the listener does not serve.
func TestOpenAPIDocumentCoversRoutes(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, r := range hostRoutes(hostHandlers{}) {
		method, path, ok := strings.Cut(r.pattern, " ")
		if !ok {
			method, path = http.MethodGet, r.pattern
		}
		key := strings.ToLower(method) + " " + path
		registered[key] = true
		if _, ok := doc.Paths[path][strings.ToLower(method)]; !ok {
			t.Errorf("route %s is missing from openapi.json", r.pattern)
		}
	}
	for path, operations := range doc.Paths {
		for method := range operations {
			if !registered[method+" "+path] {
				t.Errorf("openapi.json documents %s %s, which is not routed", strings.ToUpper(method), path)
			}
		}
	}
}
