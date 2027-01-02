// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCSPMiddleware_SetsHeaderAndDelegates verifies cspMiddleware stamps the
// policy on every response and still lets the wrapped handler run and write
// its own body.
func TestCSPMiddleware_SetsHeaderAndDelegates(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("body"))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	cspMiddleware(next).ServeHTTP(rec, req)

	assert.True(t, called, "the wrapped handler must still run")
	assert.Equal(t, ContentSecurityPolicy, rec.Header().Get("Content-Security-Policy"))
	assert.Equal(t, http.StatusTeapot, rec.Code)
	assert.Equal(t, "body", rec.Body.String())
}

// TestCSPMiddleware_AppliesEvenWhenNextWritesNoHeader verifies the CSP
// header is present even for a handler that never calls WriteHeader
// explicitly (the common case: an asset server that just writes a body).
func TestCSPMiddleware_AppliesEvenWhenNextWritesNoHeader(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("asset"))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	cspAssetServerMiddleware(next).ServeHTTP(rec, req)

	assert.Equal(t, ContentSecurityPolicy, rec.Header().Get("Content-Security-Policy"))
	assert.Equal(t, "asset", rec.Body.String())
}

// TestContentSecurityPolicy_PartsFromTheProgramOnly verifies that each kind
// of part the window loads comes from the program itself, that the policy
// allows beyond that only what a screen needs, and that the page carries the
// same policy as the header.
func TestContentSecurityPolicy_PartsFromTheProgramOnly(t *testing.T) {
	got := map[string][]string{}
	for _, directive := range strings.Split(ContentSecurityPolicy, ";") {
		fields := strings.Fields(directive)
		require.NotEmpty(t, fields, "the policy has an empty directive")
		require.NotContains(t, got, fields[0], "a browser ignores a directive's second occurrence")
		got[fields[0]] = fields[1:]
	}

	want := map[string][]string{
		"default-src": {"'self'"},
		"script-src":  {"'self'"},
		"style-src":   {"'self'", "'unsafe-inline'"},
		"img-src":     {"'self'", "data:"},
		"font-src":    {"'self'"},
		"connect-src": {"'self'", "ws://127.0.0.1:*"},
		"frame-src":   {"'self'", "about:", "data:"},
		"object-src":  {"'none'"},
		"base-uri":    {"'self'"},
	}
	assert.Equal(t, want, got)

	page, err := os.ReadFile(filepath.Join("..", "..", "frontend", "index.html"))
	require.NoError(t, err)
	assert.Contains(t, string(page),
		`<meta http-equiv="Content-Security-Policy" content="`+ContentSecurityPolicy+`" />`,
		"frontend/index.html must carry the same policy")
}
