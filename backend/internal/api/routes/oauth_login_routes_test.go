// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
	"github.com/michielvha/stackweaver/core/queue"
)

func hasRoute(r *gin.Engine, method, path string) bool {
	for _, rt := range r.Routes() {
		if rt.Method == method && rt.Path == path {
			return true
		}
	}
	return false
}

// TestOAuthLoginRoutesUseTheVerifiedClient: given a client verified against a TLS-only Redis, the
// exchange route is registered and consumes codes from that Redis; given nil, no exchange route is.
// Neither case starts another Redis consumer: only the client handed in is used.
func TestOAuthLoginRoutesUseTheVerifiedClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ca := tlstest.NewCA(t, "redis-ca")
	mr, err := miniredis.RunTLS(&tls.Config{Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").TLS}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("starting TLS miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	port, err := strconv.Atoi(mr.Port())
	if err != nil {
		t.Fatalf("parsing port: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := queue.NewRedisQueueFromConfig(ctx, queue.Config{
		Host: mr.Host(), Port: port, TLS: true,
		TLSCAFile: tlstest.WriteFile(t, t.TempDir(), "ca.pem", ca.PEM),
	})
	if err != nil {
		t.Fatalf("connecting the verified client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	// Nothing else may reach a Redis while the routes are set up.
	t.Setenv("REDIS_HOST", "127.0.0.1")
	t.Setenv("REDIS_PORT", "1")

	r := gin.New()
	setupOAuthLoginRoutes(r, client, nil, nil, strings.Repeat("ab", 32), nil)
	if !hasRoute(r, http.MethodPost, "/api/v2/oauth/token") {
		t.Fatal("POST /api/v2/oauth/token is not registered with a verified client")
	}
	if err := mr.Set("oauth:authcode:probe", "not-json"); err != nil {
		t.Fatalf("seeding a code: %v", err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"probe"}, "code_verifier": {"v"}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v2/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Errorf("exchange answered %d %s, want 400 invalid_grant", w.Code, w.Body)
	}
	if mr.Exists("oauth:authcode:probe") {
		t.Error("the exchange did not consume the code from the verified client's Redis")
	}
	if n := mr.TotalConnectionCount(); n != 1 {
		t.Errorf("the TLS Redis saw %d connections, want only the verified client's", n)
	}

	none := gin.New()
	setupOAuthLoginRoutes(none, nil, nil, nil, "", nil)
	for _, rt := range none.Routes() {
		if strings.HasPrefix(rt.Path, "/api/v2/oauth/") {
			t.Errorf("%s %s is registered without a client", rt.Method, rt.Path)
		}
	}
}
