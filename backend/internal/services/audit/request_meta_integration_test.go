// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package audit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

type storedRequestFields struct {
	Route, IP, UA         *string
	ActorType, AuthMethod *string
	ActorDisplay          *string
	TokenKind             *string
	UserID, TokenID       *string
	Action, ResourceType  string
	Details               *string
	Others                string
}

// recordThrough mounts one route on a Gin engine with the given trusted proxies, records an event with
// RequestMeta from inside it and returns the stored row.
func recordThrough(t *testing.T, db *gorm.DB, trusted []string, prepare func(*http.Request), auth func(*gin.Context)) storedRequestFields {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if err := r.SetTrustedProxies(trusted); err != nil {
		t.Fatal(err)
	}
	action := "meta-" + uuid.NewString()
	rec := svcaudit.New(db)
	r.POST("/api/v2/things/:name", func(c *gin.Context) {
		if auth != nil {
			auth(c)
		}
		ev := coreaudit.Event{Action: action, ResourceType: "thing", Category: coreaudit.CategoryResource, Meta: svcaudit.RequestMeta(c)}
		if err := rec.Record(context.Background(), ev); err != nil {
			t.Errorf("record: %v", err)
		}
		c.Status(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v2/things/a?q=sw-canary-query", nil)
	req.RemoteAddr = "10.0.0.5:4444"
	prepare(req)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status %d", w.Code)
	}
	var row storedRequestFields
	if err := db.Raw(`SELECT route, ip_address AS ip, user_agent AS ua, actor_type, auth_method, actor_display, token_kind,
		user_id::text, token_id::text, action, resource_type, details::text,
		concat_ws('|', resource_id, resource_ref, reason, initiator::text, invocation_id::text, status_code::text) AS others
		FROM public.audit_logs WHERE action = ?`, action).Scan(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

// TestRequestMeta proves the RequestMeta part of AC-13: exactly the route pattern, the client IP Gin
// derives under the trusted-proxy setting and the cleaned user agent are read, nothing else of the
// request is stored, and an absent and an empty user agent stay distinct.
func TestRequestMeta(t *testing.T) {
	_, _, db := migrated(t)
	canary := "sw-canary-" + uuid.NewString()

	withCanaries := func(r *http.Request) {
		r.URL.RawQuery = "q=" + canary
		r.AddCookie(&http.Cookie{Name: "c", Value: canary})
		r.Header.Set("X-Other", canary)
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("Authorization", "Bearer tfe-"+canary)
		r.Header.Set("User-Agent", "stackweaver-test/1.0")
	}

	t.Run("behind a trusted proxy", func(t *testing.T) {
		row := recordThrough(t, db, []string{"10.0.0.0/8"}, withCanaries, nil)
		if row.Route == nil || *row.Route != "/api/v2/things/:name" {
			t.Fatalf("route = %v", row.Route)
		}
		if row.IP == nil || *row.IP != "203.0.113.9" {
			t.Fatalf("ip = %v, want the forwarded client", row.IP)
		}
		if row.UA == nil || *row.UA != "stackweaver-test/1.0" {
			t.Fatalf("user agent = %v", row.UA)
		}
		assertNoCanary(t, row, canary)
	})

	t.Run("behind an untrusted proxy", func(t *testing.T) {
		row := recordThrough(t, db, nil, withCanaries, nil)
		if row.IP == nil || *row.IP != "10.0.0.5" {
			t.Fatalf("ip = %v, want the peer address", row.IP)
		}
		assertNoCanary(t, row, canary)
	})

	t.Run("an absent and an empty user agent", func(t *testing.T) {
		absent := recordThrough(t, db, nil, func(r *http.Request) { r.Header.Del("User-Agent") }, nil)
		if absent.UA != nil {
			t.Fatalf("absent user agent stored as %q, want SQL NULL", *absent.UA)
		}
		empty := recordThrough(t, db, nil, func(r *http.Request) { r.Header["User-Agent"] = []string{""} }, nil)
		if empty.UA == nil || *empty.UA != "" {
			t.Fatalf("empty user agent stored as %v, want the empty string", empty.UA)
		}
	})

	t.Run("a long multibyte user agent is cleaned", func(t *testing.T) {
		url := "https://sw-canary-ua.example/" + uuid.NewString()
		prefix := url + " \x01ok\xff"
		// Pad with 2-byte characters so a 3-byte character straddles byte 512.
		// Cleaned, the prefix is the URL, a space, "ok" and U+FFFD (3 bytes): the control byte goes.
		cleanedPrefix := len(url) + 1 + 2 + 3
		pad := strings.Repeat("é", (511-cleanedPrefix)/2)
		ua := prefix + pad + "日" + strings.Repeat("ü", 800)
		row := recordThrough(t, db, nil, func(r *http.Request) { r.Header.Set("User-Agent", ua) }, nil)
		if row.UA == nil {
			t.Fatal("no user agent stored")
		}
		got := *row.UA
		switch {
		case !strings.HasPrefix(got, url):
			t.Fatalf("the URL canary was not kept: %q", got[:60])
		case strings.ContainsRune(got, '\x01'):
			t.Fatal("the control character was kept")
		case !strings.ContainsRune(got, utf8.RuneError):
			t.Fatal("the invalid byte was not replaced with U+FFFD")
		case len(got) > 512 || !utf8.ValidString(got):
			t.Fatalf("stored %d bytes, valid %v", len(got), utf8.ValidString(got))
		case strings.Contains(got, "日"):
			t.Fatal("the character straddling byte 512 was kept")
		}
	})

	t.Run("a session and a token caller", func(t *testing.T) {
		user := uuid.New()
		session := recordThrough(t, db, nil, withCanaries, func(c *gin.Context) {
			c.Set("auth_method", "session")
			c.Set("user_id", user)
			c.Set("user_email", "zoë@example.com")
		})
		if deref(session.ActorType) != "user" || deref(session.AuthMethod) != "session" || deref(session.ActorDisplay) != "zoë@example.com" || deref(session.UserID) != user.String() {
			t.Fatalf("session attribution: %+v", session)
		}
		key := &models.APIKey{ID: uuid.New(), Name: "ci token", Kind: "user", UserID: &user}
		token := recordThrough(t, db, nil, withCanaries, func(c *gin.Context) {
			c.Set("auth_method", "api_key")
			c.Set("user_id", user)
			c.Set("api_key", key)
		})
		if deref(token.ActorType) != "token" || deref(token.AuthMethod) != "api_key" || deref(token.ActorDisplay) != "ci token" ||
			deref(token.TokenKind) != "user" || deref(token.TokenID) != key.ID.String() || deref(token.UserID) != user.String() {
			t.Fatalf("token attribution: %+v", token)
		}
		assertNoCanary(t, token, canary)
	})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func assertNoCanary(t *testing.T, row storedRequestFields, canary string) {
	t.Helper()
	for _, v := range []*string{row.Route, row.IP, row.UA, row.ActorDisplay, row.Details} {
		if v != nil && strings.Contains(*v, canary) {
			t.Fatalf("a stored field holds the canary: %q", *v)
		}
	}
	if strings.Contains(row.Others, canary) {
		t.Fatalf("a stored field holds the canary: %q", row.Others)
	}
}
