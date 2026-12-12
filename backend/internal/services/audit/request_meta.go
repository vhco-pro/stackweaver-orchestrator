// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package audit

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
)

// maxUserAgentBytes is where a stored user agent is cut, at the last character boundary at or below.
const maxUserAgentBytes = 512

// RequestMeta returns the actor and request fields of an event recorded for request c (D2): the route
// pattern, the client IP Gin derives under the router's trusted-proxy setting and the cleaned user
// agent, plus the session's user or the API key's attribution. It reads no URL, query string,
// Authorization header, cookie or other header.
func RequestMeta(c *gin.Context) coreaudit.Meta {
	var m coreaudit.Meta
	if route := c.FullPath(); route != "" {
		m.Route = &route
	}
	if ip := c.ClientIP(); ip != "" {
		m.IPAddress = &ip
	}
	if values, sent := c.Request.Header["User-Agent"]; sent {
		ua := ""
		if len(values) > 0 {
			ua = CleanUserAgent(values[0])
		}
		m.UserAgent = &ua
	}
	if id, ok := c.Get("user_id"); ok {
		if u, ok := id.(uuid.UUID); ok {
			m.UserID = &u
		}
	}
	method, _ := c.Get("auth_method")
	switch method {
	case "session":
		m.ActorType, m.AuthMethod = ptr("user"), ptr("session")
		if email, ok := c.Get("user_email"); ok {
			if e, ok := email.(string); ok {
				m.ActorDisplay = &e
			}
		}
	case "api_key":
		m.ActorType, m.AuthMethod = ptr("token"), ptr("api_key")
		if v, ok := c.Get("api_key"); ok {
			if key, ok := v.(*models.APIKey); ok && key != nil {
				id := key.ID
				m.TokenID = &id
				m.TokenKind = ptr(TokenKind(key, false))
				m.ActorDisplay = ptr(key.Name)
			}
		}
	}
	return m
}

// TokenKind maps a stored key to D1's token_kind, in D1's order: a launcher's runner token, then the
// key's kind, then the organization-token flags.
func TokenKind(key *models.APIKey, runnerToken bool) string {
	switch {
	case runnerToken:
		return "runner"
	case key.Kind == "user" || key.Kind == "hosted" || key.Kind == "job":
		return key.Kind
	case key.IsJITToken:
		return "jit"
	case key.IsAgentToken:
		return "agent"
	case key.IsTeamToken:
		return "team"
	case key.IsAuditToken:
		return "audit"
	default:
		return "org"
	}
}

// CleanUserAgent stores a user agent as declared after cleaning: control characters removed, invalid
// UTF-8 replaced with U+FFFD, cut at the last character boundary at or below 512 bytes.
func CleanUserAgent(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size == 1 {
			r = unicode.ReplacementChar
		}
		if unicode.IsControl(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxUserAgentBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ReportWriteFailure logs a recorder error at error level with the prefix `audit write failed` and the
// action. Feature 1b counts these failures; until then they show only in the API log.
func ReportWriteFailure(_ context.Context, action string, err error) {
	logger.Errorf("audit write failed: %s: %v", action, err)
}

func ptr(s string) *string { return &s }
