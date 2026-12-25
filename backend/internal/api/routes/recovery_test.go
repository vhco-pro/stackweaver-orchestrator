// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/gin-gonic/gin"
)

// A request carries credentials in its cookie, its headers and sometimes its query, so what is
// logged about one whose handler panicked is its method and route. The request log and the recovery
// log each say so.
func TestRecovery_LogsThePanicWithoutTheRequestsCredentials(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		code  int
		says  string
	}{
		{"a panic with text", "reading the-body", http.StatusInternalServerError, `[Recovery] GET "/boom" panicked: a string`},
		{"a panic with an error", fmt.Errorf("reading the-body: %w", io.ErrUnexpectedEOF), http.StatusInternalServerError, `[Recovery] GET "/boom" panicked: a *fmt.wrapError`},
		{"a client that went away", fmt.Errorf("writing the-body: %w", syscall.EPIPE), 0, `[Recovery] GET "/boom": the client went away`},
	} {
		for _, mode := range []string{gin.TestMode, gin.DebugMode, gin.ReleaseMode} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var log bytes.Buffer
				before := gin.DefaultErrorWriter
				gin.DefaultErrorWriter = &log
				t.Cleanup(func() { gin.DefaultErrorWriter = before; gin.SetMode(gin.TestMode) })
				r := probeRouter(t, stubPinger{}, &log)
				gin.SetMode(mode)
				r.GET("/boom", func(*gin.Context) { panic(tc.value) })

				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/boom?code=the-code", http.NoBody)
				req.RemoteAddr = "192.0.2.10:40000"
				req.Header.Set("Cookie", "__Host-sw_session=the-session")
				req.Header.Set("Authorization", "Bearer the-token")
				req.Header.Set("X-Api-Key", "the-key")
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)

				if tc.code != 0 && w.Code != tc.code {
					t.Errorf("got %d, want %d", w.Code, tc.code)
				}
				if !strings.Contains(log.String(), tc.says) {
					t.Errorf("the log does not say %q: %q", tc.says, log.String())
				}
				if got := strings.Count(log.String(), "[GIN] "); got != 1 {
					t.Errorf("the request log has %d lines for the request, want 1: %q", got, log.String())
				}
				if tc.code != 0 && !strings.Contains(log.String(), "recovery_test.go") {
					t.Error("the log has no stack that names where the panic came from")
				}
				for _, secret := range []string{"the-code", "the-session", "the-token", "the-key", "the-body"} {
					if strings.Contains(log.String(), secret) {
						t.Errorf("the log carries %q", secret)
					}
				}
			})
		}
	}
}

// http.ErrAbortHandler asks the server to break the answer off, so the client must not get what
// looks like a whole one.
func TestRecovery_BreaksOffAnAbortedAnswer(t *testing.T) {
	var log bytes.Buffer
	r := probeRouter(t, stubPinger{}, &log)
	r.GET("/abort/:token", func(*gin.Context) { panic(http.ErrAbortHandler) })
	server := httptest.NewServer(r)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/abort/the-token", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Errorf("the client got status %d, want no answer", resp.StatusCode)
	}
	server.Close() // waits for the handler, so the log is complete
	got := log.String()
	if strings.Count(got, `[Recovery] GET "/abort/:token": the answer was broken off`) != 1 || strings.Count(got, "\n") != 1 {
		t.Errorf("want one line with the route and the reason in the log: %q", got)
	}
}

// A handler that panics after it began to answer has sent a success status and part of the body, so
// the answer is broken off: ended normally, it would look whole.
func TestRecovery_BreaksOffAnAnswerThatHadBegun(t *testing.T) {
	var log bytes.Buffer
	r := probeRouter(t, stubPinger{}, &log)
	r.GET("/part/:token", func(c *gin.Context) {
		_, _ = c.Writer.WriteString("the first half")
		c.Writer.Flush()
		panic("reading the-body")
	})
	server := httptest.NewServer(r)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/part/the-token", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err == nil {
		t.Errorf("the client read %q as a whole answer", body)
	}
	server.Close() // waits for the handler, so the log is complete
	got := log.String()
	for _, want := range []string{`[Recovery] GET "/part/:token" panicked: a string`, "recovery_test.go", "the answer was broken off"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log does not say %q: %q", want, got)
		}
	}
	for _, secret := range []string{"the-token", "the-body"} {
		if strings.Contains(got, secret) {
			t.Errorf("the log carries %q", secret)
		}
	}
}
