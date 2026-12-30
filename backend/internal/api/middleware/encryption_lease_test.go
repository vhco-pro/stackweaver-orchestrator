// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/crypto"
)

func TestRequireEncryptionLease(t *testing.T) {
	ring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(RequireEncryptionLease(ring))
	router.GET("/", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	status := func() int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
		return rec.Code
	}
	ring.RequireLease()
	if got := status(); got != http.StatusServiceUnavailable {
		t.Errorf("without a lease: %d, want 503", got)
	}
	if err := ring.RenewLease(ring.SealingKeyID(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != http.StatusNoContent {
		t.Errorf("with a lease: %d, want 204", got)
	}
}
