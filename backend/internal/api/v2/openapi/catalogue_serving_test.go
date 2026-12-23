// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package openapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func getCatalogue(t *testing.T, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/openapi/catalogue.json", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	router().ServeHTTP(rec, req)
	return rec
}

// #1218 AC-05: the client catalogue is served without credentials, its fingerprint is its ETag,
// and a matching If-None-Match answers 304 with no body.
func TestServesTheCatalogueWithItsFingerprint(t *testing.T) {
	rec := getCatalogue(t, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), Catalogue) {
		t.Fatal("served bytes differ from the embedded catalogue")
	}
	var head struct {
		Format      int    `json:"format"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &head); err != nil || head.Format != 1 || len(head.Fingerprint) != 64 {
		t.Fatalf("catalogue head = %+v, %v", head, err)
	}
	etag := rec.Header().Get("ETag")
	if etag != `"`+head.Fingerprint+`"` {
		t.Fatalf("ETag = %q, want the quoted fingerprint", etag)
	}
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache so clients revalidate", rec.Header().Get("Cache-Control"))
	}

	notModified := getCatalogue(t, map[string]string{"If-None-Match": etag})
	if notModified.Code != http.StatusNotModified || notModified.Body.Len() != 0 {
		t.Fatalf("matching If-None-Match: %d with %d bytes, want 304 and none", notModified.Code, notModified.Body.Len())
	}
	stale := getCatalogue(t, map[string]string{"If-None-Match": `"0000"`})
	if stale.Code != http.StatusOK {
		t.Fatalf("other If-None-Match: %d, want 200", stale.Code)
	}
}
