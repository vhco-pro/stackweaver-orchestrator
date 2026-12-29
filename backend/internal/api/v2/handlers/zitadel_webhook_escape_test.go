// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestZitadelUserMetadataRequestPath(t *testing.T) {
	paths := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.EscapedPath()
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, `{"details":{"resourceOwner":"org-1"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ZITADEL_INTERNAL_ADDR", strings.TrimPrefix(srv.URL, "http://"))

	h := &ZitadelWebhookHandler{zitadelPAT: "test-token"}
	if err := h.setUserMetadata("user/sample", "group/sample", []byte("example")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"/v2/users/user%2Fsample",
		"/management/v1/users/user%2Fsample/metadata/group%2Fsample",
	} {
		select {
		case got := <-paths:
			if got != want {
				t.Errorf("request path = %q, want %q", got, want)
			}
		default:
			t.Errorf("missing request for %q", want)
		}
	}
}
