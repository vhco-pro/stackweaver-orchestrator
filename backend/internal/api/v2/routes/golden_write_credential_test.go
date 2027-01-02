// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWriteFixtureRecordsCredential pins what the client catalogue relies on (#951, AC-01): a
// write fixture says whether the accepted request carried the harness's API token, because only
// those writes are evidence that an API token may call the route.
func TestWriteFixtureRecordsCredential(t *testing.T) {
	const harness = "tfe-harness-token"
	for _, tc := range []struct {
		name, header, want string
	}{
		{"the harness token", "Bearer " + harness, credentialAPIToken},
		{"a runner token", "Bearer swr-runner-token", credentialOther},
		{"no credential", "", credentialOther},
		{"the harness token in another scheme", "Basic " + harness, credentialOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v2/workspaces", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			if got := credentialOf(req, harness); got != tc.want {
				t.Errorf("credentialOf = %q, want %q", got, tc.want)
			}
		})
	}
	raw := mustJSON(t, writeFixture{Method: http.MethodPost, Path: "/api/v2/workspaces", Status: http.StatusCreated, Credential: credentialAPIToken})
	if !strings.Contains(raw, `"credential":"api-token"`) {
		t.Errorf("the fixture does not carry its credential: %s", raw)
	}
}

func TestGoldenEmailResendWrite(t *testing.T) {
	const userID = "395290138306936999"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/users/"+userID+"/email/resend" {
			t.Errorf("unexpected identity request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected identity request", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"details":{"sequence":"7","changeDate":"2026-12-24T00:00:00Z","resourceOwner":"42"}}`))
	}))
	t.Cleanup(upstream.Close)
	t.Setenv("ZITADEL_ISSUER", upstream.URL)
	t.Setenv("ZITADEL_INTERNAL_ADDR", upstream.URL)
	t.Setenv("ZITADEL_LOGIN_SERVICE_USER_TOKEN", "fixture-pat")
	t.Setenv("STORAGE_BACKEND", "disabled")
	recordDatabaseWriteFixture(t, setupGoldenHarness(t), writeCase{
		route: "POST /auth/users/:id/email/resend",
		prepare: func(*testing.T, *writeRun) *http.Request {
			return publicRequest(http.MethodPost, "/auth/users/"+userID+"/email/resend", "", nil)
		},
	}, &identityNormaliser{provider: true})
}
