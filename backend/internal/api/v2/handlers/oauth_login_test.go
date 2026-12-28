// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestVerifyPKCE(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !verifyPKCE(verifier, challenge) {
		t.Error("verifyPKCE returned false for a matching verifier/challenge pair")
	}

	if verifyPKCE("wrong-verifier", challenge) {
		t.Error("verifyPKCE returned true for a non-matching verifier")
	}

	if verifyPKCE(verifier, "") {
		t.Error("verifyPKCE returned true for an empty challenge")
	}

	// A plain (non-S256) challenge equal to the verifier must be rejected - we
	// only support S256, so a verifier can never equal its own challenge.
	if verifyPKCE(verifier, verifier) {
		t.Error("verifyPKCE accepted a plain challenge (S256 required)")
	}
}

func TestValidLoopbackRedirect(t *testing.T) {
	cases := []struct {
		name string
		uri  string
		want bool
	}{
		{"localhost in range", "http://localhost:10000/login", true},
		{"127.0.0.1 in range", "http://127.0.0.1:10010/login", true},
		{"127.0.0.1 mid range", "http://127.0.0.1:10005/", true},
		{"port below range", "http://127.0.0.1:9999/login", false},
		{"port above range", "http://127.0.0.1:10011/login", false},
		{"no port", "http://127.0.0.1/login", false},
		{"https scheme", "https://127.0.0.1:10000/login", false},
		{"non-loopback host", "http://evil.example.com:10000/login", false},
		{"non-loopback ip", "http://10.0.0.5:10000/login", false},
		{"empty", "", false},
		{"garbage", "://nope", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validLoopbackRedirect(tc.uri); got != tc.want {
				t.Errorf("validLoopbackRedirect(%q) = %v, want %v", tc.uri, got, tc.want)
			}
		})
	}
}

func TestGenerateAuthCode(t *testing.T) {
	a, err := generateAuthCode()
	if err != nil {
		t.Fatalf("generateAuthCode error: %v", err)
	}
	b, err := generateAuthCode()
	if err != nil {
		t.Fatalf("generateAuthCode error: %v", err)
	}
	if a == b {
		t.Error("generateAuthCode returned identical codes")
	}
	// 32 random bytes hex-encoded = 64 chars.
	if len(a) != 64 {
		t.Errorf("generateAuthCode length = %d, want 64", len(a))
	}
}

func TestServiceDiscoveryAdvertisesLoginV1(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/.well-known/terraform.json", HandleServiceDiscovery)

	for _, tt := range []struct {
		name           string
		apiOrigin      string
		forwardedProto string
		appURL         string
		authz          string
	}{
		{"unset app URL", "https://api.example.test", "", "", "/oauth/authorize"},
		{"hostname root", "https://app.example.test", "", "https://app.example.test", "/oauth/authorize"},
		{"mounted frontend", "https://app.example.test", "", "https://app.example.test/stack", "/stack/oauth/authorize"},
		{"nested mount behind TLS proxy", "http://app.example.test", "https", "https://app.example.test/ops/console/", "/ops/console/oauth/authorize"},
		{"split hosts", "http://api.example.test", "https", "https://app.example.test", "https://app.example.test/oauth/authorize"},
		{"split hosts with escaped mount", "https://api.example.test", "", "https://app.example.test/ops%20console/", "https://app.example.test/ops%20console/oauth/authorize"},
		{"different ports on one host", "http://localhost:8022", "", "http://localhost:5173", "http://localhost:5173/oauth/authorize"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_APP_URL", tt.appURL)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.apiOrigin+"/.well-known/terraform.json", nil)
			req.Header.Set("X-Forwarded-Proto", tt.forwardedProto)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			require.Equal(t, http.StatusOK, w.Code)
			require.JSONEq(t, `{
				"tfe.v2": "/api/v2/",
				"tfe.v2.1": "/api/v2/",
				"tfe.v2.2": "/api/v2/",
				"modules.v1": "/v1/modules/",
				"providers.v1": "/v1/providers/",
				"login.v1": {
					"client": "terraform-cli",
					"grant_types": ["authz_code"],
					"authz": "`+tt.authz+`",
					"token": "/api/v2/oauth/token",
					"ports": [10000, 10010]
				}
			}`, w.Body.String())
		})
	}
}
