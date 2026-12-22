// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A request reaches the identity provider only on a path made of the proxy's own segments and
// identifiers. TestFinalizeAuthRequest_TakesIdentifiersOnly covers those a body or session names.
func TestAuthProxy_OnlyIdentifiersReachUpstreamPaths(t *testing.T) {
	type call struct {
		handler func(*AuthProxy) gin.HandlerFunc
		param   string // the route parameter that holds the id
		body    string
		want    string // ID stands for the id
	}
	calls := map[string]call{
		"change password":    {func(p *AuthProxy) gin.HandlerFunc { return p.ChangePassword }, "id", `{"currentPassword":"x"}`, "/v2/users/ID/password"},
		"password reset":     {func(p *AuthProxy) gin.HandlerFunc { return p.PasswordReset }, "id", `{}`, "/v2/users/ID/password_reset"},
		"verify email":       {func(p *AuthProxy) gin.HandlerFunc { return p.VerifyEmail }, "id", `{"verificationCode":"x"}`, "/v2/users/ID/email/verify"},
		"verify invite code": {func(p *AuthProxy) gin.HandlerFunc { return p.VerifyInviteCode }, "id", `{"verificationCode":"x"}`, "/v2/users/ID/invite_code/verify"},
		"complete idp":       {func(p *AuthProxy) gin.HandlerFunc { return p.CompleteIdP }, "intentId", `{}`, "/v2/idp_intents/ID"},
		"auth request":       {func(p *AuthProxy) gin.HandlerFunc { return p.GetAuthRequest }, "id", ``, "/v2/oidc/auth_requests/ID"},
	}
	for name, tc := range calls {
		for _, id := range []string{"395290138306936843", "V2_395290138306936843", "jane.doe@example.com", "a?b", "a/b", "a#b", "a%b", "..", "."} {
			t.Run(name+" "+strings.ReplaceAll(id, "/", "_"), func(t *testing.T) {
				var got []string
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got = append(got, r.URL.RequestURI())
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{}`))
				}))
				defer upstream.Close()
				proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
				spCallParams(tc.handler(proxy), "/auth/test", tc.body, gin.Params{{Key: tc.param, Value: id}}, nil)
				if slices.Contains([]string{"395290138306936843", "V2_395290138306936843", "jane.doe@example.com"}, id) {
					if want := strings.ReplaceAll(tc.want, "ID", id); len(got) == 0 || got[0] != want {
						t.Errorf("identity provider received %q, want first %s", got, want)
					}
				} else if len(got) != 0 {
					t.Errorf("identity provider received %q for a value that is not an identifier", got)
				}
			})
		}
	}
}

func TestPlainUpstreamPath(t *testing.T) {
	for path, want := range map[string]bool{
		"/.well-known/openid-configuration":                true,
		"/v2/settings/login/idps?creationAllowed=true":     true,
		"/v2/sessions/395290138306936843":                  true,
		"/v2/sessions/..":                                  false,
		"/v2/sessions/":                                    false,
		"/v2/oidc/auth_requests/a%3Fb":                     false,
		"/v2/users/../sessions/395290138306936843/x?y=%2F": false,
	} {
		if got := plainUpstreamPath(path); got != want {
			t.Errorf("plainUpstreamPath(%q) = %v, want %v", path, got, want)
		}
	}
}
