// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// An AWS credential's session token is stored sealed and never returned. An update keeps, replaces or
// removes it, and cannot leave the token of an old key beside a new one. No other type takes one.
func TestCredentialAWSSessionToken(t *testing.T) {
	f := setupCredentialDelete(t)
	const first, second = "first-session-token-value", "second-session-token-value"
	type answer struct {
		code    int
		id      string
		set     *bool
		pointer string
		body    string
	}
	send := func(method, path, attributes string) answer {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(`{"data":{"type":"ansible-credentials","attributes":`+attributes+`}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					Set *bool `json:"has-aws-session-token"`
				} `json:"attributes"`
			} `json:"data"`
			Errors []struct {
				Source struct {
					Pointer string `json:"pointer"`
				} `json:"source"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		got := answer{code: rec.Code, id: doc.Data.ID, set: doc.Data.Attributes.Set, body: rec.Body.String()}
		if len(doc.Errors) > 0 {
			got.pointer = doc.Errors[0].Source.Pointer
		}
		if strings.Contains(got.body, first) || strings.Contains(got.body, second) {
			t.Errorf("%s %s returns the session token: %s", method, path, got.body)
		}
		return got
	}
	holds := func(got answer, want bool) bool { return got.set != nil && *got.set == want }
	stored := func(id string) string {
		t.Helper()
		var row models.AnsibleCredential
		if err := f.db.Take(&row, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		if row.AWSSessionToken == first || row.AWSSessionToken == second {
			t.Error("the session token is stored as it was sent")
		}
		return row.AWSSessionToken
	}
	collection := "/organizations/creddel-org-" + f.sfx + "/ansible/credentials"
	const keys = `"aws-access-key-id":"ASIAEXAMPLE","aws-secret-access-key":"secret"`

	created := send(http.MethodPost, collection, `{"name":"aws-`+f.sfx+`","credential-type":"aws",`+keys+`,"aws-session-token":" `+first+`\n"}`)
	if created.code != http.StatusCreated || !holds(created, true) {
		t.Fatalf("create = %d %s, want 201 with a session token", created.code, created.body)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", created.id) })
	path := "/ansible/credentials/" + created.id
	before := stored(created.id)

	for _, kept := range []string{`{"description":"changed"}`, `{"aws-session-token":null}`} {
		if got := send(http.MethodPatch, path, kept); got.code != http.StatusOK || !holds(got, true) || stored(created.id) != before {
			t.Errorf("PATCH %s = %d %s, want the token kept", kept, got.code, got.body)
		}
	}
	// The stored key may be sent again without its token: nothing changes.
	if got := send(http.MethodPatch, path, `{`+keys+`}`); got.code != http.StatusOK || !holds(got, true) || stored(created.id) != before {
		t.Errorf("the stored key again = %d %s, want 200 with the token kept", got.code, got.body)
	}
	// The stored token belongs to the stored key.
	for _, key := range []string{`{"aws-access-key-id":"ASIAOTHER"}`, `{"aws-secret-access-key":"other"}`} {
		got := send(http.MethodPatch, path, key)
		if got.code != http.StatusUnprocessableEntity || !strings.Contains(got.pointer, "aws-") || !strings.Contains(got.body, "session token") {
			t.Errorf("PATCH %s = %d %s, want 422 that asks for the session token", key, got.code, got.body)
		}
	}
	if got := send(http.MethodPatch, path, `{`+keys+`,"aws-session-token":"`+second+`"}`); got.code != http.StatusOK || !holds(got, true) || stored(created.id) == before {
		t.Errorf("a new key and token = %d %s, want 200 with the token replaced", got.code, got.body)
	}
	if got := send(http.MethodPatch, path, `{`+keys+`,"aws-session-token":""}`); got.code != http.StatusOK || !holds(got, false) || stored(created.id) != "" {
		t.Errorf("a new key with an empty token = %d %s, want 200 with the token removed", got.code, got.body)
	}
	if got := send(http.MethodPatch, path, `{`+keys+`}`); got.code != http.StatusOK || !holds(got, false) {
		t.Errorf("a new key on a credential without a token = %d %s, want 200", got.code, got.body)
	}

	ssh := send(http.MethodPost, collection, `{"name":"ssh-`+f.sfx+`","credential-type":"ssh","aws-session-token":""}`)
	if ssh.code != http.StatusCreated || !holds(ssh, false) {
		t.Fatalf("an SSH credential with an empty token = %d %s, want 201", ssh.code, ssh.body)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", ssh.id) })
	for name, refused := range map[string]answer{
		"a token on a new SSH credential":    send(http.MethodPost, collection, `{"name":"bad-`+f.sfx+`","credential-type":"ssh","aws-session-token":"`+first+`"}`),
		"a token on a stored SSH credential": send(http.MethodPatch, "/ansible/credentials/"+ssh.id, `{"aws-session-token":"`+first+`"}`),
		"a token without its key":            send(http.MethodPost, collection, `{"name":"bad-`+f.sfx+`","credential-type":"aws","aws-session-token":"`+first+`"}`),
	} {
		if refused.code != http.StatusUnprocessableEntity || refused.pointer != "/data/attributes/aws-session-token" {
			t.Errorf("%s = %d %s, want 422 at aws-session-token", name, refused.code, refused.body)
		}
	}
}
