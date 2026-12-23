// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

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

// An Azure credential's subscription ID (#928) is stored on create, changed or cleared by a PATCH
// that names it, and kept by one that does not. A value that is not a subscription ID is refused, and
// so is a subscription on a credential of another type.
func TestCredentialAzureSubscriptionID(t *testing.T) {
	f := setupCredentialDelete(t)
	send := func(method, path, attributes string) (code int, id string, subscription *string, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(`{"data":{"type":"ansible-credentials","attributes":`+attributes+`}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					Subscription *string `json:"azure-subscription-id"`
				} `json:"attributes"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		return rec.Code, doc.Data.ID, doc.Data.Attributes.Subscription, rec.Body.String()
	}
	is := func(got *string, want string) bool { return got != nil && *got == want }
	const first, second = "33333333-3333-3333-3333-333333333333", "44444444-4444-4444-4444-444444444444"
	collection := "/organizations/creddel-org-" + f.sfx + "/ansible/credentials"

	code, id, got, body := send(http.MethodPost, collection, `{"name":"az-`+f.sfx+`","credential-type":"azure","azure-subscription-id":"`+first+`"}`)
	if code != http.StatusCreated || !is(got, first) {
		t.Fatalf("create = %d %s, want 201 with subscription %q", code, body, first)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", id) })

	for _, step := range []struct{ name, attributes, want string }{
		{"a change", `{"azure-subscription-id":"` + second + `"}`, second},
		{"a PATCH without the attribute", `{"description":"changed"}`, second},
		{"a null", `{"azure-subscription-id":null}`, second},
		{"an empty value", `{"azure-subscription-id":""}`, ""},
	} {
		if code, _, got, body := send(http.MethodPatch, "/ansible/credentials/"+id, step.attributes); code != http.StatusOK || !is(got, step.want) {
			t.Errorf("%s = %d %s, want 200 with subscription %q", step.name, code, body, step.want)
		}
		if code, _, got, body := send(http.MethodGet, "/ansible/credentials/"+id, `{}`); code != http.StatusOK || !is(got, step.want) {
			t.Errorf("a read after %s = %d %s, want 200 with subscription %q", step.name, code, body, step.want)
		}
	}
	for name, value := range map[string]string{"a name": "Production", "a space after it": first + " ", "a longer value": strings.Repeat("a", 101), "a letter outside a UUID": "g" + first[1:]} {
		for method, path := range map[string]string{http.MethodPost: collection, http.MethodPatch: "/ansible/credentials/" + id} {
			code, _, _, body := send(method, path, `{"name":"bad-`+f.sfx+`","credential-type":"azure","azure-subscription-id":"`+value+`"}`)
			if code != http.StatusBadRequest || !strings.Contains(body, "azure-subscription-id") {
				t.Errorf("%s with %s = %d %s, want 400 naming the attribute", method, name, code, body)
			}
		}
	}

	code, sshID, got, body := send(http.MethodPost, collection, `{"name":"ssh-`+f.sfx+`","credential-type":"ssh","azure-subscription-id":""}`)
	if code != http.StatusCreated || !is(got, "") {
		t.Fatalf("creating an SSH credential with an empty subscription = %d %s, want 201", code, body)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", sshID) })
	for method, path := range map[string]string{http.MethodPost: collection, http.MethodPatch: "/ansible/credentials/" + sshID} {
		code, _, _, body := send(method, path, `{"name":"bad-ssh-`+f.sfx+`","credential-type":"ssh","azure-subscription-id":"`+first+`"}`)
		if code != http.StatusBadRequest || !strings.Contains(body, "azure-subscription-id") {
			t.Errorf("%s of a subscription on an SSH credential = %d %s, want 400 naming the attribute", method, code, body)
		}
	}
}
