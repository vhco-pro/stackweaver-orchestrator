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

// An Azure credential names the cloud of its service principal. The name is one of Azure's own, never an
// address that would receive the client secret, and no other type of credential has one.
func TestCredentialAzureCloudEnvironment(t *testing.T) {
	f := setupCredentialDelete(t)
	send := func(method, path, attributes string) (code int, id, cloud, pointer string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(`{"data":{"type":"ansible-credentials","attributes":`+attributes+`}}`))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					Cloud string `json:"azure-cloud-environment"`
				} `json:"attributes"`
			} `json:"data"`
			Errors []struct {
				Source struct {
					Pointer string `json:"pointer"`
				} `json:"source"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		if len(doc.Errors) > 0 {
			pointer = doc.Errors[0].Source.Pointer
		}
		return rec.Code, doc.Data.ID, doc.Data.Attributes.Cloud, pointer
	}
	collection := "/organizations/creddel-org-" + f.sfx + "/ansible/credentials"
	code, id, cloud, _ := send(http.MethodPost, collection, `{"name":"azure-`+f.sfx+`","credential-type":"azure","azure-cloud-environment":"AzureUSGovernment"}`)
	if code != http.StatusCreated || cloud != "AzureUSGovernment" {
		t.Fatalf("create = %d with cloud %q, want 201 with AzureUSGovernment", code, cloud)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", id) })
	path := "/ansible/credentials/" + id
	for _, step := range []struct{ attributes, want string }{
		{`{"description":"changed"}`, "AzureUSGovernment"},
		{`{"azure-cloud-environment":null}`, "AzureUSGovernment"},
		{`{"azure-cloud-environment":"AzureChinaCloud"}`, "AzureChinaCloud"},
		{`{"azure-cloud-environment":""}`, ""},
		{`{"azure-cloud-environment":"AzureCloud"}`, "AzureCloud"},
	} {
		if code, _, cloud, _ := send(http.MethodPatch, path, step.attributes); code != http.StatusOK || cloud != step.want {
			t.Errorf("PATCH %s = %d with cloud %q, want 200 with %q", step.attributes, code, cloud, step.want)
		}
	}

	code, ssh, _, _ := send(http.MethodPost, collection, `{"name":"ssh-`+f.sfx+`","credential-type":"ssh","azure-cloud-environment":""}`)
	if code != http.StatusCreated {
		t.Fatalf("an SSH credential with an empty cloud = %d, want 201", code)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", ssh) })
	for name, request := range map[string][3]string{
		"an address on a new credential":     {http.MethodPost, collection, `{"name":"bad-` + f.sfx + `","credential-type":"azure","azure-cloud-environment":"https://management.example.com"}`},
		"an address on a stored credential":  {http.MethodPatch, path, `{"azure-cloud-environment":"https://management.example.com"}`},
		"a cloud on a new SSH credential":    {http.MethodPost, collection, `{"name":"bad-` + f.sfx + `","credential-type":"ssh","azure-cloud-environment":"AzureCloud"}`},
		"a cloud on a stored SSH credential": {http.MethodPatch, "/ansible/credentials/" + ssh, `{"azure-cloud-environment":"AzureCloud"}`},
	} {
		if code, _, _, pointer := send(request[0], request[1], request[2]); code != http.StatusUnprocessableEntity || pointer != "/data/attributes/azure-cloud-environment" {
			t.Errorf("%s = %d at %q, want 422 at azure-cloud-environment", name, code, pointer)
		}
	}
}
