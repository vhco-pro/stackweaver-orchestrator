// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/redis/go-redis/v9"
)

// refusingMicrosoft answers every token request as Microsoft answers a code it does not accept, and
// counts them.
type refusingMicrosoft struct{ requests int }

func (m *refusingMicrosoft) RoundTrip(*http.Request) (*http.Response, error) {
	m.requests++
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusBadRequest)
	_, _ = rec.WriteString(`{"error":"invalid_grant"}`)
	return rec.Result(), nil
}

// TestCompleteAzureDevOpsInstallation_TakesAStateOnce (AUD-155): the state of an Azure DevOps
// connection completes one request. A refusal before the code is sent to Microsoft does not spend it.
func TestCompleteAzureDevOpsInstallation_TakesAStateOnce(t *testing.T) {
	f := setupGitHubFlow(t, nil)
	microsoft := &refusingMicrosoft{}
	manager, err := vcs.NewAzureDevOpsManagerWithHTTPClient(http.Client{Transport: microsoft})
	if err != nil {
		t.Fatal(err)
	}
	f.handler.azureDevOpsManager = manager
	f.router.POST("/vcs-connections/azure-devops/callback", f.handler.CompleteAzureDevOpsInstallation)
	start := func() string {
		return f.providerState(t, "/organizations/"+f.org.Name+"/vcs-connections/azure-devops/install?ado_org=acme", f.owner.ID)
	}
	complete := func(state string, user uuid.UUID, want, requests int) {
		t.Helper()
		body := map[string]any{"data": map[string]any{"type": "vcs-connections", "attributes": map[string]string{"code": "code"}}}
		rec := authzRequest(t, f.router, http.MethodPost, "/vcs-connections/azure-devops/callback?state="+url.QueryEscape(state), user, body)
		if rec.Code != want || microsoft.requests != requests {
			t.Errorf("completing = %d with %d requests to Microsoft, want %d with %d.\nbody: %s", rec.Code, microsoft.requests, want, requests, rec.Body.String())
		}
		if want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "Connect Azure DevOps again") {
			t.Errorf("the refusal does not say how to go on: %s", rec.Body.String())
		}
	}

	state := start()
	complete(state, f.coOwner.ID, http.StatusForbidden, 0)
	complete(state, f.owner.ID, http.StatusBadRequest, 1)
	complete(state, f.owner.ID, http.StatusForbidden, 1)
	complete(start(), f.owner.ID, http.StatusBadRequest, 2)

	// A state that cannot be recorded as used is not taken.
	down := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	t.Cleanup(func() { _ = down.Close() })
	for _, store := range []*redis.Client{down, nil} {
		f.handler.SetUsedStateStore(store)
		complete(start(), f.owner.ID, http.StatusInternalServerError, 2)
	}
}
