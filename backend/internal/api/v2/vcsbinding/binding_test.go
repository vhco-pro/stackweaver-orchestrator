// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsbinding

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
)

type fakeProvider struct {
	vcs.ProviderService
	found map[string]vcs.Repository
	err   error
}

func (p fakeProvider) GetProvider(*models.VCSConnection) (vcs.ProviderService, error) { return p, nil }

func (p fakeProvider) LookupRepository(_ context.Context, _ *models.VCSConnection, owner, name string) (vcs.Repository, error) {
	if p.err != nil {
		return vcs.Repository{}, p.err
	}
	repo, ok := p.found[owner+"/"+name]
	if !ok {
		return vcs.Repository{}, vcs.ErrRepositoryUnreadable
	}
	return repo, nil
}

func TestRepositoryOwnerOfNewBinding(t *testing.T) {
	provider := fakeProvider{found: map[string]vcs.Repository{
		"acme/own":     {ID: "1", FullName: "acme/own"},
		"other/shared": {ID: "2", FullName: "other/shared"},
		"acme/moved":   {ID: "3", FullName: "other/moved"},
	}}
	const outside = "is outside the connected account"
	for _, tc := range []struct {
		name, repository, supplied, id string
		app                            bool
		refused                        string
	}{
		{name: "token, own repository", repository: "acme/own", id: "1"},
		{name: "token, another owner", repository: "other/shared", id: "2"},
		{name: "token, moved to another owner", repository: "acme/moved", id: "3"},
		{name: "token, not readable", repository: "other/secret", refused: "could not resolve repository"},
		{name: "token, wrong ID", repository: "other/shared", supplied: "1", refused: "does not match"},
		{name: "App, own repository", app: true, repository: "acme/own", id: "1"},
		{name: "App, another owner", app: true, repository: "other/shared", refused: outside},
		{name: "App, moved to another owner", app: true, repository: "acme/moved", refused: outside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &models.VCSConnection{Provider: models.VCSProviderGitHub, AccountName: "acme", AccessToken: "fake"}
			if tc.app {
				conn.AccessToken, conn.InstallationID = "", "77"
			}
			var supplied *string
			if tc.supplied != "" {
				supplied = &tc.supplied
			}
			binding, err := lookup(t.Context(), provider, conn, tc.repository, supplied)
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, &tc.id, binding.ID)
		})
	}
}

// Only an answer about the repository itself reads as a problem with the submitted name. When the
// provider could not be asked, the caller is told that, as the browse routes do.
func TestResolveTellsAProviderFailureFromAMissingRepository(t *testing.T) {
	const missing, unconfirmed = `could not resolve repository \"acme/own\"`, "The repository identity could not be confirmed."
	for _, tc := range []struct {
		name   string
		err    error
		status int
		detail string
	}{
		{"not there", &vcs.CallError{Status: http.StatusNotFound}, http.StatusUnprocessableEntity, missing},
		{"not readable", vcs.ErrRepositoryUnreadable, http.StatusUnprocessableEntity, missing},
		{"outage", &vcs.CallError{Status: http.StatusBadGateway}, http.StatusServiceUnavailable, unconfirmed},
		{"rate limit", &vcs.CallError{Status: http.StatusTooManyRequests}, http.StatusServiceUnavailable, unconfirmed},
		{"no connection", errors.New("dial tcp: connection refused"), http.StatusServiceUnavailable, unconfirmed},
		{"sign-in refused", fmt.Errorf("refreshing: %w", vcs.ErrSignInRefused), http.StatusForbidden, "sign-in service refused the connection"},
	} {
		for _, app := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, app %t", tc.name, app), func(t *testing.T) {
				conn := &models.VCSConnection{Provider: models.VCSProviderGitHub, AccountName: "acme", AccessToken: "fake"}
				if app {
					conn.AccessToken, conn.InstallationID = "", "77"
				}
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
				_, ok := Resolve(c, fakeProvider{err: tc.err}, conn, "acme/own", nil)
				require.False(t, ok)
				require.Equal(t, tc.status, rec.Code, rec.Body.String())
				require.Contains(t, rec.Body.String(), tc.detail)
				require.NotContains(t, rec.Body.String(), "dial tcp")
			})
		}
	}
}
