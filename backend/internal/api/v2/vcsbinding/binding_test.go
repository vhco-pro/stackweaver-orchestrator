// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsbinding

import (
	"context"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
)

type fakeProvider struct {
	vcs.ProviderService
	found map[string]vcs.Repository
}

func (p fakeProvider) GetProvider(*models.VCSConnection) (vcs.ProviderService, error) { return p, nil }

func (p fakeProvider) LookupRepository(_ context.Context, _ *models.VCSConnection, owner, name string) (vcs.Repository, error) {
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
