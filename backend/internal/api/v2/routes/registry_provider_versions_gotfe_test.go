// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestRegistryProviderVersions_GoTFE(t *testing.T) {
	f := newWorkspaceListFixture(t)
	provider := &models.Provider{OrganizationID: f.org.ID, RegistryName: "private", Namespace: f.org.Name, Name: "tool"}
	createWorkspaceSearchRow(t, f.db, provider)
	for i, version := range []string{"1.9.0", "1.10.0"} {
		v := &models.ProviderVersion{
			ProviderID: provider.ID, Version: version, Protocols: "5.0,6.0", KeyID: "ABCD",
			CreatedAt: time.Date(2026, 12, 1+i, 0, 0, 0, 0, time.UTC),
		}
		if version == "1.9.0" {
			v.ChecksumsSize = 5
			v.ShasumsPath = "test/" + f.org.Name + "/SHA256SUMS"
			v.ShasumsSigPath = repository.RegistryChecksumSignatureKey("test/"+f.org.Name, 2)
		}
		createWorkspaceSearchRow(t, f.db, v)
		for _, arch := range []string{"amd64", "arm64"} {
			createWorkspaceSearchRow(t, f.db, &models.ProviderPlatform{
				ProviderVersionID: v.ID, OS: "linux", Arch: arch, BinarySize: 11,
			})
		}
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db),
		repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	member := &models.User{ZitadelSubject: f.org.Name + "-member", Email: f.org.Name + "-member@test.local"}
	createWorkspaceSearchRow(t, f.db, member)
	createWorkspaceSearchRow(t, f.db, &models.OrganizationMember{OrganizationID: f.org.ID, UserID: member.ID})
	key, secret, err := keys.CreateUserToken(member.ID, "registry-reader", nil)
	memberToken := workspaceSearchToken(t, f.db, key, secret, err)

	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)
	client := func(token string) *tfe.Client {
		t.Helper()
		c, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: token, RetryServerErrors: false})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	id := tfe.RegistryProviderID{OrganizationName: f.org.Name, Namespace: f.org.Name, RegistryName: tfe.PrivateRegistry, Name: provider.Name}
	orgPath := "/api/v2/organizations/" + f.org.Name + "/registry"
	versions := fmt.Sprintf("%s-providers/private/%s/%s/versions", orgPath, f.org.Name, provider.Name)
	deletePath := versions + "/1.10.0"
	request := func(token, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}

	t.Run("member lists paginated versions", func(t *testing.T) {
		c := client(memberToken)
		for i, want := range []string{"1.10.0", "1.9.0"} {
			got, err := c.RegistryProviderVersions.List(t.Context(), id, &tfe.RegistryProviderVersionListOptions{
				ListOptions: tfe.ListOptions{PageNumber: i + 1, PageSize: 1},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got.Pagination == nil || got.CurrentPage != i+1 || got.TotalCount != 2 || len(got.Items) != 1 {
				t.Fatalf("page %d returned %+v and %d items", i+1, got.Pagination, len(got.Items))
			}
			v := got.Items[0]
			if v.Version != want || v.KeyID != "ABCD" || len(v.Protocols) != 2 || v.Protocols[1] != "6.0" ||
				v.CreatedAt == "" || v.UpdatedAt == "" || v.ShasumsUploaded != (i == 1) || v.ShasumsSigUploaded != (i == 1) ||
				v.Permissions.CanDelete || v.Permissions.CanUploadAsset ||
				v.RegistryProvider == nil || v.RegistryProvider.ID != provider.ID.String() || len(v.RegistryProviderPlatforms) != 2 {
				t.Errorf("page %d returned %+v, want version %s and its metadata", i+1, v, want)
			}
		}
		rec := request(memberToken, http.MethodGet, versions+"?page[size]=1&page[number]=2")
		var doc struct {
			Data []struct {
				Type       string
				Attributes struct {
					Size int64 `json:"size-bytes"`
				}
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Data) != 1 ||
			doc.Data[0].Type != "registry-provider-versions" || doc.Data[0].Attributes.Size != 27 {
			t.Errorf("version size response = %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("only a provider manager can delete", func(t *testing.T) {
		if rec := request(memberToken, http.MethodDelete, deletePath); rec.Code != http.StatusForbidden {
			t.Errorf("member delete returned %d %s, want 403", rec.Code, rec.Body)
		}
		c := client(f.token)
		if err := c.RegistryProviderVersions.Delete(t.Context(), tfe.RegistryProviderVersionID{RegistryProviderID: id, Version: "1.10.0"}); err != nil {
			t.Fatal(err)
		}
		got, err := c.RegistryProviderVersions.List(t.Context(), id, nil)
		if err != nil || len(got.Items) != 1 || got.Items[0].Version != "1.9.0" {
			t.Fatalf("after deleting, list = %+v, %v", got, err)
		}
	})

	t.Run("other organizations cannot read or delete", func(t *testing.T) {
		other := &models.Organization{Name: f.org.Name + "-other"}
		createWorkspaceSearchRow(t, f.db, other)
		outsider := &models.User{ZitadelSubject: other.Name, Email: other.Name + "@test.local"}
		createWorkspaceSearchRow(t, f.db, outsider)
		key, secret, err := keys.CreateUserToken(outsider.ID, "registry-outsider", nil)
		userToken := workspaceSearchToken(t, f.db, key, secret, err)
		// Cap the actual member's identity to another organization.
		createWorkspaceSearchRow(t, f.db, &models.OrganizationMember{OrganizationID: other.ID, UserID: member.ID})
		key, secret, err = keys.CreateAPIKey(member.ID, "registry-foreign-org", []string{"org:" + other.ID.String() + ":write"}, nil)
		orgToken := workspaceSearchToken(t, f.db, key, secret, err)
		for _, token := range []string{userToken, orgToken} {
			for _, route := range [][2]string{{http.MethodGet, versions}, {http.MethodDelete, versions + "/1.9.0"}, {http.MethodGet, orgPath + "/storage"}} {
				if rec := request(token, route[0], route[1]); rec.Code != http.StatusNotFound {
					t.Errorf("%s %s returned %d %s, want 404", route[0], route[1], rec.Code, rec.Body)
				}
			}
		}
		var remaining int64
		if err := f.db.Model(&models.ProviderVersion{}).Where("provider_id = ? AND version = ?", provider.ID, "1.9.0").Count(&remaining).Error; err != nil || remaining != 1 {
			t.Errorf("foreign requests left %d versions, want 1 (%v)", remaining, err)
		}
	})

	t.Run("member sees usage and the effective limit", func(t *testing.T) {
		t.Setenv("STACKWEAVER_REGISTRY_STORAGE_LIMIT", "123")
		disposal := &models.ObjectDisposal{OrganizationID: &f.org.ID, Target: "test/" + f.org.Name, SizeBytes: 7}
		createWorkspaceSearchRow(t, f.db, disposal)
		for _, tc := range []struct {
			level        string
			saved, limit int64
		}{{"deployment", 0, 123}, {"organization", 10, 10}} {
			if err := f.db.Model(f.org).UpdateColumn("registry_storage_limit", tc.saved).Error; err != nil {
				t.Fatal(err)
			}
			rec := request(memberToken, http.MethodGet, orgPath+"/storage")
			var doc struct {
				Data struct {
					ID, Type   string
					Attributes struct {
						Used     int64  `json:"used-bytes"`
						Removing int64  `json:"removing-bytes"`
						Limit    int64  `json:"limit-bytes"`
						Level    string `json:"limit-level"`
					}
				}
			}
			err := json.Unmarshal(rec.Body.Bytes(), &doc)
			a := doc.Data.Attributes
			if rec.Code != http.StatusOK || err != nil || doc.Data.Type != "registry-storage" || doc.Data.ID == "" ||
				a.Used != 34 || a.Removing != 7 || a.Limit != tc.limit || a.Level != tc.level {
				t.Errorf("storage (%s) returned %d %s", tc.level, rec.Code, rec.Body)
			}
		}
	})
}
