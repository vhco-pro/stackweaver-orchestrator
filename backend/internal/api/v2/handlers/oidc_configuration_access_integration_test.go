// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who may change an organization's OIDC configurations, how many of each it can hold, and that every
// change leaves an audit event.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type recordedEvents struct {
	mu     sync.Mutex
	events []audit.Event
	fail   error
}

func (r *recordedEvents) WithTx(*gorm.DB) audit.Recorder { return r }
func (r *recordedEvents) Record(ctx context.Context, ev audit.Event) error {
	return r.RecordAll(ctx, []audit.Event{ev})
}

func (r *recordedEvents) RecordAll(_ context.Context, evs []audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.events = append(r.events, evs...)
	return nil
}

type oidcConfigFixture struct {
	db                          *gorm.DB
	org                         *models.Organization
	owner, vcsManager, outsider uuid.UUID
	router                      *gin.Engine
	recorded                    *recordedEvents
}

func setupOIDCConfigFixture(t *testing.T) *oidcConfigFixture {
	t.Helper()
	db := setupAuthzTestDB(t)
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "oidccfg-" + sfx}
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: "oidccfg-" + name + "-" + sfx, Email: "oidccfg-" + name + "-" + sfx + "@test.local"}
	}
	owner, manager, outsider := user("owner"), user("vcs"), user("out")
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	vcsTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "vcs-" + sfx}
	teams := []uuid.UUID{owners.ID, vcsTeam.ID}
	t.Cleanup(func() {
		for _, m := range []any{&models.AWSOIDCConfiguration{}, &models.AzureOIDCConfiguration{}, &models.GCPOIDCConfiguration{}, &models.VaultOIDCConfiguration{}} {
			db.Where("organization_id = ?", org.ID).Delete(m)
		}
		db.Where("team_id IN ?", teams).Delete(&models.TeamOrganizationAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, manager.ID, outsider.ID}).Delete(&models.User{})
	})
	for _, row := range []any{
		org, owner, manager, outsider, owners, vcsTeam,
		&models.TeamMember{TeamID: owners.ID, UserID: owner.ID}, &models.TeamMember{TeamID: vcsTeam.ID, UserID: manager.ID},
		&models.TeamOrganizationAccess{TeamID: vcsTeam.ID, ManageVCSSettings: true},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	h := NewOIDCConfigDispatchHandler(
		NewAzureOIDCConfigurationHandlerV2(repository.NewAzureOIDCConfigurationRepository(db), orgRepo, authService, rbacService),
		NewAWSOIDCConfigurationHandlerV2(repository.NewAWSOIDCConfigurationRepository(db), orgRepo, authService, rbacService),
		NewGCPOIDCConfigurationHandlerV2(repository.NewGCPOIDCConfigurationRepository(db), orgRepo, authService, rbacService),
		NewVaultOIDCConfigurationHandlerV2(repository.NewVaultOIDCConfigurationRepository(db), orgRepo, authService, rbacService),
		orgRepo, authService, rbacService)
	recorded := &recordedEvents{}
	h.SetRecorder(recorded)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(testUserAuth())
	r.POST("/organizations/:name/oidc-configurations", h.Create)
	r.GET("/organizations/:name/oidc-configurations", h.List)
	r.GET("/oidc-configurations/:id", h.Read)
	r.PATCH("/oidc-configurations/:id", h.Update)
	r.DELETE("/oidc-configurations/:id", h.Delete)
	return &oidcConfigFixture{db: db, org: org, owner: owner.ID, vcsManager: manager.ID, outsider: outsider.ID, router: r, recorded: recorded}
}

func oidcConfigDoc(configType string, attrs map[string]any) map[string]any {
	return map[string]any{"data": map[string]any{"type": configType, "attributes": attrs}}
}

var oidcConfigCases = []struct {
	configType     string
	create, update map[string]any
}{
	{awsOIDCConfigType, map[string]any{"role-arn": "arn:aws:iam::123456789012:role/a"}, map[string]any{"role-arn": "arn:aws:iam::123456789012:role/b"}},
	{azureOIDCConfigType, map[string]any{"client-id": "00000000-0000-0000-0000-000000000001", "subscription-id": "s", "tenant-id": "t"}, map[string]any{"client-id": "00000000-0000-0000-0000-000000000002"}},
	{gcpOIDCConfigType, map[string]any{"service-account-email": "a@p.iam.gserviceaccount.com", "project-number": "42", "workload-provider-name": "projects/42/x"}, map[string]any{"project-number": "43"}},
	{vaultOIDCConfigType, map[string]any{"address": "https://vault.example.test:8200", "role": "r"}, map[string]any{"address": "https://vault2.example.test"}},
}

func (f *oidcConfigFixture) send(t *testing.T, method, path string, user uuid.UUID, body any) *httptest.ResponseRecorder {
	t.Helper()
	return authzRequest(t, f.router, method, path, user, body)
}

func (f *oidcConfigFixture) collection() string {
	return "/organizations/" + f.org.Name + "/oidc-configurations"
}

func (f *oidcConfigFixture) create(t *testing.T, configType string, attrs map[string]any) string {
	t.Helper()
	rec := f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(configType, attrs))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s = %d: %s", configType, rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Data.ID
}

func TestOIDCConfiguration_OnlyOwnersChangeIt(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	for _, tt := range oidcConfigCases {
		t.Run(tt.configType, func(t *testing.T) {
			for name, user := range map[string]uuid.UUID{"a VCS settings manager": f.vcsManager, "an outsider": f.outsider} {
				if rec := f.send(t, http.MethodPost, f.collection(), user, oidcConfigDoc(tt.configType, tt.create)); rec.Code != http.StatusForbidden {
					t.Errorf("%s creating = %d, want 403", name, rec.Code)
				}
			}
			id := f.create(t, tt.configType, tt.create)
			path := "/oidc-configurations/" + id
			for _, method := range []string{http.MethodPatch, http.MethodDelete} {
				body := oidcConfigDoc(tt.configType, tt.update)
				if rec := f.send(t, method, path, f.vcsManager, body); rec.Code != http.StatusForbidden {
					t.Errorf("VCS settings manager: %s = %d, want 403", method, rec.Code)
				}
				if rec := f.send(t, method, path, f.outsider, body); rec.Code != http.StatusNotFound {
					t.Errorf("outsider: %s = %d, want 404", method, rec.Code)
				}
			}
			for _, user := range []uuid.UUID{f.owner, f.vcsManager} {
				for _, read := range []string{path, f.collection()} {
					if rec := f.send(t, http.MethodGet, read, user, nil); rec.Code != http.StatusOK {
						t.Errorf("reading %s = %d, want 200", read, rec.Code)
					}
				}
			}
			if rec := f.send(t, http.MethodGet, path, f.outsider, nil); rec.Code != http.StatusNotFound {
				t.Errorf("outsider reading configuration = %d, want 404", rec.Code)
			}
			if rec := f.send(t, http.MethodGet, f.collection(), f.outsider, nil); rec.Code != http.StatusForbidden {
				t.Errorf("outsider listing configurations = %d, want 403", rec.Code)
			}
			conflict := oidcConfigDoc(tt.configType, tt.update)
			conflict["data"].(map[string]any)["id"] = "another-configuration"
			if rec := f.send(t, http.MethodPatch, path, f.owner, conflict); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "data.id must match") {
				t.Errorf("updating with a conflicting body ID = %d %s, want 400 with a body ID error", rec.Code, rec.Body)
			}
			if rec := f.send(t, http.MethodPatch, path, f.owner, oidcConfigDoc(tt.configType, tt.update)); rec.Code != http.StatusOK {
				t.Errorf("an owner updating = %d: %s", rec.Code, rec.Body.String())
			}
			if rec := f.send(t, http.MethodDelete, path, f.owner, nil); rec.Code != http.StatusNoContent {
				t.Errorf("an owner deleting = %d: %s", rec.Code, rec.Body.String())
			}

			var actions []string
			for _, ev := range f.recorded.events {
				if ev.ResourceRef == nil || *ev.ResourceRef != id {
					continue
				}
				actions = append(actions, ev.Action)
				if ev.OrganizationID == nil || *ev.OrganizationID != f.org.ID || ev.Details["provider"] != tt.configType {
					t.Errorf("event = %+v, want it in the organization with its provider", ev)
				}
			}
			if !slices.Equal(actions, []string{"create", "update", "delete"}) {
				t.Errorf("audit actions = %v, want one of each change and none for a refusal", actions)
			}
		})
	}
}

func TestOIDCConfiguration_OnePerProvider(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	for _, tt := range oidcConfigCases {
		t.Run(tt.configType, func(t *testing.T) {
			// Concurrent requests: exactly one is stored.
			codes := make([]int, 4)
			var wg sync.WaitGroup
			for i := range codes {
				wg.Go(func() {
					codes[i] = f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(tt.configType, tt.create)).Code
				})
			}
			wg.Wait()
			slices.Sort(codes)
			if want := []int{201, 422, 422, 422}; !slices.Equal(codes, want) {
				t.Errorf("concurrent creates = %v, want %v", codes, want)
			}
		})
	}
}

// An organization with several configurations from before the limit keeps using the oldest, whichever
// row was written last.
func TestOIDCConfiguration_TheOldestIsUsed(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	repo := repository.NewAWSOIDCConfigurationRepository(f.db)
	first := &models.AWSOIDCConfiguration{RoleARN: "first", OrganizationID: f.org.ID, CreatedAt: time.Unix(1, 0).UTC()}
	second := &models.AWSOIDCConfiguration{RoleARN: "second", OrganizationID: f.org.ID, CreatedAt: time.Unix(2, 0).UTC()}
	for _, cfg := range []*models.AWSOIDCConfiguration{second, first} {
		if err := f.db.Create(cfg).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := repo.Update(first.ID, map[string]any{"role_arn": "first, updated"}); err != nil {
		t.Fatal(err)
	}
	configs, err := repo.GetByOrganization(f.org.ID)
	if err != nil || len(configs) != 2 || configs[0].ID != first.ID {
		t.Errorf("configurations = %+v (%v), want the oldest first", configs, err)
	}
}

func TestOIDCConfiguration_RejectsInvalidRegistrationFields(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	for _, cfg := range oidcConfigCases {
		t.Run(cfg.configType, func(t *testing.T) {
			id := f.create(t, cfg.configType, cfg.create)
			path := "/oidc-configurations/" + id
			before := f.send(t, http.MethodGet, path, f.owner, nil).Body.String()
			for field := range cfg.create {
				values := []string{""}
				if field == "role-arn" || field == "client-id" {
					values = append(values, "malformed")
				}
				for _, value := range values {
					rec := f.send(t, http.MethodPatch, path, f.owner, oidcConfigDoc(cfg.configType, map[string]any{field: value}))
					if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), field) {
						t.Errorf("patch %s to %q = %d %s, want 422 naming %s", field, value, rec.Code, rec.Body, field)
					}
				}
			}
			if after := f.send(t, http.MethodGet, path, f.owner, nil).Body.String(); after != before {
				t.Errorf("rejected patches changed the configuration: %s", after)
			}
			if rec := f.send(t, http.MethodDelete, path, f.owner, nil); rec.Code != http.StatusNoContent {
				t.Fatalf("delete = %d: %s", rec.Code, rec.Body)
			}
			for field := range cfg.update {
				if field != "role-arn" && field != "client-id" {
					continue
				}
				bad := maps.Clone(cfg.create)
				bad[field] = "malformed"
				rec := f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(cfg.configType, bad))
				if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), field) {
					t.Errorf("create = %d %s, want 422 naming %s", rec.Code, rec.Body, field)
				}
			}
		})
	}
}

func TestOIDCConfiguration_CreateReturnsInsertedValues(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	const hook = "test:oidc_create_readback"
	queries := f.db.Callback().Query()
	if err := queries.Before("gorm:query").Register(hook, func(query *gorm.DB) {
		if _, preloadsOrg := query.Statement.Preloads["Organization"]; preloadsOrg &&
			query.Statement.Schema != nil && strings.HasSuffix(query.Statement.Schema.Name, "OIDCConfiguration") {
			_ = query.AddError(errors.New("OIDC configuration readback unavailable"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queries.Remove(hook); err != nil {
			t.Error(err)
		}
	})

	for _, tt := range oidcConfigCases {
		t.Run(tt.configType, func(t *testing.T) {
			rec := f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(tt.configType, tt.create))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d: %s", rec.Code, rec.Body)
			}
			var doc struct {
				Data struct {
					ID            string         `json:"id"`
					Attributes    map[string]any `json:"attributes"`
					Relationships struct {
						Organization struct {
							Data struct {
								ID string `json:"id"`
							} `json:"data"`
						} `json:"organization"`
					} `json:"relationships"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.ID == "" || doc.Data.Relationships.Organization.Data.ID != f.org.Name {
				t.Errorf("create response lacks the configuration ID or the organization %q: %s", f.org.Name, rec.Body)
			}
			for key, want := range tt.create {
				if got := doc.Data.Attributes[key]; got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestOIDCConfiguration_UpdateReadsInWriteTransaction(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	id := f.create(t, awsOIDCConfigType, oidcConfigCases[0].create)
	var writeConn gorm.ConnPool
	var readInWriteTransaction bool
	if err := f.db.Callback().Query().Before("gorm:query").Register("test:oidc_update_read", func(query *gorm.DB) {
		if query.Statement.Schema != nil && query.Statement.Schema.Name == "AWSOIDCConfiguration" {
			readInWriteTransaction = writeConn != nil && query.Statement.ConnPool == writeConn
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Query().Remove("test:oidc_update_read"); err != nil {
			t.Error(err)
		}
	})
	const role = "arn:aws:iam::123456789012:role/updated"
	got, err := repository.NewAWSOIDCConfigurationRepository(f.db).Update(id, map[string]any{"role_arn": role}, func(tx *gorm.DB) error {
		writeConn = tx.Statement.ConnPool
		return nil
	})
	if err != nil || got.RoleARN != role || got.Organization.Name != f.org.Name {
		t.Fatalf("update returned %+v (%v), want updated role and preloaded organization", got, err)
	}
	if !readInWriteTransaction {
		t.Error("update read its response row outside the write transaction")
	}
}

func TestVaultOIDCConfiguration_AddressIsHTTPS(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	doc := func(address string) map[string]any {
		return oidcConfigDoc(vaultOIDCConfigType, map[string]any{"address": address, "role": "r"})
	}
	for _, address := range []string{"http://vault.example.test:8200", "vault.example.test:8200", "https://", "https://user@vault.example.test", "https://vault.example.test?x=1"} {
		if rec := f.send(t, http.MethodPost, f.collection(), f.owner, doc(address)); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("create with %q = %d, want 422", address, rec.Code)
		}
	}
	id := f.create(t, vaultOIDCConfigType, map[string]any{"address": "https://vault.example.test:8200", "role": "r"})
	if rec := f.send(t, http.MethodPatch, "/oidc-configurations/"+id, f.owner, oidcConfigDoc(vaultOIDCConfigType, map[string]any{"address": "http://vault.example.test"})); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("update to http = %d, want 422", rec.Code)
	}
}

func TestVaultOIDCConfiguration_ValidatesCACertificate(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	server.Close()

	create := func(ca string) map[string]any {
		return map[string]any{"address": "https://vault.example.test", "role": "r", "encoded-cacert": ca}
	}
	const invalid = "-----BEGIN CERTIFICATE-----\nbm90LWEtY2VydA==\n-----END CERTIFICATE-----"
	invalidValues := []string{"not a certificate", invalid, base64.StdEncoding.EncodeToString([]byte(invalid))}
	for _, ca := range invalidValues {
		rec := f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(vaultOIDCConfigType, create(ca)))
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "encoded-cacert") {
			t.Errorf("create with malformed CA = %d, want 422 naming encoded-cacert", rec.Code)
		}
		if rec.Code == http.StatusCreated {
			return // The invalid registration prevents a second create.
		}
	}

	id := f.create(t, vaultOIDCConfigType, create(string(cert)))
	path := "/oidc-configurations/" + id
	patch := func(ca string) *httptest.ResponseRecorder {
		return f.send(t, http.MethodPatch, path, f.owner, oidcConfigDoc(vaultOIDCConfigType, map[string]any{"encoded-cacert": ca}))
	}
	before := f.send(t, http.MethodGet, path, f.owner, nil).Body.String()
	for _, ca := range invalidValues {
		if rec := patch(ca); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "encoded-cacert") {
			t.Errorf("patch with malformed CA = %d, want 422 naming encoded-cacert", rec.Code)
		}
	}
	if after := f.send(t, http.MethodGet, path, f.owner, nil).Body.String(); after != before {
		t.Error("rejected patches changed the saved CA")
	}
	for _, ca := range []string{base64.StdEncoding.EncodeToString(cert), ""} {
		if rec := patch(ca); rec.Code != http.StatusOK {
			t.Fatalf("setting a base64 CA or clearing it = %d, want 200", rec.Code)
		}
		saved, err := repository.NewVaultOIDCConfigurationRepository(f.db).GetByID(id)
		if err != nil || saved.TLSCACertificate != ca {
			t.Fatalf("the updated CA was not saved: %v", err)
		}
	}
	if len(f.recorded.events) != 3 {
		t.Fatalf("audit events = %d, want one for each successful write", len(f.recorded.events))
	}
	for _, ev := range f.recorded.events {
		details, err := json.Marshal(ev.Details)
		if err != nil || strings.Contains(string(details), "BEGIN CERTIFICATE") ||
			strings.Contains(string(details), base64.StdEncoding.EncodeToString(cert)) {
			t.Error("audit details contain the CA certificate or could not be encoded")
		}
	}
}

// A change whose audit event cannot be written is not made.
func TestOIDCConfiguration_NoChangeWithoutItsEvent(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	for _, tt := range oidcConfigCases {
		t.Run(tt.configType, func(t *testing.T) {
			f.recorded.fail = errors.New("unavailable")
			if rec := f.send(t, http.MethodPost, f.collection(), f.owner, oidcConfigDoc(tt.configType, tt.create)); rec.Code != http.StatusInternalServerError {
				t.Errorf("create = %d, want 500", rec.Code)
			}
			f.recorded.fail = nil
			// A create that had been stored would refuse this one.
			path := "/oidc-configurations/" + f.create(t, tt.configType, tt.create)
			before := f.send(t, http.MethodGet, path, f.owner, nil).Body.String()

			f.recorded.fail = errors.New("unavailable")
			if rec := f.send(t, http.MethodPatch, path, f.owner, oidcConfigDoc(tt.configType, tt.update)); rec.Code != http.StatusInternalServerError {
				t.Errorf("update = %d, want 500", rec.Code)
			}
			if rec := f.send(t, http.MethodDelete, path, f.owner, nil); rec.Code != http.StatusInternalServerError {
				t.Errorf("delete = %d, want 500", rec.Code)
			}
			if after := f.send(t, http.MethodGet, path, f.owner, nil).Body.String(); after != before {
				t.Errorf("the configuration changed without an event: %s", after)
			}
			f.recorded.fail = nil
		})
	}
}

// Of several concurrent deletes one removes the configuration, and only that one is recorded.
func TestOIDCConfiguration_ConcurrentDeletesRecordOne(t *testing.T) {
	f := setupOIDCConfigFixture(t)
	id := f.create(t, awsOIDCConfigType, oidcConfigCases[0].create)
	codes := make([]int, 4)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() { codes[i] = f.send(t, http.MethodDelete, "/oidc-configurations/"+id, f.owner, nil).Code })
	}
	wg.Wait()
	slices.Sort(codes)
	if want := []int{204, 404, 404, 404}; !slices.Equal(codes, want) {
		t.Errorf("concurrent deletes = %v, want %v", codes, want)
	}
	deletes := 0
	for _, ev := range f.recorded.events {
		if ev.Action == "delete" {
			deletes++
		}
	}
	if deletes != 1 {
		t.Errorf("delete events = %d, want 1", deletes)
	}
}
