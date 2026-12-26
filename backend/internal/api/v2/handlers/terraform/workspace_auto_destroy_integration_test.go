// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Automatic destruction settings (auto-destroy-at and auto-destroy-activity-duration) are not
// supported: create and both update routes of a workspace must refuse any non-null value with 422
// without storing anything, accept null and absent attributes, and emit both attributes as null on
// single and list reads.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go -C backend test -tags integration -count=1 ./internal/api/v2/handlers/terraform -run TestWorkspaceAutoDestroy

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func assertAutoDestroyRefusal(t *testing.T, label string, rec *httptest.ResponseRecorder, wantAttrs ...string) {
	t.Helper()
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("%s: status = %d, want 422 (body %s)", label, rec.Code, rec.Body.String())
	}
	var doc jsonapi.ErrorDocument
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s: decoding error document: %v\n%s", label, err, rec.Body.String())
	}
	if len(doc.Errors) != len(wantAttrs) {
		t.Fatalf("%s: got %d errors, want %d (%s)", label, len(doc.Errors), len(wantAttrs), rec.Body.String())
	}
	byPointer := make(map[string]jsonapi.Error, len(doc.Errors))
	for _, e := range doc.Errors {
		if e.Status != "422" {
			t.Errorf("%s: error status = %q, want 422", label, e.Status)
		}
		if e.Source == nil || e.Source.Pointer == "" {
			t.Errorf("%s: error missing source.pointer: %+v", label, e)
			continue
		}
		byPointer[e.Source.Pointer] = e
	}
	for _, attr := range wantAttrs {
		ptr := "/data/attributes/" + attr
		e, ok := byPointer[ptr]
		if !ok {
			t.Errorf("%s: missing error with source.pointer %q in %s", label, ptr, rec.Body.String())
			continue
		}
		if e.Detail == nil {
			t.Errorf("%s: error for %s has no detail", label, attr)
			continue
		}
		detail := *e.Detail
		if !strings.Contains(detail, attr) {
			t.Errorf("%s: detail %q does not name %q", label, detail, attr)
		}
		if !strings.Contains(strings.ToLower(detail), "automatic destruction") || !strings.Contains(strings.ToLower(detail), "not supported") {
			t.Errorf("%s: detail %q does not say automatic destruction is not supported", label, detail)
		}
	}
}

func assertWorkspaceNullAutoDestroyAttrs(t *testing.T, where string, attrs map[string]any) {
	t.Helper()
	for _, attr := range []string{"auto-destroy-at", "auto-destroy-activity-duration"} {
		val, present := attrs[attr]
		if !present {
			t.Errorf("%s: attribute %q is missing, want explicit null", where, attr)
			continue
		}
		if val != nil {
			t.Errorf("%s: attribute %q = %v, want null", where, attr, val)
		}
	}
}

// captureGoTFEBody records the raw JSON body go-tfe sends for a single write request.
func captureGoTFEBody(t *testing.T, call func(client *tfe.Client) error) string {
	t.Helper()
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPatch {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("reading go-tfe request body: %v", err)
			}
			select {
			case bodies <- string(raw):
			default:
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
	}))
	defer srv.Close()
	client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("creating go-tfe client: %v", err)
	}
	if err := call(client); err == nil {
		t.Fatal("stub answered 422, expected go-tfe error")
	}
	select {
	case body := <-bodies:
		return body
	default:
		t.Fatal("go-tfe sent no request body")
		return ""
	}
}

func TestWorkspaceAutoDestroy_CreateAndUpdate(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	f.router.GET("/api/v2/organizations/:name/workspaces", f.h.ListByOrganization)
	wsRepo := repository.NewWorkspaceRepository(f.db)

	sendRawAs := func(as, method, path, rawBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(rawBody))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		if as != "" {
			req.Header.Set("X-Test-User", as)
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}

	sendRaw := func(method, path, rawBody string) *httptest.ResponseRecorder {
		return sendRawAs("", method, path, rawBody)
	}

	sendAttrsAs := func(as, method, path string, attrs map[string]any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(map[string]any{
			"data": map[string]any{"type": "workspaces", "attributes": attrs},
		}); err != nil {
			t.Fatalf("encoding request: %v", err)
		}
		return sendRawAs(as, method, path, buf.String())
	}

	sendAttrs := func(method, path string, attrs map[string]any) *httptest.ResponseRecorder {
		return sendAttrsAs("", method, path, attrs)
	}

	refusedCases := []struct {
		name      string
		extra     map[string]any
		wantAttrs []string
	}{
		{
			name:      "auto-destroy-at timestamp",
			extra:     map[string]any{"auto-destroy-at": "2027-01-01T00:00:00Z"},
			wantAttrs: []string{"auto-destroy-at"},
		},
		{
			name:      "auto-destroy-activity-duration value",
			extra:     map[string]any{"auto-destroy-activity-duration": "14d"},
			wantAttrs: []string{"auto-destroy-activity-duration"},
		},
		{
			name:      "auto-destroy-at empty string",
			extra:     map[string]any{"auto-destroy-at": ""},
			wantAttrs: []string{"auto-destroy-at"},
		},
		{
			name:      "auto-destroy-activity-duration empty string",
			extra:     map[string]any{"auto-destroy-activity-duration": ""},
			wantAttrs: []string{"auto-destroy-activity-duration"},
		},
		{
			name:      "auto-destroy-activity-duration non-string",
			extra:     map[string]any{"auto-destroy-activity-duration": 14},
			wantAttrs: []string{"auto-destroy-activity-duration"},
		},
		{
			name: "both set",
			extra: map[string]any{
				"auto-destroy-at":                "2027-01-01T00:00:00Z",
				"auto-destroy-activity-duration": "24h",
			},
			wantAttrs: []string{"auto-destroy-at", "auto-destroy-activity-duration"},
		},
	}

	for _, tc := range refusedCases {
		t.Run("create refused: "+tc.name, func(t *testing.T) {
			wsName := "ws-ad-refuse-" + strings.ReplaceAll(tc.name, " ", "-")
			attrs := map[string]any{
				"name":        wsName,
				"project-id":  f.projectID.String(),
				"description": "must not be stored",
				"auto-apply":  true,
			}
			for k, v := range tc.extra {
				attrs[k] = v
			}
			rec := sendAttrs(http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", attrs)
			assertAutoDestroyRefusal(t, tc.name, rec, tc.wantAttrs...)

			if _, err := wsRepo.GetByOrganizationAndName(f.orgName, wsName); !errors.Is(err, gorm.ErrRecordNotFound) {
				t.Errorf("workspace %q exists or failed unexpectedly after refusal: %v", wsName, err)
			}
		})
	}

	acceptedCases := []struct {
		name  string
		extra map[string]any
	}{
		{name: "both absent", extra: map[string]any{}},
		{name: "auto-destroy-at null", extra: map[string]any{"auto-destroy-at": nil}},
		{name: "auto-destroy-activity-duration null", extra: map[string]any{"auto-destroy-activity-duration": nil}},
		{name: "both null", extra: map[string]any{"auto-destroy-at": nil, "auto-destroy-activity-duration": nil}},
	}

	for _, tc := range acceptedCases {
		t.Run("create accepted: "+tc.name, func(t *testing.T) {
			id, name, attrs := f.create(t, tc.extra)
			assertWorkspaceNullAutoDestroyAttrs(t, "create response", attrs)

			for _, read := range []struct{ label, path string }{
				{"GET by id", "/api/v2/workspaces/" + id},
				{"GET by name", "/api/v2/organizations/" + f.orgName + "/workspaces/" + name},
			} {
				code, _, got := f.do(t, http.MethodGet, read.path, nil)
				if code != http.StatusOK {
					t.Fatalf("%s = %d, want 200", read.label, code)
				}
				assertWorkspaceNullAutoDestroyAttrs(t, read.label, got)
			}
		})
	}

	t.Run("list returns both attributes as null", func(t *testing.T) {
		rec := sendRaw(http.MethodGet, "/api/v2/organizations/"+f.orgName+"/workspaces", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
		var doc struct {
			Data []struct {
				ID         string         `json:"id"`
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("decoding list response: %v", err)
		}
		if len(doc.Data) == 0 {
			t.Fatal("workspace list is empty")
		}
		for _, ws := range doc.Data {
			assertWorkspaceNullAutoDestroyAttrs(t, "list item "+ws.ID, ws.Attributes)
		}
	})

	updateRoutes := []struct {
		name string
		path func(id, name string) string
	}{
		{"PATCH by ID", func(id, _ string) string { return "/api/v2/workspaces/" + id }},
		{"PATCH by org and name", func(_, name string) string {
			return "/api/v2/organizations/" + f.orgName + "/workspaces/" + name
		}},
	}

	for _, route := range updateRoutes {
		id, name, _ := f.create(t, map[string]any{"description": "original", "auto-apply": false})
		path := route.path(id, name)

		for _, tc := range refusedCases {
			t.Run(route.name+" refused: "+tc.name, func(t *testing.T) {
				attrs := map[string]any{"description": "mutated", "auto-apply": true}
				for k, v := range tc.extra {
					attrs[k] = v
				}
				rec := sendAttrs(http.MethodPatch, path, attrs)
				assertAutoDestroyRefusal(t, route.name+" "+tc.name, rec, tc.wantAttrs...)

				ws, err := wsRepo.GetByID(id)
				if err != nil {
					t.Fatalf("reloading workspace: %v", err)
				}
				if ws.Description != "original" || ws.AutoApply {
					t.Errorf("workspace changed after refusal: description=%q auto_apply=%t", ws.Description, ws.AutoApply)
				}
			})
		}

		for _, tc := range acceptedCases {
			t.Run(route.name+" accepted: "+tc.name, func(t *testing.T) {
				wantDesc := "accepted " + tc.name
				attrs := map[string]any{"description": wantDesc}
				for k, v := range tc.extra {
					attrs[k] = v
				}
				rec := sendAttrs(http.MethodPatch, path, attrs)
				if rec.Code != http.StatusOK {
					t.Fatalf("PATCH = %d, want 200 (%s)", rec.Code, rec.Body.String())
				}
				var doc struct {
					Data struct {
						Attributes map[string]any `json:"attributes"`
					} `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
					t.Fatalf("decoding PATCH response: %v", err)
				}
				assertWorkspaceNullAutoDestroyAttrs(t, route.name+" response", doc.Data.Attributes)
				ws, err := wsRepo.GetByID(id)
				if err != nil {
					t.Fatalf("reloading workspace: %v", err)
				}
				if ws.Description != wantDesc {
					t.Errorf("stored description = %q, want %q", ws.Description, wantDesc)
				}
			})
		}
	}

	t.Run("unauthorized caller keeps 403", func(t *testing.T) {
		sfx := uuid.NewString()[:8]
		member := &models.User{
			ID:             uuid.New(),
			ZitadelSubject: "wsad-member-" + sfx,
			Email:          "wsad-member-" + sfx + "@test.local",
		}
		membership := &models.OrganizationMember{
			ID:             uuid.New(),
			OrganizationID: f.orgID,
			UserID:         member.ID,
		}
		for _, obj := range []any{member, membership} {
			if err := f.db.Create(obj).Error; err != nil {
				t.Fatalf("seeding %T: %v", obj, err)
			}
		}
		t.Cleanup(func() {
			f.db.Where("id = ?", membership.ID).Delete(&models.OrganizationMember{})
			f.db.Where("id = ?", member.ID).Delete(&models.User{})
		})

		deniedCreateName := "ws-ad-denied-create-" + sfx
		rec := sendAttrsAs(member.ID.String(), http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", map[string]any{
			"name":                           deniedCreateName,
			"project-id":                     f.projectID.String(),
			"auto-destroy-activity-duration": "14d",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("denied POST = %d, want 403 (%s)", rec.Code, rec.Body.String())
		}
		if _, err := wsRepo.GetByOrganizationAndName(f.orgName, deniedCreateName); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Errorf("denied create workspace %q exists or failed unexpectedly: %v", deniedCreateName, err)
		}

		wsID, wsName, _ := f.create(t, map[string]any{"description": "original"})
		for _, route := range updateRoutes {
			t.Run(route.name, func(t *testing.T) {
				rec := sendAttrsAs(member.ID.String(), http.MethodPatch, route.path(wsID, wsName), map[string]any{
					"description":                    "mutated",
					"auto-destroy-activity-duration": "14d",
				})
				if rec.Code != http.StatusForbidden {
					t.Errorf("denied %s = %d, want 403 (%s)", route.name, rec.Code, rec.Body.String())
				}
				ws, err := wsRepo.GetByID(wsID)
				if err != nil {
					t.Fatalf("reloading workspace: %v", err)
				}
				if ws.Description != "original" {
					t.Errorf("workspace description changed after denied %s: got %q, want original", route.name, ws.Description)
				}
			})
		}
	})

	t.Run("go-tfe wire payloads for workspace create and update", func(t *testing.T) {
		bothAttrs := []string{"auto-destroy-at", "auto-destroy-activity-duration"}

		createUnset := captureGoTFEBody(t, func(c *tfe.Client) error {
			_, err := c.Workspaces.Create(t.Context(), f.orgName, tfe.WorkspaceCreateOptions{
				Name: tfe.String("ws-gotfe-unset"),
			})
			return err
		})
		assertCapturedAutoDestroyWireAttrs(t, createUnset, bothAttrs, nil, nil)
		if rec := sendRaw(http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", createUnset); rec.Code != http.StatusCreated {
			t.Fatalf("go-tfe unset create = %d, want 201 (%s)", rec.Code, rec.Body.String())
		}

		createNulls := captureGoTFEBody(t, func(c *tfe.Client) error {
			_, err := c.Workspaces.Create(t.Context(), f.orgName, tfe.WorkspaceCreateOptions{
				Name:                        tfe.String("ws-gotfe-nulls"),
				AutoDestroyAt:               tfejsonapi.NewNullNullableAttr[time.Time](),
				AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
			})
			return err
		})
		assertCapturedAutoDestroyWireAttrs(t, createNulls, nil, bothAttrs, nil)
		rec := sendRaw(http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", createNulls)
		if rec.Code != http.StatusCreated {
			t.Fatalf("go-tfe null create = %d, want 201 (%s)", rec.Code, rec.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatalf("decoding created workspace: %v", err)
		}

		createSet := captureGoTFEBody(t, func(c *tfe.Client) error {
			_, err := c.Workspaces.Create(t.Context(), f.orgName, tfe.WorkspaceCreateOptions{
				Name:                        tfe.String("ws-gotfe-set"),
				AutoDestroyAt:               tfejsonapi.NewNullableAttrWithValue(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)),
				AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("14d"),
			})
			return err
		})
		assertCapturedAutoDestroyWireAttrs(t, createSet, nil, nil, bothAttrs)
		assertAutoDestroyRefusal(t, "go-tfe set create",
			sendRaw(http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", createSet),
			"auto-destroy-at", "auto-destroy-activity-duration")

		updateNulls := captureGoTFEBody(t, func(c *tfe.Client) error {
			_, err := c.Workspaces.UpdateByID(t.Context(), created.Data.ID, tfe.WorkspaceUpdateOptions{
				Description:                 tfe.String("go-tfe updated"),
				AutoDestroyAt:               tfejsonapi.NewNullNullableAttr[time.Time](),
				AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
			})
			return err
		})
		assertCapturedAutoDestroyWireAttrs(t, updateNulls, nil, bothAttrs, nil)
		if rec := sendRaw(http.MethodPatch, "/api/v2/workspaces/"+created.Data.ID, updateNulls); rec.Code != http.StatusOK {
			t.Fatalf("go-tfe null update = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}

		updateSet := captureGoTFEBody(t, func(c *tfe.Client) error {
			_, err := c.Workspaces.UpdateByID(t.Context(), created.Data.ID, tfe.WorkspaceUpdateOptions{
				AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("7d"),
			})
			return err
		})
		assertCapturedAutoDestroyWireAttrs(t, updateSet, []string{"auto-destroy-at"}, nil, []string{"auto-destroy-activity-duration"})
		assertAutoDestroyRefusal(t, "go-tfe set update",
			sendRaw(http.MethodPatch, "/api/v2/workspaces/"+created.Data.ID, updateSet),
			"auto-destroy-activity-duration")
	})
}
