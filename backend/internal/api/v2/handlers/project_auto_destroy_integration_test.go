// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Automatic destruction settings (auto-destroy-at and auto-destroy-activity-duration) are not
// supported: create and both update routes of a project must refuse any non-null value with 422
// without storing anything, accept null and absent attributes, and emit
// auto-destroy-activity-duration as null on single and list reads.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go -C backend test -tags integration -count=1 ./internal/api/v2/handlers -run TestProjectAutoDestroy

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

func assertProjectAutoDestroyRefusal(t *testing.T, label string, rec *httptest.ResponseRecorder, wantAttrs ...string) {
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

func assertProjectNullAutoDestroyAttr(t *testing.T, where string, doc map[string]any) {
	t.Helper()
	attrs := projectAttributes(t, doc)
	val, present := attrs["auto-destroy-activity-duration"]
	if !present {
		t.Errorf("%s: attribute auto-destroy-activity-duration is missing, want explicit null", where)
	} else if val != nil {
		t.Errorf("%s: attribute auto-destroy-activity-duration = %v, want null", where, val)
	}
	if _, hasAt := attrs["auto-destroy-at"]; hasAt {
		t.Errorf("%s: project response must not carry auto-destroy-at", where)
	}
}

func captureGoTFEProjectBody(t *testing.T, call func(client *tfe.Client) error) string {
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

func TestProjectAutoDestroy_CreateAndUpdate(t *testing.T) {
	f := newProjectRoutesFixture(t)
	collection := "/organizations/" + f.org.Name + "/projects"

	sendRaw := func(as string, method, path, rawBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(rawBody))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", as)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}

	sendAttrs := func(as string, method, path string, attrs map[string]any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(map[string]any{
			"data": map[string]any{"type": "projects", "attributes": attrs},
		}); err != nil {
			t.Fatalf("encoding request: %v", err)
		}
		return sendRaw(as, method, path, buf.String())
	}

	refusedCases := []struct {
		name      string
		extra     map[string]any
		wantAttrs []string
	}{
		{
			name:      "auto-destroy-activity-duration value",
			extra:     map[string]any{"auto-destroy-activity-duration": "14d"},
			wantAttrs: []string{"auto-destroy-activity-duration"},
		},
		{
			name:      "auto-destroy-at timestamp",
			extra:     map[string]any{"auto-destroy-at": "2027-01-01T00:00:00Z"},
			wantAttrs: []string{"auto-destroy-at"},
		},
		{
			name:      "auto-destroy-activity-duration empty string",
			extra:     map[string]any{"auto-destroy-activity-duration": ""},
			wantAttrs: []string{"auto-destroy-activity-duration"},
		},
		{
			name:      "auto-destroy-at empty string",
			extra:     map[string]any{"auto-destroy-at": ""},
			wantAttrs: []string{"auto-destroy-at"},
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
			projName := "proj-ad-refuse-" + strings.ReplaceAll(tc.name, " ", "-")
			attrs := map[string]any{
				"name":        projName,
				"description": "must not be stored",
			}
			for k, v := range tc.extra {
				attrs[k] = v
			}
			rec := sendAttrs(f.manager.ID.String(), http.MethodPost, collection, attrs)
			assertProjectAutoDestroyRefusal(t, tc.name, rec, tc.wantAttrs...)

			if code, _ := f.do(t, f.manager, http.MethodGet, collection+"/"+projName, nil); code != http.StatusNotFound {
				t.Errorf("GET refused project %q = %d, want 404", projName, code)
			}
		})
	}

	acceptedCases := []struct {
		name  string
		extra map[string]any
	}{
		{name: "both absent", extra: map[string]any{}},
		{name: "auto-destroy-activity-duration null", extra: map[string]any{"auto-destroy-activity-duration": nil}},
		{name: "auto-destroy-at null", extra: map[string]any{"auto-destroy-at": nil}},
		{name: "both null", extra: map[string]any{"auto-destroy-at": nil, "auto-destroy-activity-duration": nil}},
	}

	for _, tc := range acceptedCases {
		t.Run("create accepted: "+tc.name, func(t *testing.T) {
			projName := "proj-ad-ok-" + strings.ReplaceAll(tc.name, " ", "-")
			attrs := map[string]any{"name": projName, "description": "initial"}
			for k, v := range tc.extra {
				attrs[k] = v
			}
			code, created := f.do(t, f.manager, http.MethodPost, collection, attrs)
			if code != http.StatusCreated {
				t.Fatalf("create = %d, want 201 (%v)", code, created)
			}
			assertProjectNullAutoDestroyAttr(t, "create response", created)
			data, _ := created["data"].(map[string]any)
			id, _ := data["id"].(string)

			for _, path := range []string{collection + "/" + projName, "/projects/" + id} {
				code, doc := f.do(t, f.manager, http.MethodGet, path, nil)
				if code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", path, code)
				}
				assertProjectNullAutoDestroyAttr(t, "GET "+path, doc)
			}
		})
	}

	t.Run("list returns auto-destroy-activity-duration as null", func(t *testing.T) {
		code, doc := f.do(t, f.manager, http.MethodGet, collection, nil)
		if code != http.StatusOK {
			t.Fatalf("list = %d, want 200", code)
		}
		rows, _ := doc["data"].([]any)
		if len(rows) == 0 {
			t.Fatal("project list is empty")
		}
		for i, row := range rows {
			assertProjectNullAutoDestroyAttr(t, "list item", map[string]any{"data": row})
			_ = i
		}
	})

	updateRoutes := []struct {
		name string
		path func(id, name string) string
	}{
		{"PATCH by org and name", func(_, name string) string { return collection + "/" + name }},
		{"PATCH by ID", func(id, _ string) string { return "/projects/" + id }},
	}

	for i, route := range updateRoutes {
		projName := "proj-ad-upd-" + string(rune('a'+i))
		code, created := f.do(t, f.manager, http.MethodPost, collection, map[string]any{
			"name":        projName,
			"description": "original",
		})
		if code != http.StatusCreated {
			t.Fatalf("seed project = %d (%v)", code, created)
		}
		data, _ := created["data"].(map[string]any)
		id, _ := data["id"].(string)
		path := route.path(id, projName)

		for _, tc := range refusedCases {
			t.Run(route.name+" refused: "+tc.name, func(t *testing.T) {
				attrs := map[string]any{"description": "mutated"}
				for k, v := range tc.extra {
					attrs[k] = v
				}
				rec := sendAttrs(f.manager.ID.String(), http.MethodPatch, path, attrs)
				assertProjectAutoDestroyRefusal(t, route.name+" "+tc.name, rec, tc.wantAttrs...)

				_, got := f.do(t, f.manager, http.MethodGet, "/projects/"+id, nil)
				if desc := projectAttributes(t, got)["description"]; desc != "original" {
					t.Errorf("project description changed after refusal: got %v, want original", desc)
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
				code, doc := f.do(t, f.manager, http.MethodPatch, path, attrs)
				if code != http.StatusOK {
					t.Fatalf("PATCH = %d, want 200 (%v)", code, doc)
				}
				assertProjectNullAutoDestroyAttr(t, route.name+" response", doc)
				_, got := f.do(t, f.manager, http.MethodGet, "/projects/"+id, nil)
				if desc := projectAttributes(t, got)["description"]; desc != wantDesc {
					t.Errorf("stored description = %v, want %q", desc, wantDesc)
				}
			})
		}
	}

	t.Run("unauthorized caller keeps 403", func(t *testing.T) {
		rec := sendAttrs(f.reader.ID.String(), http.MethodPost, collection, map[string]any{
			"name":                           "no-perm",
			"auto-destroy-activity-duration": "14d",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("reader POST = %d, want 403 (%s)", rec.Code, rec.Body.String())
		}

		projName := "proj-ad-denied-upd"
		code, created := f.do(t, f.manager, http.MethodPost, collection, map[string]any{
			"name":        projName,
			"description": "original",
		})
		if code != http.StatusCreated {
			t.Fatalf("seed project = %d (%v)", code, created)
		}
		data, _ := created["data"].(map[string]any)
		id, _ := data["id"].(string)

		for _, route := range updateRoutes {
			t.Run(route.name, func(t *testing.T) {
				rec := sendAttrs(f.reader.ID.String(), http.MethodPatch, route.path(id, projName), map[string]any{
					"description":                    "mutated",
					"auto-destroy-activity-duration": "14d",
				})
				if rec.Code != http.StatusForbidden {
					t.Errorf("reader %s = %d, want 403 (%s)", route.name, rec.Code, rec.Body.String())
				}
				_, got := f.do(t, f.manager, http.MethodGet, "/projects/"+id, nil)
				if desc := projectAttributes(t, got)["description"]; desc != "original" {
					t.Errorf("project description changed after denied %s: got %v, want original", route.name, desc)
				}
			})
		}
	})

	t.Run("go-tfe wire payloads for project create and update", func(t *testing.T) {
		bothAttrs := []string{"auto-destroy-at", "auto-destroy-activity-duration"}

		createUnset := captureGoTFEProjectBody(t, func(c *tfe.Client) error {
			_, err := c.Projects.Create(t.Context(), f.org.Name, tfe.ProjectCreateOptions{
				Name: "proj-gotfe-unset",
			})
			return err
		})
		assertCapturedProjectAutoDestroyWireAttrs(t, createUnset, bothAttrs, nil, nil)
		if rec := sendRaw(f.manager.ID.String(), http.MethodPost, collection, createUnset); rec.Code != http.StatusCreated {
			t.Fatalf("go-tfe unset create = %d, want 201 (%s)", rec.Code, rec.Body.String())
		}

		createNull := captureGoTFEProjectBody(t, func(c *tfe.Client) error {
			_, err := c.Projects.Create(t.Context(), f.org.Name, tfe.ProjectCreateOptions{
				Name:                        "proj-gotfe-null",
				AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
			})
			return err
		})
		assertCapturedProjectAutoDestroyWireAttrs(t, createNull, []string{"auto-destroy-at"}, []string{"auto-destroy-activity-duration"}, nil)
		rec := sendRaw(f.manager.ID.String(), http.MethodPost, collection, createNull)
		if rec.Code != http.StatusCreated {
			t.Fatalf("go-tfe null create = %d, want 201 (%s)", rec.Code, rec.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatalf("decoding created project: %v", err)
		}

		createSet := captureGoTFEProjectBody(t, func(c *tfe.Client) error {
			_, err := c.Projects.Create(t.Context(), f.org.Name, tfe.ProjectCreateOptions{
				Name:                        "proj-gotfe-set",
				AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("14d"),
			})
			return err
		})
		assertCapturedProjectAutoDestroyWireAttrs(t, createSet, []string{"auto-destroy-at"}, nil, []string{"auto-destroy-activity-duration"})
		assertProjectAutoDestroyRefusal(t, "go-tfe set create",
			sendRaw(f.manager.ID.String(), http.MethodPost, collection, createSet),
			"auto-destroy-activity-duration")

		updateNull := captureGoTFEProjectBody(t, func(c *tfe.Client) error {
			_, err := c.Projects.Update(t.Context(), created.Data.ID, tfe.ProjectUpdateOptions{
				Description:                 tfe.String("go-tfe updated"),
				AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
			})
			return err
		})
		assertCapturedProjectAutoDestroyWireAttrs(t, updateNull, []string{"auto-destroy-at"}, []string{"auto-destroy-activity-duration"}, nil)
		if rec := sendRaw(f.manager.ID.String(), http.MethodPatch, "/projects/"+created.Data.ID, updateNull); rec.Code != http.StatusOK {
			t.Fatalf("go-tfe null update = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}

		updateSet := captureGoTFEProjectBody(t, func(c *tfe.Client) error {
			_, err := c.Projects.Update(t.Context(), created.Data.ID, tfe.ProjectUpdateOptions{
				AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("7d"),
			})
			return err
		})
		assertCapturedProjectAutoDestroyWireAttrs(t, updateSet, []string{"auto-destroy-at"}, nil, []string{"auto-destroy-activity-duration"})
		assertProjectAutoDestroyRefusal(t, "go-tfe set update",
			sendRaw(f.manager.ID.String(), http.MethodPatch, "/projects/"+created.Data.ID, updateSet),
			"auto-destroy-activity-duration")
	})
}
