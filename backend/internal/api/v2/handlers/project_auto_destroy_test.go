// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	terraform "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

func assertCapturedProjectAutoDestroyWireAttrs(t *testing.T, body string, wantAbsent, wantNull, wantSet []string) {
	t.Helper()
	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decoding captured body %s: %v", body, err)
	}
	for _, key := range wantAbsent {
		if val, present := doc.Data.Attributes[key]; present {
			t.Errorf("captured body has %q = %v, want key absent (body %s)", key, val, body)
		}
	}
	for _, key := range wantNull {
		val, present := doc.Data.Attributes[key]
		if !present {
			t.Errorf("captured body omits %q, want explicit null (body %s)", key, body)
		} else if val != nil {
			t.Errorf("captured body has %q = %v, want null (body %s)", key, val, body)
		}
	}
	for _, key := range wantSet {
		val, present := doc.Data.Attributes[key]
		if !present {
			t.Errorf("captured body omits %q, want non-null value (body %s)", key, body)
		} else if val == nil {
			t.Errorf("captured body has %q = null, want non-null value (body %s)", key, body)
		}
	}
}

func captureGoTFEProjectWriteBody(t *testing.T, call func(client *tfe.Client) error) string {
	t.Helper()
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPatch {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("reading go-tfe body: %v", err)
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
		t.Fatal("go-tfe sent no body")
		return ""
	}
}

func TestProjectUnsupportedAutoDestroyOptions(t *testing.T) {
	decodeCreate := func(raw []byte) (terraform.UnsupportedAutoDestroyOptions, error) {
		var req CreateProjectRequestV2
		if err := json.Unmarshal(raw, &req); err != nil {
			return terraform.UnsupportedAutoDestroyOptions{}, err
		}
		return req.Data.Attributes.UnsupportedAutoDestroyOptions, nil
	}
	decodeUpdate := func(raw []byte) (terraform.UnsupportedAutoDestroyOptions, error) {
		var req UpdateProjectRequestV2
		if err := json.Unmarshal(raw, &req); err != nil {
			return terraform.UnsupportedAutoDestroyOptions{}, err
		}
		return req.Data.Attributes.UnsupportedAutoDestroyOptions, nil
	}
	bothAttrs := []string{"auto-destroy-at", "auto-destroy-activity-duration"}

	tests := []struct {
		name       string
		decode     func([]byte) (terraform.UnsupportedAutoDestroyOptions, error)
		body       string
		wantAbsent []string
		wantNull   []string
		wantSet    []string
		wantAttrs  []string
	}{
		{
			name:   "go-tfe project create unset",
			decode: decodeCreate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Create(t.Context(), "acme", tfe.ProjectCreateOptions{Name: "proj"})
				return err
			}),
			wantAbsent: bothAttrs,
		},
		{
			name:   "go-tfe project create explicit null",
			decode: decodeCreate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Create(t.Context(), "acme", tfe.ProjectCreateOptions{
					Name:                        "proj",
					AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
				})
				return err
			}),
			wantNull:   []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
		},
		{
			name:   "go-tfe project create duration",
			decode: decodeCreate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Create(t.Context(), "acme", tfe.ProjectCreateOptions{
					Name:                        "proj",
					AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("14d"),
				})
				return err
			}),
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:   "go-tfe project update unset",
			decode: decodeUpdate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Update(t.Context(), "prj-abc", tfe.ProjectUpdateOptions{
					Description: tfe.String("desc"),
				})
				return err
			}),
			wantAbsent: bothAttrs,
		},
		{
			name:   "go-tfe project update explicit null",
			decode: decodeUpdate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Update(t.Context(), "prj-abc", tfe.ProjectUpdateOptions{
					AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
				})
				return err
			}),
			wantNull:   []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
		},
		{
			name:   "go-tfe project update duration",
			decode: decodeUpdate,
			body: captureGoTFEProjectWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Projects.Update(t.Context(), "prj-abc", tfe.ProjectUpdateOptions{
					AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("24h"),
				})
				return err
			}),
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:       "raw JSON project create duplicate key null then value",
			decode:     decodeCreate,
			body:       `{"data":{"type":"projects","attributes":{"name":"proj","auto-destroy-activity-duration":null,"auto-destroy-activity-duration":"14d"}}}`,
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:       "raw JSON project update duplicate key value then null",
			decode:     decodeUpdate,
			body:       `{"data":{"type":"projects","attributes":{"auto-destroy-activity-duration":"14d","auto-destroy-activity-duration":null}}}`,
			wantNull:   []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
		},
	}

	gin.SetMode(gin.TestMode)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertCapturedProjectAutoDestroyWireAttrs(t, tt.body, tt.wantAbsent, tt.wantNull, tt.wantSet)
			opts, err := tt.decode([]byte(tt.body))
			if err != nil {
				t.Fatalf("unmarshaling body %s: %v", tt.body, err)
			}
			byName := map[string]jsonapi.Nullable[json.RawMessage]{
				"auto-destroy-at":                opts.AutoDestroyAt,
				"auto-destroy-activity-duration": opts.AutoDestroyActivityDuration,
			}
			for _, key := range tt.wantAbsent {
				if got := byName[key]; got.Present || got.Null {
					t.Errorf("decoded %q = {Present:%t Null:%t}, want absent", key, got.Present, got.Null)
				}
			}
			for _, key := range tt.wantNull {
				if got := byName[key]; !got.Present || !got.Null {
					t.Errorf("decoded %q = {Present:%t Null:%t}, want present null", key, got.Present, got.Null)
				}
			}
			for _, key := range tt.wantSet {
				if got := byName[key]; !got.Present || got.Null {
					t.Errorf("decoded %q = {Present:%t Null:%t}, want present non-null", key, got.Present, got.Null)
				}
			}

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			refused := opts.RefuseAutoDestroy(c)
			if len(tt.wantAttrs) == 0 {
				if refused {
					t.Fatalf("expected acceptance, got refusal: %s", rec.Body.String())
				}
				return
			}
			if !refused {
				t.Fatalf("expected refusal for %v, got accepted (body %s)", tt.wantAttrs, tt.body)
			}
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", rec.Code)
			}
			var doc jsonapi.ErrorDocument
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("decoding error doc: %v", err)
			}
			if len(doc.Errors) != len(tt.wantAttrs) {
				t.Fatalf("got %d errors, want %d: %s", len(doc.Errors), len(tt.wantAttrs), rec.Body.String())
			}
			for i, attr := range tt.wantAttrs {
				e := doc.Errors[i]
				if e.Source == nil || e.Source.Pointer != "/data/attributes/"+attr {
					t.Errorf("error[%d].source = %+v, want pointer /data/attributes/%s", i, e.Source, attr)
				}
				if e.Detail == nil || !strings.Contains(*e.Detail, attr) || !strings.Contains(*e.Detail, "automatic destruction") {
					t.Errorf("error[%d].detail = %v, want %q and automatic destruction", i, e.Detail, attr)
				}
			}
		})
	}
}

func TestFormatProjectResponse_AutoDestroyAttrIsNull(t *testing.T) {
	project := &models.Project{
		ID:        uuid.New(),
		Name:      "auto-destroy-read",
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	raw, err := json.Marshal(jsonapi.Document{Data: formatProjectResponse(project, "acme")})
	if err != nil {
		t.Fatalf("marshaling project response: %v", err)
	}
	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshaling project response: %v", err)
	}
	val, present := doc.Data.Attributes["auto-destroy-activity-duration"]
	if !present {
		t.Error("attribute auto-destroy-activity-duration missing from project response")
	} else if val != nil {
		t.Errorf("attribute auto-destroy-activity-duration = %v, want null", val)
	}
	if _, hasAt := doc.Data.Attributes["auto-destroy-at"]; hasAt {
		t.Error("project response must not carry auto-destroy-at")
	}

	var decoded tfe.Project
	if err := tfejsonapi.UnmarshalPayload(strings.NewReader(string(raw)), &decoded); err != nil {
		t.Fatalf("go-tfe unmarshal project response: %v", err)
	}
	if decoded.AutoDestroyActivityDuration.IsSpecified() {
		t.Error("go-tfe AutoDestroyActivityDuration.IsSpecified() = true, want false")
	}
}
