// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

// goTFEWriteBody captures the JSON body go-tfe sends for a single create or update call, so these
// tests check the exact wire form the stock tfe provider produces.
func goTFEWriteBody(t *testing.T, call func(client *tfe.Client) error) string {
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

func assertCapturedAutoDestroyWireAttrs(t *testing.T, body string, wantAbsent, wantNull, wantSet []string) {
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

func assertDecodedAutoDestroyState(t *testing.T, opts UnsupportedAutoDestroyOptions, wantAbsent, wantNull, wantSet []string) {
	t.Helper()
	byName := map[string]jsonapi.Nullable[json.RawMessage]{
		"auto-destroy-at":                opts.AutoDestroyAt,
		"auto-destroy-activity-duration": opts.AutoDestroyActivityDuration,
	}
	for _, key := range wantAbsent {
		got := byName[key]
		if got.Present || got.Null {
			t.Errorf("decoded %q = {Present:%t Null:%t}, want absent", key, got.Present, got.Null)
		}
	}
	for _, key := range wantNull {
		got := byName[key]
		if !got.Present || !got.Null {
			t.Errorf("decoded %q = {Present:%t Null:%t}, want present null", key, got.Present, got.Null)
		}
	}
	for _, key := range wantSet {
		got := byName[key]
		if !got.Present || got.Null {
			t.Errorf("decoded %q = {Present:%t Null:%t}, want present non-null", key, got.Present, got.Null)
		}
	}
}

func decodeWorkspaceCreateAutoDestroy(raw []byte) (UnsupportedAutoDestroyOptions, error) {
	var req CreateWorkspaceRequestV2
	if err := json.Unmarshal(raw, &req); err != nil {
		return UnsupportedAutoDestroyOptions{}, err
	}
	return req.Data.Attributes.UnsupportedAutoDestroyOptions, nil
}

func decodeWorkspaceUpdateAutoDestroy(raw []byte) (UnsupportedAutoDestroyOptions, error) {
	var req UpdateWorkspaceRequestV2
	if err := json.Unmarshal(raw, &req); err != nil {
		return UnsupportedAutoDestroyOptions{}, err
	}
	return req.Data.Attributes.UnsupportedAutoDestroyOptions, nil
}

func TestUnsupportedAutoDestroyOptions(t *testing.T) {
	bothAttrs := []string{"auto-destroy-at", "auto-destroy-activity-duration"}
	tests := []struct {
		name       string
		decode     func([]byte) (UnsupportedAutoDestroyOptions, error)
		body       string
		wantAbsent []string
		wantNull   []string
		wantSet    []string
		wantAttrs  []string // empty means accepted
	}{
		{
			name:   "go-tfe workspace create unset",
			decode: decodeWorkspaceCreateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.Create(t.Context(), "acme", tfe.WorkspaceCreateOptions{Name: tfe.String("ws")})
				return err
			}),
			wantAbsent: bothAttrs,
		},
		{
			name:   "go-tfe workspace create explicit nulls",
			decode: decodeWorkspaceCreateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.Create(t.Context(), "acme", tfe.WorkspaceCreateOptions{
					Name:                        tfe.String("ws"),
					AutoDestroyAt:               tfejsonapi.NewNullNullableAttr[time.Time](),
					AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
				})
				return err
			}),
			wantNull: bothAttrs,
		},
		{
			name:   "go-tfe workspace create empty duration string is omitted by go-tfe",
			decode: decodeWorkspaceCreateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.Create(t.Context(), "acme", tfe.WorkspaceCreateOptions{
					Name:                        tfe.String("ws"),
					AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue(""),
				})
				return err
			}),
			wantAbsent: bothAttrs,
		},
		{
			name:   "go-tfe workspace create timestamp",
			decode: decodeWorkspaceCreateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.Create(t.Context(), "acme", tfe.WorkspaceCreateOptions{
					Name:          tfe.String("ws"),
					AutoDestroyAt: tfejsonapi.NewNullableAttrWithValue(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)),
				})
				return err
			}),
			wantSet:    []string{"auto-destroy-at"},
			wantAbsent: []string{"auto-destroy-activity-duration"},
			wantAttrs:  []string{"auto-destroy-at"},
		},
		{
			name:   "go-tfe workspace update unset",
			decode: decodeWorkspaceUpdateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.UpdateByID(t.Context(), "ws-abc", tfe.WorkspaceUpdateOptions{
					Description: tfe.String("desc"),
				})
				return err
			}),
			wantAbsent: bothAttrs,
		},
		{
			name:   "go-tfe workspace update explicit nulls",
			decode: decodeWorkspaceUpdateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.UpdateByID(t.Context(), "ws-abc", tfe.WorkspaceUpdateOptions{
					AutoDestroyAt:               tfejsonapi.NewNullNullableAttr[time.Time](),
					AutoDestroyActivityDuration: tfejsonapi.NewNullNullableAttr[string](),
				})
				return err
			}),
			wantNull: bothAttrs,
		},
		{
			name:   "go-tfe workspace update duration",
			decode: decodeWorkspaceUpdateAutoDestroy,
			body: goTFEWriteBody(t, func(c *tfe.Client) error {
				_, err := c.Workspaces.UpdateByID(t.Context(), "ws-abc", tfe.WorkspaceUpdateOptions{
					AutoDestroyActivityDuration: tfejsonapi.NewNullableAttrWithValue("14d"),
				})
				return err
			}),
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:       "raw JSON empty string auto-destroy-at",
			decode:     decodeWorkspaceCreateAutoDestroy,
			body:       `{"data":{"type":"workspaces","attributes":{"name":"ws","auto-destroy-at":""}}}`,
			wantSet:    []string{"auto-destroy-at"},
			wantAbsent: []string{"auto-destroy-activity-duration"},
			wantAttrs:  []string{"auto-destroy-at"},
		},
		{
			name:       "raw JSON empty string auto-destroy-activity-duration",
			decode:     decodeWorkspaceUpdateAutoDestroy,
			body:       `{"data":{"type":"workspaces","attributes":{"auto-destroy-activity-duration":""}}}`,
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:      "raw JSON non-string value",
			decode:    decodeWorkspaceUpdateAutoDestroy,
			body:      `{"data":{"type":"workspaces","attributes":{"auto-destroy-at":false,"auto-destroy-activity-duration":14}}}`,
			wantSet:   bothAttrs,
			wantAttrs: bothAttrs,
		},
		{
			name:       "raw JSON duplicate key null then value",
			decode:     decodeWorkspaceUpdateAutoDestroy,
			body:       `{"data":{"type":"workspaces","attributes":{"auto-destroy-activity-duration":null,"auto-destroy-activity-duration":"14d"}}}`,
			wantSet:    []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
			wantAttrs:  []string{"auto-destroy-activity-duration"},
		},
		{
			name:       "raw JSON duplicate key value then null",
			decode:     decodeWorkspaceUpdateAutoDestroy,
			body:       `{"data":{"type":"workspaces","attributes":{"auto-destroy-activity-duration":"14d","auto-destroy-activity-duration":null}}}`,
			wantNull:   []string{"auto-destroy-activity-duration"},
			wantAbsent: []string{"auto-destroy-at"},
		},
	}

	gin.SetMode(gin.TestMode)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertCapturedAutoDestroyWireAttrs(t, tt.body, tt.wantAbsent, tt.wantNull, tt.wantSet)
			opts, err := tt.decode([]byte(tt.body))
			if err != nil {
				t.Fatalf("unmarshaling body %s: %v", tt.body, err)
			}
			assertDecodedAutoDestroyState(t, opts, tt.wantAbsent, tt.wantNull, tt.wantSet)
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

func TestFormatWorkspaceResponse_AutoDestroyAttrsAreNull(t *testing.T) {
	ws := &models.Workspace{
		ID:        "ws-ad-read",
		Name:      "auto-destroy-read",
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	raw, err := json.Marshal(jsonapi.Document{Data: formatWorkspaceResponse(ws)})
	if err != nil {
		t.Fatalf("marshaling workspace response: %v", err)
	}
	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshaling workspace response: %v", err)
	}
	for _, attr := range []string{"auto-destroy-at", "auto-destroy-activity-duration"} {
		val, present := doc.Data.Attributes[attr]
		if !present {
			t.Errorf("attribute %q missing from workspace response", attr)
		} else if val != nil {
			t.Errorf("attribute %q = %v, want null", attr, val)
		}
	}

	var decoded tfe.Workspace
	if err := tfejsonapi.UnmarshalPayload(strings.NewReader(string(raw)), &decoded); err != nil {
		t.Fatalf("go-tfe unmarshal workspace response: %v", err)
	}
	if decoded.AutoDestroyAt.IsSpecified() {
		t.Errorf("go-tfe AutoDestroyAt.IsSpecified() = true, want false")
	}
	if decoded.AutoDestroyActivityDuration.IsSpecified() {
		t.Errorf("go-tfe AutoDestroyActivityDuration.IsSpecified() = true, want false")
	}
}
