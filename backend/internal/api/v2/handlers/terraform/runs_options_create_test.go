// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
)

func TestRunCreate_ValidatesRunOptions(t *testing.T) {
	f := setupRunCreateScope(t)
	addresses := make([]string, 501)
	variables := make([]RunVariable, 501)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("terraform_data.item[%d]", i)
		variables[i] = RunVariable{Key: fmt.Sprintf("item_%d", i), Value: "true"}
	}
	largeValue := `"` + strings.Repeat("x", 256<<10-2) + `"`
	largeTotal := make([]RunVariable, 5)
	for i := range largeTotal {
		largeTotal[i] = RunVariable{Key: fmt.Sprintf("item_%d", i), Value: largeValue}
	}
	largeTotal[4].Value = "true"

	for _, tt := range []struct {
		name      string
		attribute string
		value     any
		other     map[string]any
		private   string
	}{
		{name: "flag", attribute: "target-addrs", value: []string{"-out=/tmp/x"}, private: "-out=/tmp/x"},
		{name: "extra command", attribute: "target-addrs", value: []string{"a.b; rm"}, private: "a.b; rm"},
		{name: "empty address", attribute: "target-addrs", value: []string{" "}},
		{name: "long address", attribute: "target-addrs", value: []string{addresses[0] + strings.Repeat("z", 1024)}, private: strings.Repeat("z", 16)},
		{name: "too many targets", attribute: "target-addrs", value: addresses},
		{name: "too many replacements", attribute: "replace-addrs", value: addresses},
		{name: "duplicate target", attribute: "target-addrs", value: []string{"a.b", " a.b "}, private: "a.b"},
		{name: "duplicate replacement", attribute: "replace-addrs", value: []string{"a.b[1]", "a.b[1]"}, private: "a.b[1]"},
		{name: "replacement module", attribute: "replace-addrs", value: []string{"module.private_module"}, private: "private_module"},
		{name: "refresh-only destroy", attribute: "refresh-only", value: true, other: map[string]any{"is-destroy": true}},
		{name: "refresh-only with refresh off", attribute: "refresh-only", value: true, other: map[string]any{"refresh": false}},
		{name: "replacement destroy", attribute: "replace-addrs", value: []string{"terraform_data.private"}, other: map[string]any{"is-destroy": true}, private: "terraform_data.private"},
		{name: "invalid key", attribute: "variables", value: []RunVariable{{Key: "-var", Value: `"private_value"`}}, private: "private_value"},
		{name: "malformed expression", attribute: "variables", value: []RunVariable{{Key: "item", Value: "[private_value,"}}, private: "private_value"},
		{name: "large value", attribute: "variables", value: []RunVariable{{Key: "item", Value: largeValue + " "}}, private: strings.Repeat("x", 16)},
		{name: "large total", attribute: "variables", value: largeTotal, private: strings.Repeat("x", 16)},
		{name: "duplicate key", attribute: "variables", value: []RunVariable{{Key: "item", Value: "true"}, {Key: "item", Value: `"private_value"`}}, private: "private_value"},
		{name: "too many variables", attribute: "variables", value: variables},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attrs := map[string]any{tt.attribute: tt.value}
			for key, value := range tt.other {
				attrs[key] = value
			}
			raw, err := json.Marshal(attrs)
			if err != nil {
				t.Fatal(err)
			}
			w := f.postRunBody(t, f.runDocument(string(raw)))
			if w.Code != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422", w.Code)
			}
			body := w.Body.String()
			if !strings.Contains(body, tt.attribute) || strings.Contains(body, "not supported yet") {
				t.Errorf("response does not name %s", tt.attribute)
			}
			if tt.private != "" && strings.Contains(body, tt.private) {
				t.Error("response contains a submitted value")
			}
			if n := f.runCount(t); n != 0 {
				t.Errorf("runs = %d, want 0", n)
			}
		})
	}
}

func TestRunCreate_RejectsOversizeOptionRequest(t *testing.T) {
	f := setupRunCreateScope(t)
	body := f.runDocument(`{"variables":[{"key":"item","value":"` + strings.Repeat("x", int(middleware.DefaultMaxBodyBytes)) + `"}]}`)
	for _, sizeKnown := range []bool{true, false} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", strings.NewReader(body))
		if !sizeKnown {
			req.ContentLength = -1
		}
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("status with known length %t = %d, want 413", sizeKnown, w.Code)
		}
	}
	if n := f.runCount(t); n != 0 {
		t.Errorf("runs = %d, want 0", n)
	}
}

func TestRunCreate_StoresRunOptions(t *testing.T) {
	f := setupRunCreateScope(t)
	first := requireCreatedOptionRun(t, f, f.postRunBody(t, f.runDocument(
		`{"target-addrs":[" terraform_data.item "],"replace-addrs":["terraform_data.item[1]"],"refresh":false,"variables":[{"key":"item","value":"{ answer = 42 }"}]}`,
	)))
	if !slices.Equal(first.TargetAddrs, []string{"terraform_data.item"}) ||
		!slices.Equal(first.ReplaceAddrs, []string{"terraform_data.item[1]"}) ||
		!first.SkipRefresh || first.RefreshOnly {
		t.Error("the first run did not store its targets, replacements and refresh mode")
	}
	var inputs []models.RunVariable
	if err := f.db.Where("run_id = ?", first.ID).Find(&inputs).Error; err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 || inputs[0].Key != "item" || inputs[0].SealedValue == "" || strings.Contains(inputs[0].SealedValue, "answer = 42") {
		t.Error("the run does not have the requested sealed input")
	}

	second := requireCreatedOptionRun(t, f, f.postRunBody(t, f.runDocument(`{"refresh-only":true}`)))
	if !second.RefreshOnly || second.SkipRefresh {
		t.Error("the second run did not store its refresh-only mode")
	}
}

func TestRunCreate_OptionsNeverReuseARun(t *testing.T) {
	f := setupRunCreateScope(t)
	bodies := [2]string{
		f.runDocument(`{"target-addrs":["terraform_data.first"]}`),
		f.runDocument(`{"target-addrs":["terraform_data.second"]}`),
	}
	begin := make(chan struct{})
	responses := [2]chan *httptest.ResponseRecorder{make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)}
	for i, body := range bodies {
		go func() {
			<-begin
			responses[i] <- f.postRunBody(t, body)
		}()
	}
	close(begin)
	firstResponse, secondResponse := <-responses[0], <-responses[1]
	first := requireCreatedOptionRun(t, f, firstResponse)
	second := requireCreatedOptionRun(t, f, secondResponse)
	if first.ID == second.ID || !slices.Equal(first.TargetAddrs, []string{"terraform_data.first"}) ||
		!slices.Equal(second.TargetAddrs, []string{"terraform_data.second"}) || f.runCount(t) != 2 {
		t.Fatal("the concurrent requests did not create distinct runs with their own targets")
	}
	retry := requireCreatedOptionRun(t, f, f.postRunBody(t, bodies[1]))
	if retry.ID == second.ID || !slices.Equal(retry.TargetAddrs, second.TargetAddrs) || f.runCount(t) != 3 {
		t.Error("retry did not create a separate run with the same targets")
	}
}

func requireCreatedOptionRun(t *testing.T, f *runCreateScopeFixture, w *httptest.ResponseRecorder) *models.Run {
	t.Helper()
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	run, err := f.runRepo.GetByID(response.Data.ID)
	if err != nil {
		t.Fatal(err)
	}
	return run
}
