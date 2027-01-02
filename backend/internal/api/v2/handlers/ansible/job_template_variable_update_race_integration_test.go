// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job template variable PATCH writes only what it names, under the row's lock, and decides the
// encryption from the locked row (#1330, D2): a value written while another writer makes the
// variable sensitive is stored encrypted, never in plain text.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestTemplateVariableUpdate'

//go:build integration

package ansible

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
)

type templateVariableFixture struct {
	*requestContractFixture
	vars     *variable.Service
	variable *models.AnsibleJobTemplateVariable
	handler  http.Handler
}

func setupTemplateVariable(t *testing.T) *templateVariableFixture {
	t.Helper()
	f := setupRequestContract(t)
	db := f.db
	repo := repository.NewAnsibleJobTemplateVariableRepository(db)
	vars := variable.NewServiceWithTemplateVariables(nil, nil, nil, repo, bytes.Repeat([]byte{3}, 32))
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	h := NewJobTemplateVariableHandlerV2(repo, repository.NewAnsibleJobTemplateRepository(db),
		auth.NewService(repository.NewUserRepository(db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo), vars)
	h.SetRepositories(orgRepo, projectRepo)
	router := storedAsSentRouter()
	router.POST("/ansible/job-templates/:id/vars", h.Create)
	router.PATCH("/ansible/job-templates/:id/vars/:variable_id", h.Update)

	templateID, err := uuid.Parse(f.templateID)
	if err != nil {
		t.Fatal(err)
	}
	v := &models.AnsibleJobTemplateVariable{JobTemplateID: templateID, Key: "tvar_" + uuid.NewString()[:6], Value: "plain-old"}
	if err := repo.Create(v); err != nil {
		t.Fatalf("seeding the variable: %v", err)
	}
	t.Cleanup(func() { _ = repo.Delete(v.ID) })
	return &templateVariableFixture{requestContractFixture: f, vars: vars, variable: v, handler: router}
}

func (f *templateVariableFixture) patch(t *testing.T, attrs string) (int, []byte) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch,
		"/ansible/job-templates/"+f.templateID+"/vars/"+f.variable.ID, strings.NewReader(`{"data":{"type":"vars","attributes":`+attrs+`}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Test-User", f.owner.String())
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

func (f *templateVariableFixture) stored(t *testing.T) models.AnsibleJobTemplateVariable {
	t.Helper()
	var row models.AnsibleJobTemplateVariable
	if err := f.db.First(&row, "id = ?", f.variable.ID).Error; err != nil {
		t.Fatalf("reading the variable: %v", err)
	}
	return row
}

// wantStored checks the flags and that the stored value is encrypted exactly when sensitive and
// reads back as plain.
func (f *templateVariableFixture) wantStored(t *testing.T, sensitive bool, plain string) {
	t.Helper()
	row := f.stored(t)
	if row.Sensitive != sensitive || row.Encrypted != sensitive {
		t.Errorf("sensitive %v encrypted %v, want both %v", row.Sensitive, row.Encrypted, sensitive)
	}
	if sensitive && row.Value == plain {
		t.Errorf("the value is stored in plain text on a sensitive variable")
	}
	if sensitive && !crypto.IsSealedEnvelope(row.Value) {
		t.Error("the sensitive variable does not carry the encryption envelope")
	}
	got, err := f.vars.GetDecryptedTemplateVariableValue(&row)
	if err != nil {
		t.Fatalf("reading the value back: %v", err)
	}
	if got != plain {
		t.Errorf("value reads back as %q, want %q", got, plain)
	}
}

// AC-08: a value written behind a concurrent switch to sensitive is stored encrypted.
func TestTemplateVariableUpdate_AValueBehindASwitchToSensitiveIsEncrypted(t *testing.T) {
	f := setupTemplateVariable(t)
	encrypted, err := f.vars.Encrypt("plain-old")
	if err != nil {
		t.Fatal(err)
	}
	holder := holdRow(t, f.db, "ansible_job_template_variables", f.variable.ID, "sensitive = true, encrypted = true, value = ?", encrypted)
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.patch(t, `{"value":"secret-new"}`) })
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	f.wantStored(t, true, "secret-new")
}

// AC-08: turning sensitive on and off, and a value with sensitive together.
func TestTemplateVariableUpdate_SensitivityChanges(t *testing.T) {
	f := setupTemplateVariable(t)
	if code, body := f.patch(t, `{"sensitive":true}`); code != http.StatusOK {
		t.Fatalf("sensitive on = %d (%s)", code, body)
	}
	f.wantStored(t, true, "plain-old")
	// Without a new value the stored one would become readable, so the switch is refused.
	for _, attrs := range []string{`{"sensitive":false}`, `{"value":"` + maskedVariableValue + `","sensitive":false}`} {
		if code, body := f.patch(t, attrs); code != http.StatusUnprocessableEntity {
			t.Fatalf("PATCH %s = %d, want 422 (%s)", attrs, code, body)
		}
	}
	// The mask a client read back is no new value either.
	if code, body := f.patch(t, `{"value":"`+maskedVariableValue+`","description":"edited"}`); code != http.StatusOK {
		t.Fatalf("PATCH with the mask = %d (%s)", code, body)
	}
	f.wantStored(t, true, "plain-old")
	if code, body := f.patch(t, `{"value":"public","sensitive":false}`); code != http.StatusOK {
		t.Fatalf("sensitive off with a value = %d (%s)", code, body)
	}
	f.wantStored(t, false, "public")
	if code, body := f.patch(t, `{"value":"both-at-once","sensitive":true}`); code != http.StatusOK {
		t.Fatalf("value with sensitive = %d (%s)", code, body)
	}
	f.wantStored(t, true, "both-at-once")
}

func TestTemplateVariableKeyLength_CreateAndUpdate(t *testing.T) {
	f := setupTemplateVariable(t)
	key := strings.Repeat("x", 256)
	attrs := `{"key":"` + key + `","value":"example"}`
	check := func(t *testing.T, code int, body []byte) {
		t.Helper()
		assertStatus(t, "variable write", code, body, http.StatusUnprocessableEntity)
		assertPointers(t, "variable write", body, "/data/attributes/key")
		if !strings.Contains(string(body), "key must be at most 255 characters") {
			t.Errorf("error does not name the maximum: %s", body)
		}
	}
	t.Run("create", func(t *testing.T) {
		code, body := storedAsSentCall(t, f.handler, http.MethodPost, "/ansible/job-templates/"+f.templateID+"/vars",
			f.owner, `{"data":{"type":"vars","attributes":`+attrs+`}}`)
		check(t, code, body)
	})
	t.Run("update", func(t *testing.T) {
		code, body := f.patch(t, attrs)
		check(t, code, body)
		if row := f.stored(t); row.Key != f.variable.Key || row.Value != f.variable.Value {
			t.Error("the refused PATCH changed the variable")
		}
	})
}
