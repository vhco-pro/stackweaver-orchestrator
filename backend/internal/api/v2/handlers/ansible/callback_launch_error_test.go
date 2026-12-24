// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The provisioning callback is called by a host that holds only the template's key. A launch the
// service refuses answers it without the service's own sentence, which can name a variable the
// template's project resolves.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestProvisioningCallback_

//go:build integration

package ansible

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// undecryptableVariables is a variable service with one variable it cannot decrypt.
type undecryptableVariables struct{}

func (undecryptableVariables) ExplainVariablesForAnsibleJob(context.Context, uuid.UUID, *uuid.UUID, map[string]interface{}, map[string]interface{}, map[string]interface{}, *uuid.UUID, *uuid.UUID) (*variable.AnsibleVariableExplanation, error) {
	return nil, errors.New("decrypting variable set variable payroll_db_password: message authentication failed")
}
func (undecryptableVariables) Encrypt(value string) (string, error) { return value, nil }
func (undecryptableVariables) Decrypt(value string) (string, error) { return value, nil }

func TestProvisioningCallback_LaunchErrorIsNotEchoed(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	var template models.AnsibleJobTemplate
	if err := db.First(&template, "id = ?", f.templateID).Error; err != nil {
		t.Fatalf("loading the template: %v", err)
	}
	if err := db.Model(&template).Updates(map[string]any{
		"allow_callbacks": true, "host_config_key": "callback-key", "inventory_id": f.inventoryID,
	}).Error; err != nil {
		t.Fatalf("enabling callbacks: %v", err)
	}
	templates := repository.NewAnsibleJobTemplateRepository(db)
	jobs := ansiblesvc.NewJobServiceWithVariables(repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db),
		f.inventoryRepo, templates, repository.NewProjectRepository(db), undecryptableVariables{}, nil)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "id", Value: f.templateID}}
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"host_config_key":"callback-key"}`))
	c.Request.RemoteAddr = "10.0.0.1:4000" // the fixture's host
	NewProvisioningCallbackHandler(templates, f.inventoryRepo, jobs).Handle(c)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: %s", rec.Code, rec.Body)
	}
	if body := rec.Body.String(); strings.Contains(body, "payroll_db_password") || !strings.Contains(body, "Failed to launch job") {
		t.Errorf("the response is %s, want a launch failure that names no variable", body)
	}
}
