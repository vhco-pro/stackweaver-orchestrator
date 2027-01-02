// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible_test

import (
	"errors"
	"path"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// An edit that gives a credential a variable and a change of a job template's set that brings in a custom
// credential with the same variable are both right on their own. Made at the same moment, the second waits
// for the first and is refused, whichever of the two starts first.
func TestCredentialSet_EditBesideAChangeOfTheSet(t *testing.T) {
	f := newSetFixture(t)
	giveCloud := func(tx *gorm.DB, azure uuid.UUID) error {
		_, err := repository.NewAnsibleCredentialRepository(tx).UpdateLocked(azure, func(credential *models.AnsibleCredential) error {
			credential.AzureCloudEnvironment = "AzureUSGovernment"
			return nil
		})
		return err
	}
	// set changes the template's set, which held the first credential, to hold both.
	type set func(tx *gorm.DB, template, first, second uuid.UUID) error
	attach := func(tx *gorm.DB, template, _, second uuid.UUID) error {
		// As the handler does, read before the template's lock is taken.
		credential, err := repository.NewAnsibleCredentialRepository(f.db).GetByID(second)
		if err != nil {
			return err
		}
		return repository.NewAnsibleJobTemplateRepository(tx).AttachCredentialLocked(t.Context(), template, credential)
	}
	replace := func(tx *gorm.DB, template, first, second uuid.UUID) error {
		_, err := repository.NewAnsibleJobTemplateRepository(tx).UpdateLocked(t.Context(), template,
			func(tx *gorm.DB, _ *models.AnsibleJobTemplate) (map[string]any, error) {
				return nil, repository.NewAnsibleJobTemplateRepository(tx).ReplaceCredentials(template, []uuid.UUID{first, second})
			})
		return err
	}
	for name, tt := range map[string]struct {
		change      set
		customFirst bool // the template holds the custom credential and gets the edited one
		editFirst   bool
	}{
		"attach, then the edit":                       {change: attach},
		"the edit, then attach":                       {change: attach, editFirst: true},
		"attach of the edited credential, then it":    {change: attach, customFirst: true},
		"the edit, then attach of the edited one":     {change: attach, customFirst: true, editFirst: true},
		"replace, then the edit":                      {change: replace},
		"the edit, then replace":                      {change: replace, editFirst: true},
		"replace with the edited credential, then it": {change: replace, customFirst: true},
		"the edit, then replace with the edited one":  {change: replace, customFirst: true, editFirst: true},
	} {
		t.Run(name, func(t *testing.T) {
			unique := uuid.NewString()[:8]
			azure := f.builtIn(t, models.AnsibleCredential{Name: "azure-" + unique, Type: models.CredentialTypeAzure, AzureTenantID: "tenant"})
			custom := f.credential(t, "cloud-"+unique, object{"env": object{"AZURE_CLOUD_ENVIRONMENT": "{{ value }}"}})
			held, added := azure, custom
			if tt.customFirst {
				held, added = custom, azure
			}
			template := uuid.MustParse(path.Base(f.template(t, held)))
			edit := func(tx *gorm.DB) error { return giveCloud(tx, uuid.MustParse(azure)) }
			change := func(tx *gorm.DB) error { return tt.change(tx, template, uuid.MustParse(held), uuid.MustParse(added)) }
			first, second := change, edit
			if tt.editFirst {
				first, second = edit, change
			}

			answer, done := make(chan error, 1), make(chan struct{})
			if err := f.db.Transaction(func(tx *gorm.DB) error {
				if err := first(tx); err != nil {
					return err
				}
				holder := dbtest.BackendPID(t, tx)
				go func() {
					defer close(done)
					answer <- second(f.db)
				}()
				dbtest.WaitUntilBlocked(t, f.db, holder, done)
				return nil
			}); err != nil {
				t.Fatalf("the first change: %v, want it stored", err)
			}
			var conflict *repository.CredentialSetConflictError
			if err := <-answer; !errors.As(err, &conflict) || conflict.Variable != "AZURE_CLOUD_ENVIRONMENT" {
				t.Errorf("the second change: %v, want it refused for AZURE_CLOUD_ENVIRONMENT", err)
			}
		})
	}
}
