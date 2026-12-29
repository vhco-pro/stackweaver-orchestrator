// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job whose credential cannot be decrypted, after a lost key or in a damaged row, does not start. It
// used to run without the value, on whatever identity its machine offers, or fail later on something else.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under a
// unique name and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestAnsibleArtifacts_UnreadableCredential|TestPullCredential_Unreadable|TestWorkItemArtifacts_Unreadable'

//go:build integration

package handlers

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// noCiphertext is valid base64 that no key opens.
const noCiphertext = "bm90IGEgc2VhbGVkIHZhbHVlIGF0IGFsbCwganVzdCB0ZXh0"

func TestAnsibleArtifacts_UnreadableCredential(t *testing.T) {
	f := setupMachineCredentials(t)
	const other = "another-stored-value"
	for name, tc := range map[string]struct {
		cred models.AnsibleCredential
		what string
	}{
		"machine password": {models.AnsibleCredential{Type: models.CredentialTypeMachineSSH, Password: noCiphertext}, "password"},
		"become password":  {models.AnsibleCredential{Password: f.seal(t, other), BecomePassword: noCiphertext}, "become password"},
		"vault":            {models.AnsibleCredential{Type: models.CredentialTypeVault, VaultPassword: noCiphertext}, "vault password"},
		"aws key ID": {models.AnsibleCredential{
			Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: noCiphertext, AWSSecretAccessKey: f.seal(t, other),
		}, "access key ID"},
		"aws secret": {models.AnsibleCredential{
			Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: f.seal(t, other), AWSSecretAccessKey: noCiphertext,
		}, "secret access key"},
		"azure":  {models.AnsibleCredential{Type: models.CredentialTypeAzure, AzureClientID: "an-id", AzureClientSecret: noCiphertext}, "client secret"},
		"gcp":    {models.AnsibleCredential{Type: models.CredentialTypeGCP, GCPServiceAccount: noCiphertext}, "service account"},
		"vmware": {models.AnsibleCredential{Type: models.CredentialTypeVMware, Username: "u", Password: noCiphertext}, "password"},
	} {
		t.Run(name, func(t *testing.T) {
			cred := f.credential(t, tc.cred)
			reason := `The credential \"` + cred.Name + `\" cannot be used: its ` + tc.what + ` could not be decrypted with this installation's encryption key. Ask an administrator to check that key first. Enter the value again only when the original key is lost.`
			job := f.claimedJob(t, cred.ID)
			rec := f.artifacts(t, job.ID)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), reason) {
				t.Errorf("artifacts = %d %s, want 409 with %s", rec.Code, rec.Body, reason)
			}
			f.refusedJob(t, cred.ID, "its "+tc.what+" could not be decrypted", other, noCiphertext, "environment_vars")
		})
	}

	// A readable credential beside it does not let the job start.
	t.Run("beside a readable one", func(t *testing.T) {
		readable := f.credential(t, models.AnsibleCredential{Password: f.seal(t, other)})
		vault := f.credential(t, models.AnsibleCredential{Type: models.CredentialTypeVault, VaultPassword: noCiphertext})
		job := f.claimedJob(t, readable.ID)
		f.attach(t, job.ID, vault.ID)
		if rec := f.artifacts(t, job.ID); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), vault.Name) || strings.Contains(rec.Body.String(), other) {
			t.Errorf("artifacts = %d %s, want 409 that names the vault credential alone", rec.Code, rec.Body)
		}
	})

	// A field that was never filled in is no failure.
	t.Run("an empty field", func(t *testing.T) {
		cred := f.credential(t, models.AnsibleCredential{Type: models.CredentialTypeAzure, AzureClientID: "an-id"})
		if rec := f.artifacts(t, f.claimedJob(t, cred.ID).ID); rec.Code != http.StatusOK {
			t.Errorf("artifacts = %d %s, want 200", rec.Code, rec.Body)
		}
	})
}

// The launcher reports the answer as the job's failure, where an empty password made the registry refuse
// the pull for a reason that named no credential.
func TestPullCredential_Unreadable(t *testing.T) {
	f := setupPullCredentialFixture(t)
	img, cred := f.seedImage(t, true, "s3cret")
	run := f.imageRun(t, f.runnerA1, img)
	f.admit(t, "a1", run.ID, "job")
	if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", cred.ID).Update("password", noCiphertext).Error; err != nil {
		t.Fatal(err)
	}
	rec := runnerDo(t, f.r, "a1", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/pull-credential?attempt="+strconv.Itoa(run.Attempt), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), cred.Name) || strings.Contains(rec.Body.String(), noCiphertext) {
		t.Errorf("pull credential = %d %s, want 409 that names %s", rec.Code, rec.Body, cred.Name)
	}
}

// A source sync ends with the reason, where the API answered 500 until the launcher gave up.
func TestWorkItemArtifacts_UnreadableSourceCredential(t *testing.T) {
	f := setupFileSyncCredential(t)
	for name, tc := range map[string]struct {
		source models.InventorySourceType
		config models.InventorySourceConfig
		cred   models.AnsibleCredential
		what   string
	}{
		"aws":    {models.InventorySourceTypeAWS, nil, models.AnsibleCredential{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: noCiphertext}, "access key ID"},
		"azure":  {models.InventorySourceTypeAzure, models.InventorySourceConfig{"auth_method": "credential"}, models.AnsibleCredential{Type: models.CredentialTypeAzure, AzureClientSecret: noCiphertext}, "client secret"},
		"gcp":    {models.InventorySourceTypeGCP, models.InventorySourceConfig{"projects": []string{"test-project"}}, models.AnsibleCredential{Type: models.CredentialTypeGCP, GCPServiceAccount: noCiphertext}, "service account"},
		"vmware": {models.InventorySourceTypeVMware, nil, models.AnsibleCredential{Type: models.CredentialTypeVMware, Password: noCiphertext}, "password"},
	} {
		t.Run(name, func(t *testing.T) {
			cred := tc.cred
			cred.ID, cred.OrganizationID, cred.Name = uuid.New(), f.orgA, "unread-"+uuid.NewString()[:12]
			if err := f.db.Create(&cred).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", cred.ID) })
			_, src := f.dynamicInventory(t)
			src.Type, src.Config, src.CredentialID = tc.source, tc.config, &cred.ID
			if err := f.db.Select("type", "config", "credential_id").Updates(src).Error; err != nil {
				t.Fatal(err)
			}
			item, err := f.items.RequestSourceSync(t.Context(), src, "manual")
			if err != nil {
				t.Fatal(err)
			}
			f.onPool(t, item)
			f.claim(t, "a1", item.ID, "wi")
			f.assertRefused(t, item.ID, `The credential "`+cred.Name+`" cannot be used: its `+tc.what+" could not be decrypted with this installation's encryption key. Ask an administrator to check that key first. Enter the value again only when the original key is lost.")
		})
	}
}
