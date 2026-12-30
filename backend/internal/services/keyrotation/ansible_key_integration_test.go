// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// An installation that set a separate ANSIBLE_ENCRYPTION_KEY launches with a variable set sealed by
// the platform key and a credential sealed by the Ansible key, before the pass, after it, and once
// the Ansible key is retired and gone from the configuration.
func TestAnsibleLaunchWithASeparateKeyAcrossAPass(t *testing.T) {
	withoutRecountDelay(t)
	db, _ := schematest.StartupDatabase(t)
	platformKey, ansibleKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	configured := map[string]string{
		encryptionkey.EnvKey: hex.EncodeToString(platformKey), encryptionkey.EnvAnsible: hex.EncodeToString(ansibleKey),
	}
	build := func() *crypto.Keyring {
		t.Helper()
		keys, err := encryptionkey.Build(func(name string) string { return configured[name] })
		require.NoError(t, err)
		return keys.Keyring
	}
	ring := build()
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring, NotificationCrypto: ring}))

	org := models.Organization{Name: "separate-ansible-key"}
	require.NoError(t, db.Create(&org).Error)
	project := models.Project{OrganizationID: org.ID, Name: "fixture"}
	require.NoError(t, db.Create(&project).Error)
	playbook := models.AnsiblePlaybook{ProjectID: project.ID, Name: "fixture", PlaybookPath: "site.yml"}
	require.NoError(t, db.Create(&playbook).Error)
	inventory := models.AnsibleInventory{OrganizationID: org.ID, Name: "fixture", Type: models.InventoryTypeStatic}
	require.NoError(t, db.Create(&inventory).Error)
	template := models.AnsibleJobTemplate{ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "fixture"}
	require.NoError(t, db.Create(&template).Error)
	set := models.VariableSet{OrganizationID: org.ID, Name: "fixture", Scope: "organization", Global: true}
	require.NoError(t, db.Create(&set).Error)
	require.NoError(t, db.Create(&models.VariableSetVariable{
		VariableSetID: set.ID, Key: "example", Category: "env", Encrypted: true, Sensitive: true,
		Value: legacyCiphertext(t, platformKey, "a platform variable"),
	}).Error)
	credential := models.AnsibleCredential{
		OrganizationID: org.ID, Name: "fixture", Type: models.CredentialTypeMachineSSH, Password: legacyCiphertext(t, ansibleKey, "an Ansible password"),
	}
	require.NoError(t, db.Create(&credential).Error)
	require.NoError(t, db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", template.ID, credential.ID).Error)

	launch := func(when string, db *gorm.DB, ring *crypto.Keyring) {
		t.Helper()
		jobRepo := repository.NewAnsibleJobRepository(db)
		variables := variable.NewServiceWithKeyring(repository.NewVariableRepository(db), repository.NewVariableSetRepository(db),
			repository.NewWorkspaceRepository(db), repository.NewAnsibleJobTemplateVariableRepository(db), ring)
		jobs := ansible.NewJobServiceWithVariables(jobRepo, repository.NewAnsiblePlaybookRepository(db), repository.NewAnsibleInventoryRepository(db),
			repository.NewAnsibleJobTemplateRepository(db), repository.NewProjectRepository(db), variables, nil)
		job, err := jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil)
		require.NoError(t, err, when)
		stored, err := jobRepo.GetByID(job.ID)
		require.NoError(t, err, when)
		values, err := ansible.OpenSecretVars(stored.SecretExtraVars, ring.Decrypt)
		require.NoError(t, err, when)
		require.Equal(t, "a platform variable", values["example"], when)
		credentials, err := ansible.JobCredentials(t.Context(), jobRepo, job.ID)
		require.NoError(t, err, when)
		require.Len(t, credentials, 1, when)
		opened, err := ansible.NewCredentialServiceWithKeyring(repository.NewAnsibleCredentialRepository(db), ring).GetDecryptedCredential(credentials[0].ID)
		require.NoError(t, err, when)
		require.Equal(t, "an Ansible password", opened.Password, when)
	}
	launch("before the pass", db, ring)
	require.NoError(t, db.Exec("UPDATE encryption_keys SET promoted_at = now() - ? * interval '1 second' WHERE active", (2*time.Hour).Seconds()).Error)
	rotation := &Rotation{DB: db, Store: storagetest.NewMemory(), Ring: ring, Out: &bytes.Buffer{}}
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}))
	launch("after the pass", db, ring)

	require.NoError(t, rotation.Retire(t.Context(), crypto.KeyID(ansibleKey)))
	delete(configured, encryptionkey.EnvAnsible)
	ring = build()
	require.NoError(t, repository.UseRecordedEncryptionKey(db, ring))
	launch("without the Ansible key", db, ring)
}
